"""Anti-WAF $0 fetch layer: curl_cffi TLS/JA3 impersonation + optional headless browser SPA renderer.

Architecture (W01 — integrates into R03/R04 FetchCascade):
- Tier 1.5 (`curl_cffi`): Browser TLS/JA3/HTTP2 impersonation (`chrome136`, `chrome131`, `firefox135`)
  with SSRF-validated manual redirect handling, IDN Location normalization, Referer stripping,
  cryptographically verified Russian Trusted Root CA + GlobalSign intermediate bundle (no verify=False!),
  polite per-host throttling, bounded response streaming (<= 6 MB), and graceful degradation when
  `curl_cffi` is absent. Runs AFTER plain Direct HTTP/Go and BEFORE spending Keenable /fetch credits.
- Tier 2.5 (`browser_waf`): Optional local headless/stealth browser adapter (`patchright` ->
  `playwright` + `playwright-stealth` -> `crawl4ai` Python `AsyncWebCrawler`) for JS-heavy SPA pages
  and browser-rendered RU portals. Controlled by `ENABLE_BROWSER_WAF_FALLBACK` (`1` | `0` | `auto`),
  automatically degrading cleanly in CI environments without browser binaries.

STRICT ETHICAL & SECURITY INVARIANTS:
- NEVER bypasses, solves, clicks through, or waits out interactive CAPTCHA / human-verification /
  PoW challenges (SmartCaptcha, reCAPTCHA, hCaptcha, Cloudflare Turnstile, Altcha, Ozon Antibot).
  Whenever a CAPTCHA gate is detected, returns `status="captcha_blocked"`, `retryable=False`,
  `error_class="waf_captcha_gate"` immediately so FetchCascade halts fail-closed.
- NEVER disables TLS certificate verification (`verify=False` is forbidden).
- Enforces SSRF public-DNS/IP checks on initial URL, every redirect hop, and browser sub-requests.
"""
from __future__ import annotations

import asyncio
import atexit
import importlib.util
import ipaddress
import os
import re
import socket
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from extractor.html_layer import extract_from_html
from extractor.normalize import decode_html_bytes, norm_whitespace
from providers.quality import CAPTCHA_RE, SOFT_BLOCK_RE, public_url, validate_fetched_document
from providers.types import BillingClass, FetchDocument, FetchRequest, FetchStatus, QuotaSnapshot

try:
    from curl_cffi import requests as cffi_requests  # type: ignore[import-not-found]
    HAS_CURL_CFFI = True
except ImportError:
    cffi_requests = None
    HAS_CURL_CFFI = False

try:
    import certifi
except ImportError:
    certifi = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parent.parent
MAX_FETCH_BYTES = 6_291_456  # 6 MB
DEFAULT_IMPERSONATE_PROFILES: tuple[str, ...] = ("chrome136", "chrome131", "firefox135")
ALLOWED_CONTENT_TYPE_TOKENS: tuple[str, ...] = (
    "text", "xml", "json", "rss", "atom", "html", "calendar", "javascript", "xhtml",
)
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
CI_ENV_VARS: tuple[str, ...] = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL", "BUILDKITE")

_SECRET_QUERY_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|secret|auth|client_secret|password|passwd)=)[^&\s'\"#]+",
    re.I,
)
_USERINFO_RE = re.compile(r"(https?://)[^/@\s'\"]+@")
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>.*?</script>", re.I | re.S)
_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>.*?</style>", re.I | re.S)
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_META_REFRESH_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\']?\s*\d*\s*;\s*url\s*=\s*([^"\'>\s]+)',
    re.I,
)
_AWAY_VK_LINK_RE = re.compile(r'<a[^>]+href=["\'](https?://[^"\']+)["\']', re.I)
_SPA_SHELL_RE = re.compile(
    r'<div[^>]+id=["\'](?:root|app|__next|__nuxt|q-app)["\'][^>]*>\s*</div>|'
    r'<app-root[^>]*>\s*</app-root>|'
    r'<meta[^>]+http-equiv=["\']?refresh["\']?|'
    r'<noscript[^>]*>[^<]{0,200}(?:enable\s+javascript|включите\s+javascript)',
    re.I | re.S,
)
_WAF_BODY_MARKER_RE = re.compile(
    r"check\.ddos-guard\.net|ddos-guard|qrator|cdn2\.ozone\.ru/s3/abt-challenge|"
    r"cf-browser-verification|challenge-platform|just a moment|checking your browser|"
    r"attention required!\s*\|\s*cloudflare|antibot challenge page",
    re.I,
)

_RU_CA_LOCK = threading.Lock()
_RU_CA_BUNDLE_PATH: str | None = None


def redact_url(url: str) -> str:
    """Redact sensitive query keys and embedded credentials from URLs before logging/reporting."""
    masked = _SECRET_QUERY_RE.sub(r"\1***REDACTED***", url or "")
    masked = _USERINFO_RE.sub(r"\1***REDACTED***@", masked)
    return masked


def _cleanup_ca_bundle(path: str) -> None:
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except OSError:
        pass


def get_ru_ca_bundle_path() -> str | None:
    """Build a process-local combined CA PEM bundle (certifi + bundled Russian Trusted CA + GlobalSign intermediates).

    Enables cryptographically strict TLS verification (verify=<bundle>, NEVER verify=False!)
    for RU-CA domains (mai.ru, mipt.ru, psbank.ru, tbank.ru, ac.gov.ru, rfi.mnr.gov.ru) and
    incomplete GlobalSign chains (sfedu.ru, sfu-kras.ru, shf.sfu-kras.ru) on Linux CI & Windows.
    """
    global _RU_CA_BUNDLE_PATH
    with _RU_CA_LOCK:
        if _RU_CA_BUNDLE_PATH and os.path.isfile(_RU_CA_BUNDLE_PATH):
            return _RU_CA_BUNDLE_PATH

        cert_dir = ROOT / "go" / "internal" / "certs"
        extra_pems = [
            cert_dir / "russian_trusted_root_ca.pem",
            cert_dir / "russian_trusted_sub_ca.pem",
            cert_dir / "globalsign_intermediates.pem",
        ]
        existing_extras = [p for p in extra_pems if p.is_file()]
        if not existing_extras:
            return certifi.where() if certifi is not None else None

        base_ca_path = os.environ.get("SSL_CERT_FILE", "").strip()
        if not base_ca_path or not os.path.isfile(base_ca_path):
            base_ca_path = certifi.where() if certifi is not None else ""
        if not base_ca_path or not os.path.isfile(base_ca_path):
            return None

        try:
            chunks = [Path(base_ca_path).read_bytes().rstrip() + b"\n"]
            for pem_path in existing_extras:
                chunks.append(b"\n# " + pem_path.name.encode("ascii") + b"\n")
                chunks.append(pem_path.read_bytes().rstrip() + b"\n")
            fd, tmp_path = tempfile.mkstemp(prefix="radar_ru_ca_", suffix=".pem")
            try:
                os.write(fd, b"".join(chunks))
            finally:
                os.close(fd)
            _RU_CA_BUNDLE_PATH = tmp_path
            atexit.register(_cleanup_ca_bundle, tmp_path)
            return _RU_CA_BUNDLE_PATH
        except OSError:
            return base_ca_path


def _is_allowed_ip(ip_str: str, *, allow_tun_fakeip: bool = False, allow_local_test: bool = False) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if allow_local_test and ip.is_loopback:
        return True
    if allow_tun_fakeip and ip.version == 4 and ip in ipaddress.ip_network("198.18.0.0/15"):
        return True
    return ip.is_global


def validate_public_url(
    url: str,
    *,
    allow_tun_fakeip: bool | None = None,
    allow_local_test: bool = False,
    resolve_dns: bool = True,
) -> str:
    """Validate URL scheme, credentials, port, IDN hostname, and public DNS resolution (SSRF guard)."""
    if allow_tun_fakeip is None:
        allow_tun_fakeip = os.environ.get("RADAR_ALLOW_TUN_FAKEIP", "") == "1"
    p = urlsplit((url or "").strip())
    host = p.hostname or ""
    if "%" in host:
        host = unquote(host)
    if any(ord(ch) >= 128 for ch in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("invalid IDN hostname") from exc

    allowed_ports: tuple[int | None, ...] = (None, 80, 443)
    if allow_local_test and host in ("127.0.0.1", "localhost", "::1"):
        if p.scheme not in ("http", "https") or p.username or p.password:
            raise ValueError("unsafe URL")
        return host

    if p.scheme not in ("http", "https") or not host or p.username or p.password or p.port not in allowed_ports:
        raise ValueError("unsafe URL")
    if host.lower() in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.lower().endswith(
        (".local", ".internal", ".localhost")
    ):
        raise ValueError("non-public address")

    # Direct IP literal check before DNS
    try:
        if not _is_allowed_ip(host, allow_tun_fakeip=allow_tun_fakeip, allow_local_test=allow_local_test):
            raise ValueError("non-public address")
        return host
    except ValueError as exc:
        if "non-public" in str(exc):
            raise

    if resolve_dns:
        addrs = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if not addrs:
            raise ValueError("unresolved host")
        for addr in addrs:
            if not _is_allowed_ip(
                addr[4][0], allow_tun_fakeip=allow_tun_fakeip, allow_local_test=allow_local_test
            ):
                raise ValueError("non-public address")
    return host


def normalize_redirect_location(base_url: str, raw_loc: str) -> str:
    """Resolve relative redirects, fix Latin-1-mangled UTF-8 Location headers, and punycode IDN hosts."""
    loc = (raw_loc or "").strip()
    try:
        loc = loc.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    joined = urljoin(base_url, loc)
    p = urlsplit(joined)
    host = p.hostname or ""
    if "%" in host:
        host = unquote(host)
    if any(ord(ch) >= 128 for ch in host):
        host = host.encode("idna").decode("ascii")
    netloc = host.lower() + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, netloc, p.path, p.query, ""))


def detect_waf_vendor(
    headers: Mapping[str, str] | None = None,
    cookies: str = "",
    body_head: str = "",
) -> str | None:
    """Identify Russian and global WAF/CDN/anti-bot vendors from HTTP headers, cookies, and HTML."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = hdrs.get("server", "").lower()
    set_cookie = (hdrs.get("set-cookie", "") + "; " + (cookies or "")).lower()
    head_low = (body_head or "")[:6000].lower()

    if "smartcaptcha" in head_low or "captcha.yandex.ru" in head_low or "showcaptcha" in head_low:
        return "Yandex-SmartCaptcha"
    if "ddos-guard" in server or "__ddg" in set_cookie or "check.ddos-guard.net" in head_low:
        return "DDoS-Guard"
    if "qrator" in server or "qrator_" in set_cookie:
        return "Qrator"
    if "cloudflare" in server or "cf-ray" in hdrs or "cf-mitigated" in hdrs or "attention required! | cloudflare" in head_low:
        return "Cloudflare"
    if "abt_data" in set_cookie or "__secure-etc" in set_cookie or "cdn2.ozone.ru/s3/abt-challenge" in head_low or "antibot challenge page" in head_low:
        return "Ozon-Antibot"
    if "ts01" in set_cookie or "ts3d" in set_cookie:
        return "F5-BIG-IP"
    if "stormwall" in server or "swp_token" in set_cookie:
        return "StormWall"
    if "variti" in server or "variti" in set_cookie:
        return "Variti"
    return None


def _waf_vendor_to_error_class(waf_vendor: str | None, http_status: int | None) -> str:
    if waf_vendor == "DDoS-Guard":
        return "waf_ddos_guard"
    if waf_vendor == "Qrator":
        return "waf_qrator"
    if waf_vendor == "Cloudflare":
        return "waf_cloudflare"
    if waf_vendor == "Ozon-Antibot":
        return "waf_ozon_antibot"
    if waf_vendor == "Yandex-SmartCaptcha":
        return "waf_captcha_gate"
    if http_status == 429:
        return "rate_limit_429"
    if http_status == 403:
        return "http_403"
    if http_status == 404:
        return "http_404"
    if http_status == 410:
        return "http_410"
    if http_status and http_status >= 500:
        return "http_5xx"
    return "http_error"


def classify_waf_response(
    raw_html: bytes | str,
    *,
    headers: Mapping[str, str] | None = None,
    status_code: int = 200,
    url: str = "",
) -> dict[str, Any]:
    """Classify an HTTP response into clean quality status, WAF vendor, error class, and retryability.

    STRICT INVARIANT: Interactive CAPTCHA/anti-bot challenges ALWAYS return
    `status="captcha_blocked"`, `retryable=False`, `error_class="waf_captcha_gate"`.
    """
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    ct = hdrs.get("content-type", "").lower()

    if isinstance(raw_html, bytes):
        html_str = decode_html_bytes(raw_html)
    else:
        html_str = raw_html or ""

    head_window = html_str[:6000]
    waf_vendor = detect_waf_vendor(hdrs, body_head=head_window)

    # Structured feeds / APIs (JSON, XML, RSS, Atom, ICS)
    if any(tok in ct for tok in ("json", "xml", "rss", "atom", "calendar")):
        if status_code == 200 and html_str.strip():
            return {
                "status": "ok",
                "error_class": "ok",
                "waf_vendor": waf_vendor,
                "retryable": False,
                "error": None,
                "visible_chars": len(html_str.strip()),
            }
        if status_code in (404, 410):
            return {
                "status": "http_error",
                "error_class": f"http_{status_code}",
                "waf_vendor": waf_vendor,
                "retryable": False,
                "error": f"HTTP_{status_code}",
                "visible_chars": 0,
            }

    # Visible text estimate (stripping scripts, styles, tags)
    no_script = _SCRIPT_TAG_RE.sub(" ", html_str)
    no_style = _STYLE_TAG_RE.sub(" ", no_script)
    visible = norm_whitespace(_HTML_TAG_RE.sub(" ", no_style))
    vis_len = len(visible)
    title_m = _TITLE_RE.search(head_window)
    title_str = norm_whitespace(_HTML_TAG_RE.sub(" ", title_m.group(1))) if title_m else ""
    inspect_head = f"{title_str} {visible[:800]} {head_window[:6000]}"

    # 1. Definite dead resource (404 / 410) — never retry through WAF cascade
    if status_code in (404, 410):
        return {
            "status": "http_error",
            "error_class": f"http_{status_code}",
            "waf_vendor": waf_vendor,
            "retryable": False,
            "error": f"HTTP_{status_code}",
            "visible_chars": vis_len,
        }

    # 2. Interactive CAPTCHA / human verification / PoW challenge — STRICTLY FAIL-CLOSED!
    # Check title/403/503 unconditionally (Ozon Antibot & CF pages can exceed 2200 chars due to inline data).
    is_captcha_title = bool(title_str and CAPTCHA_RE.search(title_str))
    is_captcha_body = bool(
        (CAPTCHA_RE.search(inspect_head) or (waf_vendor == "Ozon-Antibot" and status_code == 403))
        and (vis_len < 2200 or status_code in (403, 429, 503) or waf_vendor in ("Ozon-Antibot", "Yandex-SmartCaptcha"))
    )
    if is_captcha_title or is_captcha_body:
        return {
            "status": "captcha_blocked",
            "error_class": "waf_captcha_gate",
            "waf_vendor": waf_vendor or ("Cloudflare" if "cloudflare" in inspect_head.lower() else None),
            "retryable": False,
            "error": "captcha_gate_detected",
            "visible_chars": vis_len,
        }

    # 3. Non-200 HTTP error / WAF block
    if status_code != 200:
        err_cls = _waf_vendor_to_error_class(waf_vendor, status_code)
        is_waf_block = status_code in (403, 429, 503) or waf_vendor is not None
        return {
            "status": "soft_blocked" if (is_waf_block and status_code in (403, 503)) else "http_error",
            "error_class": err_cls,
            "waf_vendor": waf_vendor,
            "retryable": status_code not in (400, 401, 404, 410, 451),
            "error": f"HTTP_{status_code}",
            "visible_chars": vis_len,
        }

    # 4. Empty body
    if not html_str.strip():
        return {
            "status": "empty",
            "error_class": "empty",
            "waf_vendor": waf_vendor,
            "retryable": True,
            "error": "empty_body",
            "visible_chars": 0,
        }

    has_embedded_state = (
        'application/ld+json' in html_str
        or '__NEXT_DATA__' in html_str
        or 'apiPrefetchCache' in html_str
        or 'window.__NUXT__' in html_str
    )

    # 5. HTTP 200 soft-block / JS WAF interstitial
    if vis_len < 600 and (SOFT_BLOCK_RE.search(f"{title_str} {visible}") or _WAF_BODY_MARKER_RE.search(head_window)):
        return {
            "status": "soft_blocked",
            "error_class": _waf_vendor_to_error_class(waf_vendor, 200) if waf_vendor else "soft_block_js_challenge",
            "waf_vendor": waf_vendor,
            "retryable": True,
            "error": "soft_block_js_challenge",
            "visible_chars": vis_len,
        }

    # 6. Empty JS SPA shell (React / Angular / Vue / Next.js unhydrated shell)
    if vis_len < 220 and not has_embedded_state and (
        _SPA_SHELL_RE.search(html_str)
        or (len(html_str) < 4096 and "<script" in html_str.lower())
    ):
        return {
            "status": "soft_blocked",
            "error_class": "soft_block_spa_shell",
            "waf_vendor": waf_vendor,
            "retryable": True,
            "error": "soft_block_spa_shell",
            "visible_chars": vis_len,
        }

    if vis_len < 40 and not has_embedded_state:
        return {
            "status": "empty",
            "error_class": "empty",
            "waf_vendor": waf_vendor,
            "retryable": True,
            "error": f"content_too_short:{vis_len}",
            "visible_chars": vis_len,
        }

    return {
        "status": "ok",
        "error_class": "ok",
        "waf_vendor": waf_vendor,
        "retryable": False,
        "error": None,
        "visible_chars": vis_len,
    }


@dataclass
class WafFetchResult:
    """Rich outcome of an anti-WAF fetch attempt (preserves raw HTML, headers, redirect chain & diagnostics)."""

    url: str
    final_url: str
    provider: str
    tier_used: str
    status: FetchStatus
    http_status: int | None = None
    raw_html: bytes = b""
    title: str = ""
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    content_type: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    waf_vendor: str | None = None
    error_class: str | None = None
    error: str | None = None
    retryable: bool = False
    latency_ms: int = 0
    impersonate_profile: str | None = None

    def to_fetch_document(self, max_chars: int = 12_000) -> FetchDocument:
        return FetchDocument(
            url=self.url,
            final_url=self.final_url,
            provider=self.provider,
            status=self.status,
            title=self.title[:220],
            content=self.text[:max_chars],
            http_status=self.http_status,
            latency_ms=self.latency_ms,
            retryable=self.retryable,
            error=self.error,
            error_class=self.error_class,
            waf_vendor=self.waf_vendor,
            tier_used=self.tier_used,
            raw_html=self.raw_html if self.raw_html else None,
            redirect_chain=list(self.redirect_chain),
        )


def _extract_title_and_text(raw_html: bytes, final_url: str, content_type: str = "") -> tuple[str, str]:
    """Extract readable title and body text from raw HTML or plain/JSON/XML payloads."""
    if not raw_html:
        return "", ""
    ct = (content_type or "").lower()
    decoded = decode_html_bytes(raw_html)
    if any(tok in ct for tok in ("json", "xml", "rss", "atom", "calendar", "text/plain")):
        return "", decoded[:12_000]
    try:
        meta = extract_from_html(raw_html, final_url)
        title = str(meta.get("title") or "")[:220]
        body = str(meta.get("body_text") or "")
        if body:
            return title, body[:12_000]
    except Exception:
        pass
    try:
        s = BeautifulSoup(decoded, "html.parser")
        title = norm_whitespace(s.title.get_text(" ", strip=True))[:220] if s.title else ""
        for tag in s.select("script,style,noscript,svg"):
            tag.decompose()
        body = norm_whitespace(s.get_text(" ", strip=True))
        return title, body[:12_000]
    except Exception:
        return "", norm_whitespace(_HTML_TAG_RE.sub(" ", decoded))[:12_000]


def _extract_html_redirect(raw_html: bytes, current_url: str) -> str | None:
    """Detect clean <meta http-equiv='refresh'> or VK away.vk.ru interstitial redirects."""
    if not raw_html or len(raw_html) > 65_536:
        return None
    text_s = decode_html_bytes(raw_html)
    m = _META_REFRESH_RE.search(text_s[:4096])
    if m:
        target = m.group(1).strip().strip("\"'")
        if target and not target.lower().startswith("javascript:"):
            return normalize_redirect_location(current_url, target)
    host = (urlsplit(current_url).hostname or "").lower()
    if host in ("away.vk.ru", "away.vk.com"):
        for cand in _AWAY_VK_LINK_RE.findall(text_s):
            chost = (urlsplit(cand).hostname or "").lower()
            if chost and not chost.endswith(("vk.com", "vk.ru")):
                return normalize_redirect_location(current_url, cand)
    return None


class _HostPacer:
    """Thread-safe polite per-host request pacer (adapted from Zizakuk ResilientHTTPClient)."""

    def __init__(self, min_delay_sec: float = 0.35):
        self.min_delay_sec = max(0.0, float(min_delay_sec))
        self._lock = threading.Lock()
        self._last_by_host: dict[str, float] = {}

    def wait(self, host: str) -> None:
        if self.min_delay_sec <= 0 or not host:
            return
        with self._lock:
            now = time.monotonic()
            last = self._last_by_host.get(host)
            sleep_for = (self.min_delay_sec - (now - last)) if last is not None else 0.0
            self._last_by_host[host] = now + max(0.0, sleep_for)
        if sleep_for > 0:
            time.sleep(sleep_for)


def _available_cffi_profiles() -> tuple[str, ...]:
    if not HAS_CURL_CFFI or cffi_requests is None:
        return ()
    try:
        from curl_cffi.requests import BrowserType  # type: ignore[import-not-found]
        supported = {bt.value for bt in BrowserType}
        chosen = tuple(p for p in DEFAULT_IMPERSONATE_PROFILES if p in supported)
        if chosen:
            return chosen
        for fallback in ("chrome124", "chrome120", "chrome116", "chrome"):
            if fallback in supported:
                return (fallback,)
    except Exception:
        pass
    return ("chrome136", "chrome131")


def fetch_with_curl_cffi(
    url: str,
    *,
    timeout: float = 14.0,
    max_redirects: int = 8,
    max_bytes: int = MAX_FETCH_BYTES,
    impersonate_profiles: Sequence[str] | None = None,
    headers: Mapping[str, str] | None = None,
    allow_tun_fakeip: bool | None = None,
    allow_local_test: bool = False,
    resolve_dns: bool = True,
    session_factory: Any = None,
    ca_bundle_path: str | None = None,
) -> WafFetchResult:
    """Fetch a URL using curl_cffi TLS/JA3 browser impersonation with SSRF & WAF checks.

    Returns a rich `WafFetchResult` without raising on network/WAF errors.
    """
    t0 = time.monotonic()
    if not HAS_CURL_CFFI and session_factory is None:
        return WafFetchResult(
            url=url,
            final_url=url,
            provider="curl_cffi",
            tier_used="tier1_5_curl_cffi",
            status="budget_exhausted",
            retryable=True,
            error="curl_cffi_not_installed",
            error_class="provider_unavailable",
        )

    try:
        validate_public_url(
            url,
            allow_tun_fakeip=allow_tun_fakeip,
            allow_local_test=allow_local_test,
            resolve_dns=resolve_dns,
        )
    except ValueError as exc:
        return WafFetchResult(
            url=url,
            final_url=url,
            provider="curl_cffi",
            tier_used="tier1_5_curl_cffi",
            status="http_error",
            retryable=False,
            error=f"ssrf_blocked:{exc}",
            error_class="ssrf_blocked",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )

    profiles = tuple(impersonate_profiles) if impersonate_profiles else (_available_cffi_profiles() or ("chrome136",))
    verify_target: str | bool = ca_bundle_path or get_ru_ca_bundle_path() or True

    req_headers: dict[str, str] = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
    }
    if headers:
        req_headers.update({str(k): str(v) for k, v in headers.items()})

    last_result: WafFetchResult | None = None

    for profile in profiles[:2]:
        cur_url = url
        chain: list[str] = [url]
        seen_rr = 0
        try:
            sess_cm = (
                session_factory(impersonate=profile)
                if session_factory is not None
                else cffi_requests.Session(impersonate=profile)
            )
            with sess_cm as sess:
                for hop in range(max_redirects + 1):
                    validate_public_url(
                        cur_url,
                        allow_tun_fakeip=allow_tun_fakeip,
                        allow_local_test=allow_local_test,
                        resolve_dns=resolve_dns,
                    )
                    hop_headers = dict(req_headers)
                    hop_headers.pop("Referer", None)
                    resp = sess.get(
                        cur_url,
                        headers=hop_headers,
                        timeout=timeout,
                        allow_redirects=False,
                        verify=verify_target,
                        proxies={},
                    )
                    status_code = int(getattr(resp, "status_code", 0) or 0)
                    raw_hdrs = {str(k).lower(): str(v) for k, v in dict(getattr(resp, "headers", {}) or {}).items()}
                    loc = raw_hdrs.get("location", "").strip()

                    if status_code in REDIRECT_STATUS_CODES and loc:
                        if hop >= max_redirects:
                            return WafFetchResult(
                                url=url,
                                final_url=cur_url,
                                provider="curl_cffi",
                                tier_used="tier1_5_curl_cffi",
                                status="http_error",
                                http_status=status_code,
                                headers=raw_hdrs,
                                redirect_chain=chain,
                                waf_vendor=detect_waf_vendor(raw_hdrs),
                                error_class="redirect_loop",
                                error="too_many_redirects",
                                retryable=True,
                                latency_ms=int((time.monotonic() - t0) * 1000),
                                impersonate_profile=profile,
                            )
                        nxt = normalize_redirect_location(cur_url, loc)
                        # Detect Ozon Antibot ?__rr=1 redirect loop immediately
                        if "__rr=" in nxt:
                            seen_rr += 1
                            if seen_rr >= 2:
                                return WafFetchResult(
                                    url=url,
                                    final_url=nxt,
                                    provider="curl_cffi",
                                    tier_used="tier1_5_curl_cffi",
                                    status="captcha_blocked",
                                    http_status=status_code,
                                    headers=raw_hdrs,
                                    redirect_chain=chain + [nxt],
                                    waf_vendor="Ozon-Antibot",
                                    error_class="waf_captcha_gate",
                                    error="ozon_antibot_redirect_loop",
                                    retryable=False,
                                    latency_ms=int((time.monotonic() - t0) * 1000),
                                    impersonate_profile=profile,
                                )
                        validate_public_url(
                            nxt,
                            allow_tun_fakeip=allow_tun_fakeip,
                            allow_local_test=allow_local_test,
                            resolve_dns=resolve_dns,
                        )
                        if nxt != cur_url:
                            chain.append(nxt)
                        cur_url = nxt
                        continue

                    ct = raw_hdrs.get("content-type", "").lower()
                    if status_code == 200 and ct and not any(tok in ct for tok in ALLOWED_CONTENT_TYPE_TOKENS):
                        return WafFetchResult(
                            url=url,
                            final_url=cur_url,
                            provider="curl_cffi",
                            tier_used="tier1_5_curl_cffi",
                            status="http_error",
                            http_status=status_code,
                            headers=raw_hdrs,
                            content_type=ct,
                            redirect_chain=chain,
                            error_class="unsupported_content_type",
                            error=f"unsupported_content_type:{ct[:60]}",
                            retryable=False,
                            latency_ms=int((time.monotonic() - t0) * 1000),
                            impersonate_profile=profile,
                        )

                    raw_content: bytes = getattr(resp, "content", b"") or b""
                    if len(raw_content) > max_bytes:
                        return WafFetchResult(
                            url=url,
                            final_url=cur_url,
                            provider="curl_cffi",
                            tier_used="tier1_5_curl_cffi",
                            status="http_error",
                            http_status=status_code,
                            headers=raw_hdrs,
                            content_type=ct,
                            redirect_chain=chain,
                            error_class="response_too_large",
                            error=f"response_too_large:{len(raw_content)}",
                            retryable=False,
                            latency_ms=int((time.monotonic() - t0) * 1000),
                            impersonate_profile=profile,
                        )

                    # Follow clean meta-refresh or away.vk.ru HTML redirect (e.g. rosatom.ru)
                    if status_code == 200 and hop < max_redirects:
                        html_next = _extract_html_redirect(raw_content, cur_url)
                        if html_next and html_next != cur_url and html_next not in chain:
                            validate_public_url(
                                html_next,
                                allow_tun_fakeip=allow_tun_fakeip,
                                allow_local_test=allow_local_test,
                                resolve_dns=resolve_dns,
                            )
                            chain.append(html_next)
                            cur_url = html_next
                            continue

                    cls = classify_waf_response(raw_content, headers=raw_hdrs, status_code=status_code, url=cur_url)
                    title_s, body_txt = _extract_title_and_text(raw_content, cur_url, ct)
                    lat_ms = int((time.monotonic() - t0) * 1000)

                    res = WafFetchResult(
                        url=url,
                        final_url=cur_url,
                        provider="curl_cffi",
                        tier_used="tier1_5_curl_cffi",
                        status=cls["status"],
                        http_status=status_code,
                        raw_html=raw_content,
                        title=title_s,
                        text=body_txt,
                        headers=raw_hdrs,
                        content_type=ct,
                        redirect_chain=chain,
                        waf_vendor=cls["waf_vendor"],
                        error_class=cls["error_class"],
                        error=cls["error"],
                        retryable=bool(cls["retryable"]),
                        latency_ms=lat_ms,
                        impersonate_profile=profile,
                    )
                    last_result = res

                    # Return immediately on success, CAPTCHA, definite 404/410, or SPA shell
                    if res.status == "ok" or not res.retryable or res.error_class == "soft_block_spa_shell":
                        return res
                    # Retry with alternate TLS/JA3 profile only on 403/503 WAF block
                    break
        except ValueError as exc:
            return WafFetchResult(
                url=url,
                final_url=cur_url,
                provider="curl_cffi",
                tier_used="tier1_5_curl_cffi",
                status="http_error",
                redirect_chain=chain,
                retryable=False,
                error=f"ssrf_blocked:{exc}",
                error_class="ssrf_blocked",
                latency_ms=int((time.monotonic() - t0) * 1000),
                impersonate_profile=profile,
            )
        except Exception as exc:
            err_msg = f"{type(exc).__name__}: {str(exc)[:140]}"
            low_err = err_msg.lower()
            if any(k in low_err for k in ("certificate", "issuer", "self signed", "self-signed", "unknown authority")):
                err_cls = "tls_ru_ca"
            elif "timeout" in low_err or "timed out" in low_err:
                err_cls = "timeout"
            elif any(k in low_err for k in ("reset", "closed", "eof", "ssl connect error", "aborted")):
                err_cls = "conn_reset"
            else:
                err_cls = "network_or_parse_error"
            last_result = WafFetchResult(
                url=url,
                final_url=cur_url,
                provider="curl_cffi",
                tier_used="tier1_5_curl_cffi",
                status="network_error",
                redirect_chain=chain,
                error_class=err_cls,
                error=err_msg,
                retryable=True,
                latency_ms=int((time.monotonic() - t0) * 1000),
                impersonate_profile=profile,
            )
            # Don't retry another profile on pure TLS cert error
            if err_cls == "tls_ru_ca":
                return last_result

    return last_result or WafFetchResult(
        url=url,
        final_url=url,
        provider="curl_cffi",
        tier_used="tier1_5_curl_cffi",
        status="network_error",
        retryable=True,
        error="curl_cffi_failed",
        error_class="network_or_parse_error",
        latency_ms=int((time.monotonic() - t0) * 1000),
    )


def detect_browser_backends() -> dict[str, bool]:
    """Detect locally available headless browser backends without importing heavy packages eagerly."""
    return {
        "patchright": importlib.util.find_spec("patchright") is not None,
        "playwright": importlib.util.find_spec("playwright") is not None,
        "playwright_stealth": importlib.util.find_spec("playwright_stealth") is not None,
        "crawl4ai": importlib.util.find_spec("crawl4ai") is not None,
    }


def _has_local_chromium_binary() -> bool:
    """Check whether Playwright Chromium cache or system Chrome/Edge exists locally."""
    candidates = [
        Path.home() / "AppData" / "Local" / "ms-playwright",
        Path.home() / ".cache" / "ms-playwright",
    ]
    pw_env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if pw_env:
        candidates.insert(0, Path(pw_env))
    for base in candidates:
        if base.is_dir():
            try:
                if any(p.name.startswith("chromium") for p in base.iterdir()):
                    return True
            except OSError:
                pass
    for sys_bin in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome",
    ):
        if os.path.isfile(sys_bin):
            return True
    return False


def is_ci_environment() -> bool:
    return any(os.environ.get(k, "").strip().lower() in ("1", "true", "yes") for k in CI_ENV_VARS)


def resolve_browser_waf_config(
    *,
    enabled: bool | None = None,
    backend: str | None = None,
) -> tuple[bool, str | None, str | None]:
    """Resolve `(is_enabled, selected_backend, disabled_reason)` cleanly for local PC & CI."""
    avail = detect_browser_backends()
    pref = (backend or os.environ.get("BROWSER_WAF_BACKEND", "auto")).strip().lower()

    def _pick_backend() -> str | None:
        if pref == "patchright":
            return "patchright" if avail["patchright"] else None
        if pref == "playwright":
            return "playwright" if avail["playwright"] else None
        if pref == "crawl4ai":
            return "crawl4ai" if avail["crawl4ai"] else None
        if avail["patchright"]:
            return "patchright"
        if avail["playwright"]:
            return "playwright"
        if avail["crawl4ai"]:
            return "crawl4ai"
        return None

    chosen = _pick_backend()
    if enabled is False:
        return False, chosen, "disabled_explicitly"

    env_flag = os.environ.get("ENABLE_BROWSER_WAF_FALLBACK", "auto").strip().lower()
    if enabled is None:
        if env_flag in ("0", "false", "no", "off"):
            return False, chosen, "disabled_by_env"
        if env_flag in ("1", "true", "yes", "on"):
            if not chosen:
                return False, None, "browser_backend_not_installed"
            return True, chosen, None
        # Auto mode: enabled on local desktop when backend + browser binary exist; cleanly off in CI
        if is_ci_environment():
            return False, chosen, "ci_auto_disabled_set_ENABLE_BROWSER_WAF_FALLBACK_1"
        if not chosen:
            return False, None, "browser_backend_not_installed"
        if not _has_local_chromium_binary():
            return False, chosen, "browser_binary_not_found"
        return True, chosen, None

    if not chosen:
        return False, None, "browser_backend_not_installed"
    return True, chosen, None


def _run_playwright_like_fetch(
    url: str,
    *,
    backend: str,
    timeout_ms: int,
    allow_tun_fakeip: bool | None,
    allow_local_test: bool,
    resolve_dns: bool,
) -> WafFetchResult:
    """Render a JS/SPA page using patchright or playwright (+ playwright-stealth) with SSRF route guard.

    STRICT INVARIANT: Never solves, clicks, or waits out CAPTCHA/Turnstile/anti-bot challenges.
    """
    t0 = time.monotonic()
    provider_name = f"browser_waf_{backend}"
    if backend == "patchright":
        from patchright.sync_api import sync_playwright  # type: ignore[import-not-found]
    else:
        from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

    redirect_chain: list[str] = [url]
    status_code: int | None = None
    resp_headers: dict[str, str] = {}
    final_url = url
    html_str = ""

    with sync_playwright() as p:
        launch_args = [
            "--disable-blink-features=AutomationControlled",
            "--no-first-run",
            "--disable-dev-shm-usage",
        ]
        browser = p.chromium.launch(headless=True, args=launch_args)
        try:
            context = browser.new_context(
                locale="ru-RU",
                timezone_id="Europe/Moscow",
                viewport={"width": 1366, "height": 900},
                extra_http_headers={"Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"},
            )
            if backend == "playwright":
                try:
                    from playwright_stealth import Stealth  # type: ignore[import-not-found]
                    Stealth().apply_stealth_sync(context)
                except Exception:
                    pass

            page = context.new_page()

            def _route_guard(route: Any) -> None:
                req_u = route.request.url
                rtype = getattr(route.request, "resource_type", "")
                if rtype in ("image", "media", "font"):
                    route.abort()
                    return
                try:
                    validate_public_url(
                        req_u,
                        allow_tun_fakeip=allow_tun_fakeip,
                        allow_local_test=allow_local_test,
                        resolve_dns=resolve_dns,
                    )
                    route.continue_()
                except ValueError:
                    route.abort()

            page.route("**/*", _route_guard)
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            # Brief hydration settle for React/Vue/Angular SPAs (never long challenge waits!)
            try:
                page.wait_for_load_state("networkidle", timeout=min(3500, max(1000, timeout_ms // 4)))
            except Exception:
                pass

            final_url = page.url or url
            if final_url != url and final_url not in redirect_chain:
                redirect_chain.append(final_url)
            if resp is not None:
                status_code = int(resp.status)
                resp_headers = {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
            html_str = page.content() or ""
            context.close()
        finally:
            browser.close()

    raw_bytes = html_str.encode("utf-8", errors="replace")
    eff_status = status_code if status_code is not None else 200
    cls = classify_waf_response(raw_bytes, headers=resp_headers, status_code=eff_status, url=final_url)
    title_s, body_txt = _extract_title_and_text(raw_bytes, final_url, resp_headers.get("content-type", "text/html"))

    return WafFetchResult(
        url=url,
        final_url=final_url,
        provider=provider_name,
        tier_used="tier2_5_browser_waf",
        status=cls["status"],
        http_status=eff_status,
        raw_html=raw_bytes,
        title=title_s,
        text=body_txt,
        headers=resp_headers,
        content_type=resp_headers.get("content-type", "text/html"),
        redirect_chain=redirect_chain,
        waf_vendor=cls["waf_vendor"],
        error_class=cls["error_class"],
        error=cls["error"],
        retryable=bool(cls["retryable"]),
        latency_ms=int((time.monotonic() - t0) * 1000),
    )


def _run_crawl4ai_local_fetch(url: str, *, timeout_ms: int) -> WafFetchResult:
    """Render a JS/SPA page via local Crawl4AI Python AsyncWebCrawler (optional fallback)."""
    t0 = time.monotonic()
    from crawl4ai import AsyncWebCrawler, BrowserConfig, CrawlerRunConfig  # type: ignore[import-not-found]

    async def _crawl() -> Any:
        bcfg = BrowserConfig(headless=True, verbose=False)
        rcfg = CrawlerRunConfig(page_timeout=timeout_ms, verbose=False)
        async with AsyncWebCrawler(config=bcfg) as crawler:
            return await crawler.arun(url=url, config=rcfg)

    # Run safely whether or not an event loop already exists in this thread.
    try:
        asyncio.get_running_loop()
        result_box: dict[str, Any] = {}

        def _worker() -> None:
            result_box["res"] = asyncio.run(_crawl())

        th = threading.Thread(target=_worker, daemon=True)
        th.start()
        th.join(timeout=max(5.0, timeout_ms / 1000.0 + 10.0))
        res = result_box.get("res")
    except RuntimeError:
        res = asyncio.run(_crawl())

    lat_ms = int((time.monotonic() - t0) * 1000)
    if res is None or not getattr(res, "success", False):
        return WafFetchResult(
            url=url,
            final_url=url,
            provider="browser_waf_crawl4ai",
            tier_used="tier2_5_browser_waf",
            status="network_error",
            error_class="browser_render_failed",
            error=str(getattr(res, "error_message", "crawl4ai_failed"))[:160],
            retryable=True,
            latency_ms=lat_ms,
        )

    html_str = str(getattr(res, "html", "") or "")
    raw_bytes = html_str.encode("utf-8", errors="replace")
    final_url = str(getattr(res, "redirected_url", None) or getattr(res, "url", None) or url)
    status_code = int(getattr(res, "status_code", None) or 200)
    headers = {str(k).lower(): str(v) for k, v in (getattr(res, "response_headers", None) or {}).items()}
    cls = classify_waf_response(raw_bytes, headers=headers, status_code=status_code, url=final_url)

    md_obj = getattr(res, "markdown", None)
    md_text = ""
    if isinstance(md_obj, str):
        md_text = md_obj
    elif md_obj is not None:
        md_text = str(getattr(md_obj, "raw_markdown", "") or getattr(md_obj, "fit_markdown", "") or "")
    title_s, body_txt = _extract_title_and_text(raw_bytes, final_url, "text/html")
    chosen_text = md_text[:12_000] if len(md_text) > len(body_txt) else body_txt

    return WafFetchResult(
        url=url,
        final_url=final_url,
        provider="browser_waf_crawl4ai",
        tier_used="tier2_5_browser_waf",
        status=cls["status"],
        http_status=status_code,
        raw_html=raw_bytes,
        title=title_s,
        text=chosen_text,
        headers=headers,
        content_type=headers.get("content-type", "text/html"),
        redirect_chain=[url] if final_url == url else [url, final_url],
        waf_vendor=cls["waf_vendor"],
        error_class=cls["error_class"],
        error=cls["error"],
        retryable=bool(cls["retryable"]),
        latency_ms=lat_ms,
    )


def fetch_with_browser(
    url: str,
    *,
    backend: str | None = None,
    enabled: bool | None = None,
    timeout_ms: int = 18_000,
    allow_tun_fakeip: bool | None = None,
    allow_local_test: bool = False,
    resolve_dns: bool = True,
    runner_override: Any = None,
) -> WafFetchResult:
    """Optional local headless/stealth browser fetch for heavy JS/SPA pages (graceful CI fallback)."""
    t0 = time.monotonic()
    try:
        validate_public_url(
            url,
            allow_tun_fakeip=allow_tun_fakeip,
            allow_local_test=allow_local_test,
            resolve_dns=resolve_dns,
        )
    except ValueError as exc:
        return WafFetchResult(
            url=url,
            final_url=url,
            provider="browser_waf",
            tier_used="tier2_5_browser_waf",
            status="http_error",
            retryable=False,
            error=f"ssrf_blocked:{exc}",
            error_class="ssrf_blocked",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )

    if runner_override is not None:
        return runner_override(url, timeout_ms=timeout_ms)

    is_en, chosen, reason = resolve_browser_waf_config(enabled=enabled, backend=backend)
    if not is_en or not chosen:
        return WafFetchResult(
            url=url,
            final_url=url,
            provider="browser_waf",
            tier_used="tier2_5_browser_waf",
            status="budget_exhausted",
            retryable=True,
            error=reason or "browser_waf_disabled",
            error_class="provider_unavailable",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )

    try:
        if chosen in ("patchright", "playwright"):
            return _run_playwright_like_fetch(
                url,
                backend=chosen,
                timeout_ms=timeout_ms,
                allow_tun_fakeip=allow_tun_fakeip,
                allow_local_test=allow_local_test,
                resolve_dns=resolve_dns,
            )
        return _run_crawl4ai_local_fetch(url, timeout_ms=timeout_ms)
    except Exception as exc:
        return WafFetchResult(
            url=url,
            final_url=url,
            provider=f"browser_waf_{chosen}",
            tier_used="tier2_5_browser_waf",
            status="network_error",
            retryable=True,
            error=f"{type(exc).__name__}: {str(exc)[:140]}",
            error_class="browser_render_failed",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )


def fetch_with_waf_fallback(
    url: str,
    *,
    enable_browser: bool | None = None,
    browser_backend: str | None = None,
    timeout: float = 14.0,
    allow_tun_fakeip: bool | None = None,
    allow_local_test: bool = False,
    resolve_dns: bool = True,
) -> WafFetchResult:
    """Convenience multi-step local $0 anti-WAF fetch: curl_cffi -> optional browser_waf.

    Stops immediately on `ok`, `captcha_blocked`, `ssrf_blocked`, `http_404`, `http_410`.
    """
    res = fetch_with_curl_cffi(
        url,
        timeout=timeout,
        allow_tun_fakeip=allow_tun_fakeip,
        allow_local_test=allow_local_test,
        resolve_dns=resolve_dns,
    )
    if res.status == "ok" or not res.retryable or res.status == "captcha_blocked":
        return res

    is_en, _, _ = resolve_browser_waf_config(enabled=enable_browser, backend=browser_backend)
    if is_en:
        bres = fetch_with_browser(
            url,
            backend=browser_backend,
            enabled=enable_browser,
            timeout_ms=int(timeout * 1200),
            allow_tun_fakeip=allow_tun_fakeip,
            allow_local_test=allow_local_test,
            resolve_dns=resolve_dns,
        )
        if bres.status in ("ok", "captcha_blocked"):
            return bres
    return res


class CurlCffiFetchProvider:
    """Tier 1.5 FetchProvider ($0, Class D) using curl_cffi TLS/JA3 browser impersonation.

    Runs after Direct Go/Python HTTP fails and BEFORE rate-limited `r.jina.ai` or credit-spending `keenable`.
    Degrades cleanly to `disabled` if `curl_cffi` is not installed or `CURL_CFFI_ENABLED=0`.
    """

    name = "curl_cffi"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    tier = 1
    supports_batch = False

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        max_urls_per_run: int = 60,
        min_delay_sec: float = 0.35,
        timeout: float = 14.0,
        impersonate_profiles: Sequence[str] | None = None,
        session_factory: Any = None,
        allow_local_test: bool = False,
        resolve_dns: bool = True,
    ):
        env_enabled = os.environ.get("CURL_CFFI_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
        self._available = HAS_CURL_CFFI or (session_factory is not None)
        self.enabled = (env_enabled if enabled is None else enabled) and self._available
        self.max_urls = max(0, min(120, int(max_urls_per_run)))
        self.timeout = max(3.0, min(30.0, float(timeout)))
        self._profiles = tuple(impersonate_profiles) if impersonate_profiles else None
        self._session_factory = session_factory
        self._allow_local_test = allow_local_test
        self._resolve_dns = resolve_dns
        self._pacer = _HostPacer(min_delay_sec=min_delay_sec)
        self._lock = threading.Lock()
        self._attempted = 0
        self._ok = 0
        self._soft_blocked = 0
        self._captcha_blocked = 0
        self._errors: dict[str, int] = {}

        reason = None
        if not self._available:
            reason = "curl_cffi_not_installed"
        elif not self.enabled:
            reason = "disabled_by_env"

        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if self.enabled else "disabled",
            reason=reason,
            period_key="unmetered",
            unit_name="requests",
            daily_budget=float(self.max_urls if self.enabled else 0),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self.enabled:
            self._snapshot.status = "disabled"
            self._snapshot.daily_budget = 0.0
        else:
            self._snapshot.status = "ready"
            self._snapshot.reason = None
            self._snapshot.daily_budget = float(min(self.max_urls, 15) if mode == "smoke" else self.max_urls)
        return self._snapshot

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        if not self.enabled:
            return FetchDocument(
                url=req.url,
                final_url=req.url,
                provider=self.name,
                status="budget_exhausted",
                retryable=True,
                error=self._snapshot.reason or "curl_cffi_disabled",
            )
        if not self._allow_local_test and not public_url(req.url):
            return FetchDocument(
                url=req.url,
                final_url=req.url,
                provider=self.name,
                status="http_error",
                retryable=False,
                error="unsafe_url",
                error_class="ssrf_blocked",
            )

        with self._lock:
            if self._attempted >= int(self._snapshot.daily_budget):
                return FetchDocument(
                    url=req.url,
                    final_url=req.url,
                    provider=self.name,
                    status="budget_exhausted",
                    retryable=True,
                    error="run_cap_reached",
                )
            self._attempted += 1

        host = (urlsplit(req.url).hostname or "").lower()
        self._pacer.wait(host)

        res = fetch_with_curl_cffi(
            req.url,
            timeout=self.timeout,
            impersonate_profiles=self._profiles,
            session_factory=self._session_factory,
            allow_local_test=self._allow_local_test,
            resolve_dns=self._resolve_dns,
        )
        doc = validate_fetched_document(res.to_fetch_document(max_chars=req.max_chars))
        with self._lock:
            if doc.status == "ok":
                self._ok += 1
            elif doc.status == "captcha_blocked":
                self._captcha_blocked += 1
            elif doc.status == "soft_blocked":
                self._soft_blocked += 1
            elif doc.error:
                key = str(doc.error_class or doc.error)[:48]
                self._errors[key] = self._errors.get(key, 0) + 1
        return doc

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        return [self.fetch_one(r) for r in reqs]

    def report(self) -> QuotaSnapshot:
        self._snapshot.attempted_units = float(self._attempted)
        self._snapshot.confirmed_units = float(self._ok)
        self._snapshot.errors = dict(self._errors)
        if self.enabled and self._snapshot.status == "ready":
            self._snapshot.status = "checked"
        return self._snapshot

    def telemetry_dict(self) -> dict[str, Any]:
        return {
            "status": self.report().status,
            "available": self._available,
            "reason": self._snapshot.reason,
            "attempted": self._attempted,
            "ok": self._ok,
            "soft_blocked": self._soft_blocked,
            "captcha_blocked": self._captcha_blocked,
            "errors": dict(self._errors),
        }


class BrowserWafFetchProvider:
    """Tier 2.5 optional local headless/stealth browser FetchProvider ($0, Class D).

    Uses `patchright` -> `playwright` (+ `playwright-stealth`) -> `crawl4ai` Python `AsyncWebCrawler`.
    Controlled via `ENABLE_BROWSER_WAF_FALLBACK=1|0|auto` with clean CI fallback when unavailable.
    Runs AFTER `curl_cffi` and `jina_anon`/`markdown_new`, and BEFORE credit-spending `keenable`.
    """

    name = "browser_waf"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    tier = 2
    supports_batch = False

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        backend: str | None = None,
        max_urls_per_run: int = 10,
        timeout_ms: int = 18_000,
        runner_override: Any = None,
        allow_local_test: bool = False,
        resolve_dns: bool = True,
    ):
        self._runner_override = runner_override
        self._allow_local_test = allow_local_test
        self._resolve_dns = resolve_dns
        self.max_urls = max(0, min(25, int(max_urls_per_run)))
        self.timeout_ms = max(5_000, min(35_000, int(timeout_ms)))

        if runner_override is not None:
            is_en = True if enabled is None else bool(enabled)
            chosen = backend or "mock_browser"
            reason = None if is_en else "disabled_explicitly"
        else:
            is_en, chosen, reason = resolve_browser_waf_config(enabled=enabled, backend=backend)

        self.enabled = is_en
        self.backend = chosen
        self._lock = threading.Lock()
        self._attempted = 0
        self._ok = 0
        self._soft_blocked = 0
        self._captcha_blocked = 0
        self._errors: dict[str, int] = {}
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if self.enabled else "disabled",
            reason=reason,
            period_key="unmetered",
            unit_name="requests",
            daily_budget=float(self.max_urls if self.enabled else 0),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self.enabled:
            self._snapshot.status = "disabled"
            self._snapshot.daily_budget = 0.0
        else:
            self._snapshot.status = "ready"
            self._snapshot.reason = None
            self._snapshot.daily_budget = float(min(self.max_urls, 4) if mode == "smoke" else self.max_urls)
        return self._snapshot

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        if not self.enabled:
            return FetchDocument(
                url=req.url,
                final_url=req.url,
                provider=self.name,
                status="budget_exhausted",
                retryable=True,
                error=self._snapshot.reason or "browser_waf_disabled",
            )
        if not self._allow_local_test and not public_url(req.url):
            return FetchDocument(
                url=req.url,
                final_url=req.url,
                provider=self.name,
                status="http_error",
                retryable=False,
                error="unsafe_url",
                error_class="ssrf_blocked",
            )

        with self._lock:
            if self._attempted >= int(self._snapshot.daily_budget):
                return FetchDocument(
                    url=req.url,
                    final_url=req.url,
                    provider=self.name,
                    status="budget_exhausted",
                    retryable=True,
                    error="run_cap_reached",
                )
            self._attempted += 1
            res = fetch_with_browser(
                req.url,
                backend=self.backend,
                enabled=True,
                timeout_ms=self.timeout_ms,
                allow_local_test=self._allow_local_test,
                resolve_dns=self._resolve_dns,
                runner_override=self._runner_override,
            )

        doc = validate_fetched_document(res.to_fetch_document(max_chars=req.max_chars))
        with self._lock:
            if doc.status == "ok":
                self._ok += 1
            elif doc.status == "captcha_blocked":
                self._captcha_blocked += 1
            elif doc.status == "soft_blocked":
                self._soft_blocked += 1
            elif doc.error:
                key = str(doc.error_class or doc.error)[:48]
                self._errors[key] = self._errors.get(key, 0) + 1
        return doc

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        return [self.fetch_one(r) for r in reqs]

    def report(self) -> QuotaSnapshot:
        self._snapshot.attempted_units = float(self._attempted)
        self._snapshot.confirmed_units = float(self._ok)
        self._snapshot.errors = dict(self._errors)
        if self.enabled and self._snapshot.status == "ready":
            self._snapshot.status = "checked"
        return self._snapshot

    def telemetry_dict(self) -> dict[str, Any]:
        return {
            "status": self.report().status,
            "backend": self.backend,
            "reason": self._snapshot.reason,
            "attempted": self._attempted,
            "ok": self._ok,
            "soft_blocked": self._soft_blocked,
            "captcha_blocked": self._captcha_blocked,
            "errors": dict(self._errors),
        }


__all__ = [
    "BrowserWafFetchProvider",
    "CurlCffiFetchProvider",
    "HAS_CURL_CFFI",
    "WafFetchResult",
    "classify_waf_response",
    "detect_browser_backends",
    "detect_waf_vendor",
    "fetch_with_browser",
    "fetch_with_curl_cffi",
    "fetch_with_waf_fallback",
    "get_ru_ca_bundle_path",
    "is_ci_environment",
    "normalize_redirect_location",
    "redact_url",
    "resolve_browser_waf_config",
    "validate_public_url",
]
