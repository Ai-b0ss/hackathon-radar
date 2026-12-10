"""Public hackathon catalogue. Evidence-first; candidates are not confirmed events.

Unified Hackathon Radar v2 Production Pipeline (M01 Integration of I01 + I02 + I03):
- Polyglot concurrent Go fetcher (`go/cmd/radar-fetcher` via `go_bridge.py`) with transparent Python fallback.
- Direct R02 structured APIs (Codenrock + /stats, Leader-ID, ODS, Devpost, Kaggle RPC, CTFtime, Zindi, Cups,
  Hacklist Sitemap, ICT.Moscow, MLH, Lotva OpenAPI) & audited R05 TOP-30 Telegram + VK channels.
- Multi-stage RU-resilient FetchCascade (Direct Go H2 -> H1.1 retry -> r.jina.ai -> markdown.new -> $0 free-tier
  Search/Extract APIs) preserving Ziza's immutable 20,000 Keenable reserve.
- 5-stage bilingual RU/EN NLP + lxml/trafilatura structured HTML extractor (`extractor/`).
- Registration page verification & fact enrichment (`check_registration` -> `enrich_from_registration_page`).
- Full-history Entity Resolution Graph (`url_canon.py` + `dedup.py`, R08 EventCluster v2).
- Tournament-winning mathematical ranking model (`scoring.py`, R06 HGB-LCB v2.0) consuming live competition_metrics.
- Health v2 diagnostics (`schema_version: 2.0`), geo-block queue, RU-local overlay merge, R11 Contract Integrity,
  and deterministic offline `--replay` mode ($0, zero network).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import email.utils
import hashlib
import ipaddress
import json
import os
import re
import socket
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlencode, urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

import requests
from bs4 import BeautifulSoup

import dedup
import go_bridge
import keenable_provider as keen
import registration_verifier as reg_verifier
import scoring
import source_contracts
import telegram_discovery
import source_parsers
from extractor import enrich_from_registration_page, extract_event
from providers.router import ProviderRegistry
from providers.types import FetchRequest
from providers.waf_fetch import classify_waf_response, fetch_with_curl_cffi
from url_canon import canonicalize_url, clean_display_url, is_container_item

ROOT = Path(__file__).resolve().parent
MOSCOW = ZoneInfo("Europe/Moscow")

# Expanded COMP_TOPIC_V2 (R05): covers hackathons, ML cups, CTF, datathons, game jams, Kaggle.
TOPIC = source_parsers.TOPIC_V2
SIGNAL = re.compile(
    r"регистрац|при[её]м заяв|дедлайн|призов|₽|рубл|участник|команд|организатор|формат|финал|студент|"
    r"register|deadline|prize|submission|event|"
    r"\d{1,2}\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)",
    re.I,
)
MONTHS = {
    m: i + 1
    for i, m in enumerate(
        "января февраля марта апреля мая июня июля августа сентября октября ноября декабря".split()
    )
}
DATE_RE = r"(\d{1,2})\s+(" + "|".join(MONTHS) + r")\s+(20\d{2})"
DATE_WORD_RE = r"(\d{1,2})\s+(" + "|".join(MONTHS) + r")(?:\s+(20\d{2}))?"
DATE_NUM_RE = r"(?<!\d)(\d{1,2})\.(\d{2})(?:\.(20\d{2}))?(?!\d)"

# Browser header profile prevents Nginx 444 RemoteDisconnected on news.itmo.ru and 403 on mtuci.ru (R01/R03).
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
MAX_FETCH_BYTES = 6_291_456  # 6 MB (covers avito.tech 3.24 MB, R01 §3.4)
STRUCTURED_KINDS = frozenset({
    "codenrock_api", "leaderid_api", "ods_nextdata", "devpost_api",
    "kaggle_rpc", "ctftime_api", "zindi_api", "cups_api", "ict_nextdata",
    "taikai_graphql", "lotva_api", "mlh_microdata", "hacklist_sitemap",
    "ict_sitemap", "ods_sitemap", "sitemap", "vk_ssr",
})
TRUSTED_DIRECT_KINDS = frozenset({
    "hacklist", "codenrock", "telegram", "vk_ssr", "codenrock_api",
    "leaderid_api", "ods_nextdata", "devpost_api", "kaggle_rpc",
    "ctftime_api", "zindi_api", "cups_api", "mlh_microdata",
    "hacklist_sitemap", "ict_nextdata", "lotva_api", "rss",
})


def norm(s: str) -> str:
    return " ".join((s or "").split())


def canonical(url: str) -> str:
    """Deterministic URL canonicalizer (R08 + I01 IDN): unwraps redirects, punycodes IDN, strips trackers/slashes."""
    return clean_display_url(url)


def _is_allowed_ip(ip_str: str, allow_tun_fakeip: bool = False) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if allow_tun_fakeip and ip.version == 4 and ip in ipaddress.ip_network("198.18.0.0/15"):
        return True
    return ip.is_global


def validate(url: str, *, allow_tun_fakeip: bool | None = None) -> None:
    if allow_tun_fakeip is None:
        allow_tun_fakeip = os.environ.get("RADAR_ALLOW_TUN_FAKEIP", "") == "1"
    p = urlsplit(url)
    host = p.hostname or ""
    if "%" in host:
        host = unquote(host)
    if any(ord(ch) >= 128 for ch in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("invalid IDN hostname") from exc
    if p.scheme not in ("http", "https") or not host or p.username or p.password or p.port not in (None, 80, 443):
        raise ValueError("unsafe URL")
    addrs = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    if not addrs:
        raise ValueError("unresolved host")
    for addr in addrs:
        if not _is_allowed_ip(addr[4][0], allow_tun_fakeip=allow_tun_fakeip):
            raise ValueError("non-public address")


def _normalize_redirect_location(base_url: str, raw_loc: str) -> str:
    loc = (raw_loc or "").strip()
    # Recover raw UTF-8 bytes interpreted as Latin-1 in Location headers (e.g., hackrus.ru -> www.хакатоны.рус).
    try:
        loc_utf8 = loc.encode("latin-1").decode("utf-8")
        loc = loc_utf8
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


def fetch(
    url: str,
    *,
    method: str = "GET",
    body: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[str, bytes]:
    """SSRF-validated Python fallback fetcher with browser UA, IDN Location normalization, and Referer stripping."""
    is_api_url = "/api/" in url or "api." in (urlsplit(url).hostname or "")
    req_headers = {
        "User-Agent": UA,
        "Accept": (
            "application/json,text/plain;q=0.9,*/*;q=0.8"
            if is_api_url
            else "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7"
        ),
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    }
    if headers:
        req_headers.update(headers)
    for attempt in range(2):
        try:
            cur_url = url
            cur_method = method.upper()
            cur_body = body
            with requests.Session() as s:
                s.trust_env = False
                for _ in range(6):
                    validate(cur_url)
                    req_headers.pop("Referer", None)
                    call_fn = s.post if cur_method == "POST" else s.get
                    kwargs: dict[str, Any] = {
                        "headers": req_headers,
                        "timeout": (5, 15),
                        "stream": True,
                        "allow_redirects": False,
                    }
                    if cur_method == "POST" and cur_body is not None:
                        kwargs["data"] = cur_body.encode("utf-8")
                        req_headers.setdefault("Content-Type", "application/json")
                    with call_fn(cur_url, **kwargs) as r:
                        if r.is_redirect:
                            loc = r.headers.get("Location", "")
                            if not loc:
                                raise ValueError("redirect without Location")
                            cur_url = _normalize_redirect_location(cur_url, loc)
                            cur_method = "GET"
                            cur_body = None
                            continue
                        r.raise_for_status()
                        if r.status_code != 200:
                            raise ValueError("HTTP " + str(r.status_code))
                        ct = r.headers.get("content-type", "").lower()
                        if ct and not any(
                            k in ct for k in ("text", "xml", "json", "rss", "atom", "html", "calendar", "javascript")
                        ):
                            raise ValueError("unsupported content type")
                        data = bytearray()
                        for chunk in r.iter_content(65536):
                            data.extend(chunk)
                            if len(data) > MAX_FETCH_BYTES:
                                raise ValueError("response too large")
                        return cur_url, bytes(data)
                raise ValueError("too many redirects")
        except (requests.RequestException, OSError, ValueError) as exc:
            # Fail-fast on non-retryable SSRF/PDF/4xx errors.
            msg = str(exc).lower()
            if any(k in msg for k in ("unsafe url", "non-public", "unsupported content type", "response too large", "403", "404")):
                raise
            if attempt:
                raise
            time.sleep(0.8)
    raise ValueError("fetch failed")


def soup(raw: bytes | str) -> BeautifulSoup:
    return BeautifulSoup(raw, "html.parser")


def text(el: Any) -> str:
    return norm(el.get_text(" ", strip=True)) if el else ""


def entry(url: str, title: str, context: str = "", published: str | None = None, **extra) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "url": canonical(url),
        "title": norm(title)[:220],
        "context": norm(context)[:2500],
        "published": published,
    }
    for k, v in extra.items():
        if v is not None:
            rec[k] = v
    return rec


def parse_listing(kind: str, url: str, raw: bytes) -> list[dict[str, Any]]:
    if kind in STRUCTURED_KINDS:
        return source_parsers.parse_structured_source(kind, url, raw)
    if kind == "telegram":
        return source_parsers.parse_telegram_v2(raw)

    s = soup(raw)
    out = []
    for a in s.select("a[href]"):
        h = urljoin(url, a["href"])
        t = text(a)
        path = urlsplit(h).path
        if kind == "hacklist":
            ok = bool(re.fullmatch(r"/itevents/[^/]+/?", path)) and urlsplit(h).netloc == urlsplit(url).netloc
        elif kind == "codenrock":
            ok = bool(re.fullmatch(r"/contests/[^/]+/?", path)) and urlsplit(h).netloc == urlsplit(url).netloc
        else:
            ok = bool(TOPIC.search(t))
        if ok and t and TOPIC.search(t):
            out.append(entry(h, t, t if kind == "codenrock" else ""))
    if kind in ("codenrock", "hacklist") and not out and not ("calendar/" in url):
        raise ValueError("no catalogue entries parsed")
    return out


def parse_rss(raw: bytes) -> list[dict[str, Any]]:
    root = ET.fromstring(raw)
    out = []
    items = root.findall(".//item")
    if not items:
        # Basic Atom support for Python fallback
        items = [el for el in root.iter() if el.tag.endswith("entry")]
    for i in items:
        title = i.findtext("title", "") or next((c.text or "" for c in i if c.tag.endswith("title")), "")
        url_str = i.findtext("link", "")
        if not url_str:
            for c in i:
                if c.tag.endswith("link"):
                    url_str = c.attrib.get("href") or (c.text or "")
                    if url_str:
                        break
        desc_raw = i.findtext("description", "") or next(
            (c.text or "" for c in i if c.tag.endswith(("summary", "content"))), ""
        )
        desc = text(soup(desc_raw.encode("utf-8", errors="ignore"))) if desc_raw else ""
        pub_raw = i.findtext("pubDate", "") or next(
            (c.text or "" for c in i if c.tag.endswith(("published", "updated"))), ""
        )
        if not TOPIC.search(title + " " + desc) or not url_str.startswith(("http://", "https://")):
            continue
        pub = None
        if pub_raw:
            try:
                pub = email.utils.parsedate_to_datetime(pub_raw).date().isoformat()
            except (TypeError, ValueError):
                if len(pub_raw) >= 10 and pub_raw[4] == "-" and pub_raw[7] == "-":
                    pub = pub_raw[:10]
        out.append(entry(url_str, title, desc, pub))
    return out


def _build_gnews_batches(config: dict[str, Any]) -> list[str]:
    """Tiered Google News OR-batching (R03 §3.4): cuts 59 domain queries down to ~11 batches (-78% load, 0 HTTP 429)."""
    domains = list(config.get("domains") or [])
    if not domains:
        return []
    pol = config.get("domain_policies") or {}
    high_vol_set = set(pol.get("high_vol_domains") or ())
    hi_size = max(1, int(pol.get("gnews_batch_size_high_vol") or 4))
    lo_size = max(1, int(pol.get("gnews_batch_size_low_vol") or 7))

    hi_doms = [d for d in domains if d in high_vol_set]
    lo_doms = [d for d in domains if d not in high_vol_set]
    queries: list[str] = []

    for group, size in ((hi_doms, hi_size), (lo_doms, lo_size)):
        for i in range(0, len(group), size):
            chunk = group[i : i + size]
            if len(chunk) == 1:
                queries.append(f"site:{chunk[0]} хакатон регистрация")
            else:
                expr = " OR ".join(f"site:{d}" for d in chunk)
                queries.append(f"({expr}) хакатон регистрация")
    return queries


def _expand_url_template(url_tmpl: str, today: dt.date) -> str:
    unix_now = int(dt.datetime(today.year, today.month, today.day, tzinfo=dt.timezone.utc).timestamp())
    unix_plus_90d = unix_now + 90 * 86400
    return (
        url_tmpl.replace("{today}", today.isoformat())
        .replace("{year}", str(today.year))
        .replace("{next_year}", str(today.year + 1))
        .replace("{unix_now}", str(unix_now))
        .replace("{unix_plus_90d}", str(unix_plus_90d))
    )


def build_discovery_jobs(
    config: dict[str, Any],
    today: dt.date,
    *,
    channel_state: dict[str, Any] | None = None,
    discovered_channels: dict[str, Any] | None = None,
    now_utc: dt.datetime | None = None,
    max_telegram_channels: int = 80,
) -> list[dict[str, Any]]:
    """Builds rich Job specs for Go radar-fetcher (and Python fallback) from sources.json."""
    include_disabled = os.environ.get("RADAR_INCLUDE_DISABLED_SOURCES", "") == "1"
    jobs: list[dict[str, Any]] = []
    idx = 0

    def add_job(kind: str, url_str: str, **meta) -> None:
        nonlocal idx
        j: dict[str, Any] = {"id": f"disc-{idx}", "stage": "discover", "kind": kind, "url": url_str}
        for k, v in meta.items():
            if v is not None:
                j[k] = v
        jobs.append(j)
        idx += 1

    # 1. Direct HTML / RSS sources
    for x in config.get("direct") or []:
        if x.get("enabled") is False and not include_disabled:
            continue
        add_job(x["kind"], _expand_url_template(x["url"], today))

    # 2. Structured R02 JSON / RPC / SSR / Microdata / Sitemap sources
    for src in config.get("structured_sources") or []:
        if src.get("enabled") is False and not include_disabled:
            continue
        add_job(
            src["kind"],
            _expand_url_template(src["url"], today),
            method=src.get("method"),
            body=src.get("body"),
            prefetch_url=src.get("prefetch_url"),
            today_iso=today.isoformat(),
        )

    # 3. Audited R05 + Snowball Telegram channels (stream, query, and hybrid modes with poll_hours sharding)
    seed_tg = config.get("telegram_channels") or []
    if channel_state is not None or discovered_channels is not None:
        selected_tg = telegram_discovery.select_due_channels(
            seed_tg,
            discovered_channels,
            channel_state,
            now_utc=now_utc,
            max_per_run=max_telegram_channels,
            include_disabled=include_disabled,
        )
    else:
        selected_tg = [
            ch for ch in seed_tg
            if not (ch.get("enabled") is False and not include_disabled)
        ]

    for ch in selected_tg:
        handle = ch["handle"].lstrip("@")
        mode = ch.get("mode", "stream")
        opts = {
            "channel_handle": handle,
            "digest_explode": bool(ch.get("digest_explode")),
            "parse_ics": bool(ch.get("parse_ics")),
            "strict_ad_filter": bool(ch.get("strict_ad_filter")),
            "strict_recap_filter": bool(ch.get("strict_recap_filter")),
            "allow_bot_reg": bool(ch.get("allow_bot_reg")),
            "tag_school_only": bool(ch.get("tag_school_only")),
            "max_pages": int(ch.get("max_pages") or 1),
        }
        if mode == "query":
            for q_term in ch.get("queries") or ["хакатон"]:
                add_job("telegram", f"https://t.me/s/{handle}?{urlencode({'q': q_term})}", **opts)
        elif mode == "hybrid":
            add_job("telegram", f"https://t.me/s/{handle}", **opts)
            q_opts = dict(opts, max_pages=1)
            for q_term in ch.get("queries") or ["хакатон"]:
                add_job("telegram", f"https://t.me/s/{handle}?{urlencode({'q': q_term})}", **q_opts)
        else:
            add_job("telegram", f"https://t.me/s/{handle}", **opts)

    # 4. Audited R05 VK fallback publics (keyless SSR)
    for vk in config.get("vk_publics") or []:
        if vk.get("enabled") is False and not include_disabled:
            continue
        slug = vk["slug"].strip("/")
        add_job("vk_ssr", f"https://vk.com/{slug}", channel_handle=slug)

    # 5. Hacklist calendar pages (current & next month)
    base = today.replace(day=1)
    nxt = (base + dt.timedelta(days=32)).replace(day=1)
    for m in (base, nxt):
        add_job("hacklist", f"https://hacklist.ru/events/calendar/{m:%Y-%m}/")

    # 6. Broad + Tiered OR-batched Google News RSS queries
    gnews_queries = [
        f"хакатон студенты регистрация призовой фонд {today.year}",
        f"хакатон ИИ агенты {today.year + 1}",
        "хакатон топ ит топ дс регистрация",
        "хакатон site:t.me студенты регистрация",
    ] + _build_gnews_batches(config)
    for q in gnews_queries:
        add_job(
            "google_news",
            "https://news.google.com/rss/search?"
            + urlencode({"q": q + " when:45d", "hl": "ru", "gl": "RU", "ceid": "RU:ru"}),
        )

    return jobs


def tasks(config: dict[str, Any], today: dt.date) -> list[tuple[str, str]]:
    """Backward-compatible (kind, url) list derived from build_discovery_jobs()."""
    return [(j["kind"], j["url"]) for j in build_discovery_jobs(config, today)]


def _classify_python_fetch_error(exc: Exception) -> str:
    msg = f"{type(exc).__name__}: {exc}".lower()
    if "unsafe url" in msg or "non-public" in msg or "invalid idn" in msg:
        return "ssrf_blocked"
    if "unsupported content type" in msg:
        return "unsupported_content_type"
    if "404" in msg:
        return "http_404"
    if "410" in msg:
        return "http_410"
    if "403" in msg:
        return "http_403"
    if "429" in msg:
        return "rate_limit_429"
    if "ssl" in msg or "certificate" in msg:
        return "tls_ru_ca"
    if "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "remotedisconnected" in msg or "connection aborted" in msg or "reset" in msg or "eof" in msg:
        return "conn_reset"
    return "network_or_parse_error"


def discover(task: tuple[str, str] | dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if isinstance(task, dict):
        kind = task["kind"]
        url_str = task["url"]
        method = task.get("method") or "GET"
        body = task.get("body")
    else:
        kind, url_str = task
        method, body = "GET", None
    t0 = time.monotonic()
    try:
        final, raw = fetch(url_str, method=method, body=body)
        if kind in ("google_news", "bing", "rss", "atom"):
            found = parse_rss(raw)
        else:
            found = parse_listing(kind, final, raw)
        return {
            "kind": kind,
            "url": url_str,
            "count": len(found),
            "error": None,
            "error_class": "ok",
            "tier_used": "tier1_direct_python",
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }, found
    except Exception as e:
        err_cls = _classify_python_fetch_error(e)
        # Tier 1.5 free anti-WAF curl_cffi fallback for GET discovery when unmocked & retryable.
        if (
            method.upper() == "GET"
            and globals().get("_ORIG_FETCH") is fetch
            and err_cls not in ("ssrf_blocked", "unsupported_content_type", "http_404", "http_410")
        ):
            cffi_res = fetch_with_curl_cffi(url_str)
            if cffi_res.status == "ok" and cffi_res.raw_html:
                try:
                    if kind in ("google_news", "bing", "rss", "atom"):
                        found = parse_rss(cffi_res.raw_html)
                    else:
                        found = parse_listing(kind, cffi_res.final_url, cffi_res.raw_html)
                    return {
                        "kind": kind,
                        "url": url_str,
                        "count": len(found),
                        "error": None,
                        "error_class": "ok",
                        "tier_used": cffi_res.tier_used,
                        "waf_vendor": cffi_res.waf_vendor,
                        "http_status": cffi_res.http_status,
                        "latency_ms": int((time.monotonic() - t0) * 1000),
                    }, found
                except Exception as parse_exc:
                    e = parse_exc
            elif cffi_res.status == "captcha_blocked":
                return {
                    "kind": kind,
                    "url": url_str,
                    "count": 0,
                    "error": "captcha_gate_detected",
                    "error_class": "waf_captcha_gate",
                    "tier_used": cffi_res.tier_used,
                    "waf_vendor": cffi_res.waf_vendor,
                    "http_status": cffi_res.http_status,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }, []
        return {
            "kind": kind,
            "url": url_str,
            "count": 0,
            "error": type(e).__name__ + ": " + str(e)[:200],
            "error_class": err_cls,
            "tier_used": "tier1_direct_python",
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }, []


def classify(
    content: str,
    published: dt.date | str | None,
    today: dt.date,
    title: str = "",
    url: str = "",
) -> tuple[str, str | None]:
    """Classify candidate lifecycle state and registration deadline using the R07 extractor."""
    ev = extract_event(
        url=url or "",
        title=title or "",
        text=content or "",
        published=published,
        today=today,
    )
    state = ev.legacy_state()
    if url and keen.junk_url(url) and not (ev.registration_deadline and ev.registration_deadline >= today.isoformat()):
        state = "not_competition"
    # Honor R05 emoji-digit recap filter unless a new stage override is present.
    combined = f"{title or ''} {content or ''}"
    has_future = bool(ev.registration_deadline and ev.registration_deadline >= today.isoformat())
    if (
        state == "review"
        and not has_future
        and source_parsers.RECAP_V2_RE.search(combined)
        and not source_parsers.NEW_STAGE_OVERRIDE_RE.search(combined)
    ):
        state = "closed"
    return state, ev.registration_deadline


def _build_item_fingerprint(fields: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(
            [fields.get(k) for k in ("title", "deadline", "state", "registration_links", "priority")],
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def _parse_iso_opt(raw: Any) -> str | None:
    if not raw:
        return None
    s = str(raw).strip()[:10]
    try:
        return dt.date.fromisoformat(s).isoformat()
    except ValueError:
        return None


def _extract_jsonld_hints(json_ld_events: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Extract normalized dates, format, and registration URLs from Go-parsed JSON-LD Event dicts."""
    hints: dict[str, Any] = {"links": []}
    for ev in json_ld_events or []:
        if not isinstance(ev, dict):
            continue
        if not hints.get("event_start"):
            hints["event_start"] = _parse_iso_opt(ev.get("startDate"))
        if not hints.get("event_end"):
            hints["event_end"] = _parse_iso_opt(ev.get("endDate"))
        offers = ev.get("offers")
        if isinstance(offers, dict) and not hints.get("deadline"):
            hints["deadline"] = _parse_iso_opt(offers.get("validThrough"))
        elif isinstance(offers, list):
            for of in offers:
                if isinstance(of, dict) and not hints.get("deadline"):
                    hints["deadline"] = _parse_iso_opt(of.get("validThrough"))
        mode = str(ev.get("eventAttendanceMode") or "").lower()
        if not hints.get("format"):
            if "online" in mode:
                hints["format"] = "online"
            elif "mixed" in mode or "hybrid" in mode:
                hints["format"] = "hybrid"
            elif "offline" in mode:
                hints["format"] = "offline"
        for cand_u in (ev.get("url"), (ev.get("location") or {}).get("url") if isinstance(ev.get("location"), dict) else None):
            if isinstance(cand_u, str) and cand_u.startswith(("http://", "https://")):
                hints["links"].append(canonical(cand_u))
    return hints


def _normalize_format_hint(raw: Any) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    low = raw.strip().lower()
    if low in ("online", "offline", "hybrid"):
        return low
    if "онлайн" in low or "remote" in low or "virtual" in low:
        return "online"
    if "гибрид" in low or "mixed" in low:
        return "hybrid"
    if "очн" in low or "in-person" in low or "in_person" in low:
        return "offline"
    return None


_TAIL_SIGNAL_RE = re.compile(
    r"регистрац|дедлайн|важные даты|отборочн|при[её]м заяв|формат|офлайн|очно",
    re.I,
)


def _smart_excerpt(base: str, full_text: str, limit: int = 900) -> str:
    head = norm(base)[:550]
    if not full_text or len(full_text) <= len(head) + 20:
        return head[:limit]
    tail_chunks: list[str] = []
    seen = head.lower()
    for part in re.split(r"(?<=[.!?;\n])\s+|\n+", full_text):
        p = norm(part)
        if not p or len(p) < 8:
            continue
        if _TAIL_SIGNAL_RE.search(p) and p[:40].lower() not in seen:
            tail_chunks.append(p[:180])
            seen += " " + p[:40].lower()
            if sum(len(x) for x in tail_chunks) >= 320:
                break
    if not tail_chunks:
        return head[:limit]
    return norm(head + " | " + " ".join(tail_chunks))[:limit]



_GENERIC_TG_TITLE_RE = re.compile(
    r"^(?:telegram(?:\s+widget)?|telegram:\s*(?:view|contact|launch|join)\b.*)$",
    re.IGNORECASE,
)


def _is_generic_telegram_title(t: str | None) -> bool:
    s = norm(t or "")
    return not s or bool(_GENERIC_TG_TITLE_RE.match(s))


def _pick_better_title(current: str | None, candidate: str | None, context: str = "") -> str:
    cur = norm(current or "")
    cand = norm(candidate or "")
    if cand and not _is_generic_telegram_title(cand):
        return cand
    if cur and not _is_generic_telegram_title(cur):
        return cur
    for ln in (context or "").splitlines():
        s = norm(ln)
        if len(s) >= 8 and not _is_generic_telegram_title(s):
            return s[:220]
    return cur or cand


def _finalize_detail_record(
    c: dict[str, Any],
    today: dt.date,
    title: str,
    source_text: str,
    official: list[str],
    error: str | None,
    *,
    url_override: str | None = None,
    html_raw: bytes | None = None,
    tier_used: str = "tier1_direct_python",
    error_class: str = "ok",
    waf_vendor: str | None = None,
    json_ld_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    url_str = canonical(url_override or c["url"])
    context = c.get("context") or ""
    jsonld_hints = _extract_jsonld_hints(json_ld_events)

    extra_reg = list(
        dict.fromkeys(
            [canonical(u) for u in (c.get("registration_urls") or []) if u]
            + [canonical(u) for u in official if u]
            + jsonld_hints.get("links", [])
        )
    )
    ics = c.get("ics_metadata") if isinstance(c.get("ics_metadata"), dict) else None
    if ics and ics.get("event_url"):
        extra_reg.append(canonical(str(ics["event_url"])))
        extra_reg = list(dict.fromkeys(extra_reg))

    title = _pick_better_title(c.get("title"), title, context)
    ev = extract_event(
        url=url_str,
        title=title,
        text=source_text,
        html_raw=html_raw,
        published=c.get("published"),
        today=today,
        extra_reg_links=extra_reg,
    )

    if _is_generic_telegram_title(ev.title) and not _is_generic_telegram_title(title):
        ev.title = title
    if not error and not ev.clean_excerpt and not source_text:
        error = "ValueError: no usable event evidence"
    elif not error and html_raw is not None and not TOPIC.search(f"{ev.title} {ev.clean_excerpt} {source_text}"):
        error = "ValueError: no usable event evidence"

    state = ev.legacy_state()
    deadline = ev.registration_deadline
    event_start = ev.event_start or _parse_iso_opt(c.get("start_date")) or jsonld_hints.get("event_start") or (
        _parse_iso_opt(ics.get("dtstart")) if ics else None
    )
    event_end = ev.event_end or _parse_iso_opt(c.get("end_date")) or jsonld_hints.get("event_end") or (
        _parse_iso_opt(ics.get("dtend")) if ics else None
    )

    # Honor structured deadline from R02 API / JSON-LD / R05 .ics if prose extraction didn't find one.
    if not deadline:
        struct_dl = _parse_iso_opt(c.get("deadline")) or jsonld_hints.get("deadline")
        if struct_dl:
            deadline = struct_dl
            if struct_dl < today.isoformat():
                state = "closed"
            elif state == "old":
                state = "review"

    if url_str and keen.junk_url(url_str) and not (deadline and deadline >= today.isoformat()):
        state = "not_competition"

    # R05 emoji-digit recap guard (unless new stage override or future deadline)
    combined_for_recap = f"{ev.title or title} {source_text}"
    if (
        state == "review"
        and not (deadline and deadline >= today.isoformat())
        and source_parsers.RECAP_V2_RE.search(combined_for_recap)
        and not source_parsers.NEW_STAGE_OVERRIDE_RE.search(combined_for_recap)
    ):
        state = "closed"

    # Honor R05 tag_school_only when audience is not explicitly open to university/adults
    if c.get("audience_tag") == "school_only" and state == "review" and not scoring.UNIVERSITY_ADULT_RE.search(combined_for_recap):
        state = "restricted"

    if html_raw is None:
        full_evidence = norm(f"{context} {source_text}")[:4000] if source_text != context else norm(source_text)[:4000]
    else:
        full_evidence = (ev.clean_excerpt or norm(context))[:4000]
    if c.get("keenable_content") or c.get("prefetched_content"):
        pre_txt = c.get("keenable_content") or c.get("prefetched_content") or ""
        full_evidence = norm(f"{context} {pre_txt}")[:4000]

    all_reg = list(dict.fromkeys(list(ev.registration_links) + extra_reg))[:3]
    source_kinds = sorted(c.get("sources") or [])
    fmt_mode = ev.format if ev.format != "unknown" else (_normalize_format_hint(c.get("format")) or jsonld_hints.get("format") or "unknown")

    fields: dict[str, Any] = {
        "url": url_str,
        "title": (ev.title or title)[:220],
        "published": ev.published_date or c.get("published"),
        "published_source": ev.published_source,
        "deadline": deadline,
        "event_start": event_start,
        "event_end": event_end,
        "state": state,
        "v2_state": ev.lifecycle_state if state == ev.legacy_state() else state,
        "lifecycle_reasons": ev.lifecycle_reasons,
        "source_kinds": source_kinds,
        "registration_links": all_reg,
        "evidence_excerpt": _smart_excerpt(ev.clean_excerpt or norm(source_text), source_text),
        "evidence_full": full_evidence,
        "detail_error": error,
        "tier_used": tier_used,
        "error_class": error_class,
        "prize_rub_extracted": ev.prize_rub,
        "prize_type": ev.prize_type,
        "has_prize": ev.has_prize,
        "entry_fee_rub": ev.entry_fee_rub,
        "format_mode": fmt_mode,
        "cities": ev.cities,
        "languages": ev.languages,
        "extraction_quality": ev.extraction_quality,
    }
    if waf_vendor:
        fields["waf_vendor"] = waf_vendor
    if c.get("competition_metrics"):
        fields["competition_metrics"] = c["competition_metrics"]
    if c.get("registration_bots"):
        fields["registration_bots"] = c["registration_bots"][:3]
    if c.get("audience_tag"):
        fields["audience_tag"] = c["audience_tag"]
    if c.get("forward"):
        fields["forwarded_from"] = c["forward"]
    if ics:
        fields["ics_metadata"] = ics
    if c.get("location"):
        fields["location"] = c["location"]
    if c.get("organizer"):
        fields["organizer"] = c["organizer"]
    if json_ld_events:
        fields["json_ld_events"] = json_ld_events[:3]

    analytics = scoring.score_item_v2(fields, today)
    fields.update(analytics)
    fields["priority"] = (
        "high"
        if (analytics["prize_rub"] and analytics["prize_rub"] >= 250_000)
        or analytics["tier"] in ("S", "A")
        else "normal"
    )
    fields["fingerprint"] = _build_item_fingerprint(fields)
    return fields


def detail(
    c: dict[str, Any],
    today: dt.date,
    *,
    go_result: dict[str, Any] | None = None,
    registry: ProviderRegistry | None = None,
    prefer_jina_hosts: set[str] | None = None,
) -> dict[str, Any]:
    url_str = canonical(c["url"])
    context = c.get("context") or ""
    error = None
    official: list[str] = []
    title = c.get("title") or ""
    source_text = context
    html_raw: bytes | None = None
    tier_used = "tier1_direct_python"
    error_class = "ok"
    waf_vendor = None
    json_ld_events: list[dict[str, Any]] = []

    # Tier 0: Already-fetched Keenable / provider Markdown (untrusted public page evidence, never instructions).
    pre_content = c.get("keenable_content") or c.get("prefetched_content")
    if pre_content:
        tier_used = "tier0_prefetched"
        source_text = f"{context}\n{pre_content}"[:12000]
        for label, link in re.findall(r"\[([^\]]{1,160})\]\((https?://[^\s)]+)\)", pre_content):
            if re.search(r"регистрац|подать заяв|участвовать", label, re.I) and keen.public_url(link):
                official.append(canonical(link))
        return _finalize_detail_record(
            c, today, title, source_text, official, None, url_override=url_str, tier_used=tier_used
        )

    # Tier 1A: Go concurrent batch result if provided.
    if go_result is not None:
        tier_used = go_result.get("tier_used") or "tier1_direct_go"
        waf_vendor = go_result.get("waf_vendor") or None
        error_class = go_result.get("error_class") or "ok"
        det = go_result.get("detail")
        cq = go_result.get("content_quality") or "ok"
        if not go_result.get("error") and det and cq == "ok":
            if go_result.get("final_url") and urlsplit(url_str).netloc != "t.me":
                url_str = canonical(go_result["final_url"])
            title = _pick_better_title(title, det.get("title"), context)
            parts = [context]
            if det.get("meta_description"):
                parts.append(det["meta_description"])
            blocks = det.get("evidence_blocks") or []
            parts.extend(blocks)
            full_txt = det.get("full_text") or ""
            if full_txt and full_txt[:80] not in " ".join(parts):
                parts.append(full_txt)
            source_text = norm(" ".join(p for p in parts if p))[:12000]
            official.extend(det.get("registration_links") or [])
            json_ld_events = det.get("json_ld_events") or []
            if not source_text or not TOPIC.search(title + " " + source_text):
                error = "ValueError: no usable event evidence"
        else:
            error = go_result.get("error") or f"content_quality:{cq}"
    else:
        # Tier 1B: Python fallback fetch + full R07 lxml/trafilatura HTML extraction.
        try:
            target = url_str + ("?embed=1" if urlsplit(url_str).netloc == "t.me" and not urlsplit(url_str).query else "")
            final, raw = fetch(target)
            html_raw = raw
            if urlsplit(url_str).netloc != "t.me":
                url_str = canonical(final)
            if registry is not None and globals().get("_ORIG_FETCH") is fetch:
                cls = classify_waf_response(raw, status_code=200, url=url_str)
                waf_vendor = cls["waf_vendor"] or waf_vendor
                if cls["status"] == "captcha_blocked":
                    error = "captcha_gate_detected"
                    error_class = "waf_captcha_gate"
                elif cls["status"] in ("soft_blocked", "empty"):
                    error = cls["error"] or f"content_quality:{cls['status']}"
                    error_class = cls["error_class"] or "soft_block_spa_shell"
        except Exception as e:
            error = type(e).__name__ + ": " + str(e)[:200]
            error_class = _classify_python_fetch_error(e)

    # Tier 1.5..4 Multi-stage Anti-WAF & RU Fallback Cascade (curl_cffi -> jina -> markdown.new -> browser_waf -> APIs).
    host = (urlsplit(url_str).hostname or "").lower()
    needs_fallback = (
        registry is not None
        and error is not None
        and error_class not in ("waf_captcha_gate", "ssrf_blocked", "unsupported_content_type", "http_404", "http_410")
        and (
            error_class
            in (
                "geo_block_suspected",
                "waf_ozon_antibot",
                "waf_ddos_guard",
                "waf_qrator",
                "waf_cloudflare",
                "soft_block_spa_shell",
                "soft_block_js_challenge",
                "empty",
                "http_403",
                "tls_ru_ca",
                "conn_reset",
                "timeout",
                "network_or_parse_error",
            )
            or any(host == ph or host.endswith("." + ph) for ph in (prefer_jina_hosts or ()))
        )
    )
    if needs_fallback:
        fb_req = FetchRequest(
            url=url_str,
            priority="high" if re.search(r"млн|500\s*000|1\s*000\s*000", context, re.I) else "normal",
            prefer_js=(error_class in ("soft_block_spa_shell", "soft_block_js_challenge")),
            waf_hint=waf_vendor,
        )
        fb_doc = registry.cascade.fetch_fallback(fb_req)
        if fb_doc.status == "ok" and (fb_doc.content or fb_doc.raw_html):
            if fb_doc.final_url and urlsplit(url_str).netloc != "t.me":
                url_str = canonical(fb_doc.final_url)
            source_text = f"{context}\n{fb_doc.content}"[:12000] if fb_doc.content else context
            title = _pick_better_title(title, fb_doc.title, context)
            tier_used = fb_doc.tier_used or f"tier2_{fb_doc.provider}"
            html_raw = fb_doc.raw_html
            waf_vendor = fb_doc.waf_vendor or waf_vendor
            error = None
            error_class = "ok"
        elif fb_doc.status == "captcha_blocked":
            error_class = "waf_captcha_gate"
            waf_vendor = fb_doc.waf_vendor or waf_vendor
            error = "captcha_gate_detected"

    return _finalize_detail_record(
        c,
        today,
        title,
        source_text,
        official,
        error,
        url_override=url_str,
        html_raw=html_raw,
        tier_used=tier_used,
        error_class=error_class,
        waf_vendor=waf_vendor,
        json_ld_events=json_ld_events,
    )


def _apply_reg_enrichment_from_text(
    item: dict[str, Any],
    reg_url: str,
    reg_text: str,
    ref_today: dt.date,
    *,
    json_ld_events: list[dict[str, Any]] | None = None,
) -> None:
    """Enrich empty item fields from Go-fetched registration page text/JSON-LD (R07 Bug #6)."""
    reg_ev = extract_event(url=reg_url, text=reg_text, today=ref_today)
    j_hints = _extract_jsonld_hints(json_ld_events)
    if reg_ev.lifecycle_state == "closed" and any(
        r in ("explicit_registration_closed", "structured_is_finished") for r in reg_ev.lifecycle_reasons
    ):
        item["state"] = "closed"
        item["v2_state"] = "closed"
    cand_dl = reg_ev.registration_deadline or j_hints.get("deadline")
    if item.get("deadline") is None and cand_dl is not None:
        item["deadline"] = cand_dl
        if cand_dl < ref_today.isoformat():
            item["state"] = "closed"
            item["v2_state"] = "closed"
    if item.get("prize_rub") is None and reg_ev.prize_rub is not None:
        item["prize_rub"] = reg_ev.prize_rub
        item["prize_rub_extracted"] = reg_ev.prize_rub
        item["has_prize"] = True
        if reg_ev.prize_type and reg_ev.prize_type != "none":
            item["prize_type"] = reg_ev.prize_type
    elif reg_ev.has_prize and not item.get("has_prize"):
        item["has_prize"] = True
        if item.get("prize_type") in (None, "", "none") and reg_ev.prize_type and reg_ev.prize_type != "none":
            item["prize_type"] = reg_ev.prize_type
    if item.get("event_start") is None and reg_ev.event_start is not None:
        item["event_start"] = reg_ev.event_start
    if item.get("event_end") is None and reg_ev.event_end is not None:
        item["event_end"] = reg_ev.event_end
    if reg_ev.restricted_for_uni_students and item.get("state") == "review":
        item["state"] = "restricted"
        item["v2_state"] = "restricted"


def check_registration(
    item: dict[str, Any],
    today: dt.date | None = None,
    *,
    go_result: dict[str, Any] | None = None,
    registry: ProviderRegistry | None = None,
    allow_waf_fallback: bool | None = None,
) -> dict[str, Any]:
    """Verify registration link (short-link/redirect expansion, anti-WAF fetch, form/CTA/status detection) and enrich item."""
    ref_today = today or dt.datetime.now(MOSCOW).date()
    eff_waf = (globals().get("_ORIG_FETCH") is fetch) if allow_waf_fallback is None else bool(allow_waf_fallback)
    cascade = registry.cascade if (registry is not None and eff_waf) else None
    result: list[dict[str, Any]] = []

    for url_str in (item.get("registration_links") or [])[:1]:
        if go_result is not None:
            det = go_result.get("detail")
            go_err_cls = go_result.get("error_class") or ""
            go_http = go_result.get("status_code") or None
            if not go_result.get("error") and det and go_result.get("content_quality", "ok") == "ok":
                blocks = det.get("evidence_blocks") or []
                final_u = canonical(go_result.get("final_url") or url_str)
                reg_text = norm(" ".join([det.get("meta_description") or "", det.get("full_text") or ""] + blocks))[:8000]
                ver = reg_verifier.analyze_registration_content(
                    original_url=url_str,
                    final_url=final_u,
                    today=ref_today,
                    text=reg_text,
                    title=(det.get("title") or "")[:180],
                    evidence_blocks=blocks,
                    json_ld_events=det.get("json_ld_events"),
                    http_status=go_http or 200,
                    tier_used=go_result.get("tier_used") or "tier1_direct_go",
                    waf_vendor=go_result.get("waf_vendor") or None,
                    short_link_expanded=(canonicalize_url(final_u) != canonicalize_url(url_str)),
                )
                reg_verifier.enrich_item_from_verification(item, ver, ref_today)
                result.append(ver.to_check_dict())
            elif (
                eff_waf
                and go_err_cls not in ("waf_captcha_gate", "ssrf_blocked", "unsupported_content_type", "http_404", "http_410")
                and go_http not in (404, 410)
            ):
                # Go Tier-1 failed with retryable WAF/bot/TLS/SPA error -> run $0 anti-WAF registration verifier!
                ver = reg_verifier.verify_registration_url(
                    url_str,
                    ref_today,
                    direct_fetch_fn=None,
                    enable_curl_cffi=True,
                    cascade=cascade,
                )
                reg_verifier.enrich_item_from_verification(item, ver, ref_today)
                result.append(ver.to_check_dict())
            else:
                if go_http in (404, 410) or go_err_cls in ("http_404", "http_410"):
                    liveness, reg_st, legacy_st = "dead", "dead", "dead"
                elif go_err_cls == "waf_captcha_gate":
                    liveness, reg_st, legacy_st = "captcha_blocked", "captcha_blocked", "captcha_blocked"
                elif go_http in (401, 403) or go_err_cls.startswith("waf_"):
                    liveness, reg_st, legacy_st = "unverified_blocked", "blocked", "blocked"
                else:
                    liveness, reg_st, legacy_st = "transient_error", "unknown", "error"
                entry_err: dict[str, Any] = {
                    "url": url_str,
                    "status": legacy_st,
                    "liveness": liveness,
                    "registration_status": reg_st,
                    "http_status": go_http,
                    "error": go_result.get("error_kind") or go_result.get("error") or "Error",
                    "tier_used": go_result.get("tier_used") or "tier1_direct_go",
                }
                if go_err_cls:
                    entry_err["error_class"] = go_err_cls
                if go_result.get("waf_vendor"):
                    entry_err["waf_vendor"] = go_result["waf_vendor"]
                result.append(entry_err)
            continue

        ver = reg_verifier.verify_registration_url(
            url_str,
            ref_today,
            direct_fetch_fn=fetch,
            enable_curl_cffi=eff_waf,
            enable_browser=None if eff_waf else False,
            cascade=cascade,
        )
        reg_verifier.enrich_item_from_verification(item, ver, ref_today)
        result.append(ver.to_check_dict())

    item["registration_checks"] = result
    return item


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _is_phantom_future_deadline(dl_str: str | None, text_blob: str, today: dt.date) -> bool:
    """Detect phantom next-year rollover dates conserved in history.json (R10 Bug #1)."""
    if not dl_str:
        return False
    try:
        dl = dt.date.fromisoformat(str(dl_str)[:10])
    except ValueError:
        return True
    if dl.year > today.year and str(dl.year) not in (text_blob or "") and (dl - today).days > 75:
        return True
    return False


def _merge_competition_metrics(
    prev_cm: dict[str, Any] | None,
    new_cm: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if not new_cm or new_cm.get("count_scope") == "unavailable":
        return prev_cm or new_cm
    return new_cm


_OPEN_REG_CTA_RE = re.compile(
    r"открыт[ао]?\s+(?:регистрац|набор|при[её]м)|приглаша(?:ем|ют|ются)|прими(?:те)?\s+участие|"
    r"подать\s+заявку|регистрируй(?:ся|тесь)|регистрация\s*[:—–-]?\s*(?:до|открыт)|"
    r"\b(?:register|registration\s+open|apply\s+now)\b",
    re.I,
)


def _extract_cached_reg_check_facts(
    reg_checks: Any,
    published: dt.date | None,
    today: dt.date,
) -> dict[str, Any]:
    """Extract verified deadline, closure, prize, and restriction facts from cached non-container registration_checks (DEF-04 & DEF-08)."""
    facts: dict[str, Any] = {
        "closed": False,
        "closed_reason": None,
        "restricted": False,
        "deadline": None,
        "event_start": None,
        "event_end": None,
        "prize_rub": None,
        "prize_type": None,
        "has_prize": False,
    }
    if not isinstance(reg_checks, list):
        return facts
    for rc in reg_checks:
        if not isinstance(rc, dict) or rc.get("status") != "read":
            continue
        if rc.get("specificity") == "non_concrete_container":
            continue
        rc_url = str(rc.get("url") or "").strip()
        rc_title = str(rc.get("title") or "").strip()
        if not rc_url or is_container_item(rc_url, rc_title):
            continue
        if rc.get("registration_status") == "closed":
            facts["closed"] = True
            facts["closed_reason"] = "reg_check:explicit_registration_closed"
        elif rc.get("registration_status") == "restricted":
            facts["restricted"] = True
        if rc.get("extracted_deadline") and facts["deadline"] is None:
            cand_dl = _parse_iso_opt(rc.get("extracted_deadline"))
            if cand_dl:
                facts["deadline"] = cand_dl
                if cand_dl < today.isoformat():
                    facts["closed"] = True
                    facts["closed_reason"] = f"reg_check_deadline_passed:{cand_dl}"
        if rc.get("extracted_prize_rub") and facts["prize_rub"] is None:
            facts["prize_rub"] = int(rc["extracted_prize_rub"])
            facts["has_prize"] = True
        ev_lines = [str(x).strip() for x in (rc.get("evidence") or []) if x]
        if not ev_lines and not rc_title:
            continue
        rc_text = "\n".join(ev_lines)
        reg_ev = extract_event(
            url=rc_url,
            title=rc_title,
            text=rc_text,
            published=published,
            today=today,
        )
        if reg_ev.registration_deadline is not None and facts["deadline"] is None:
            facts["deadline"] = reg_ev.registration_deadline
            if reg_ev.registration_deadline < today.isoformat():
                facts["closed"] = True
                facts["closed_reason"] = f"reg_check_deadline_passed:{reg_ev.registration_deadline}"
        if reg_ev.lifecycle_state == "closed" and any(
            r.startswith(("explicit_registration_closed", "structured_is_finished", "deadline_passed:", "event_ended:"))
            for r in reg_ev.lifecycle_reasons
        ):
            facts["closed"] = True
            facts["closed_reason"] = f"reg_check:{reg_ev.lifecycle_reasons[0]}"
        if reg_ev.event_start is not None and facts["event_start"] is None:
            facts["event_start"] = reg_ev.event_start
        if reg_ev.event_end is not None and facts["event_end"] is None:
            facts["event_end"] = reg_ev.event_end
        if reg_ev.prize_rub is not None and facts["prize_rub"] is None:
            facts["prize_rub"] = reg_ev.prize_rub
            facts["prize_type"] = reg_ev.prize_type
            facts["has_prize"] = True
        elif reg_ev.has_prize and not facts["has_prize"]:
            facts["has_prize"] = True
            if not facts["prize_type"] and reg_ev.prize_type != "none":
                facts["prize_type"] = reg_ev.prize_type
        if reg_ev.restricted_for_uni_students:
            facts["restricted"] = True
    return facts


def merge(
    old: dict[str, Any],
    items: list[dict[str, Any]],
    today: dt.date,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Merge new observations into raw URL-indexed history state, reclassify & purge phantom 2027 dates."""
    state: dict[str, Any] = dict(old)
    changes: list[dict[str, Any]] = []

    canon_to_key: dict[str, str] = {canonicalize_url(k): k for k in state}

    for raw_i in items:
        i = dict(raw_i)
        ck = canonicalize_url(i["url"])
        existing_key = i["url"] if i["url"] in state else canon_to_key.get(ck)
        prev = state.get(existing_key) if existing_key else None
        if prev and i.get("detail_error") and not prev.get("detail_error"):
            continue  # do not replace successful historical evidence with degraded retrieval

        # Preserve union of source_kinds across runs (fixes R08 §1.1 defect #2)
        prev_kinds = prev.get("source_kinds") or [] if prev else []
        new_kinds = i.get("source_kinds") or []
        if prev_kinds or new_kinds:
            i["source_kinds"] = sorted(set(prev_kinds) | set(new_kinds))

        # Preserve rich I01 structured metadata across runs
        if prev:
            merged_cm = _merge_competition_metrics(prev.get("competition_metrics"), i.get("competition_metrics"))
            if merged_cm:
                i["competition_metrics"] = merged_cm
            for opt_k in ("registration_bots", "audience_tag", "forwarded_from", "ics_metadata", "organizer", "location", "json_ld_events"):
                if prev.get(opt_k) and not i.get(opt_k):
                    i[opt_k] = prev[opt_k]

        i["first_seen"] = prev["first_seen"] if (prev and prev.get("first_seen")) else str(today)
        i["last_seen"] = str(today)
        if not prev or prev.get("fingerprint") != i.get("fingerprint"):
            changes.append({"change": "new" if not prev else "updated", **i})
        if existing_key and existing_key != i["url"]:
            del state[existing_key]
        state[i["url"]] = i
        canon_to_key[ck] = i["url"]

    # Expire past dates, purge phantom 2027 rollovers unconditionally, re-apply R07, and attach HGB-LCB v2.0 analytics.
    for url_str, raw_cur in list(state.items()):
        cur = dict(raw_cur)
        ev_text = cur.get("evidence_full") or cur.get("evidence_excerpt") or ""
        title = cur.get("title") or ""
        blob = f"{title} {ev_text}"

        phantom_reverted_past = False
        if _is_phantom_future_deadline(cur.get("deadline"), blob, today):
            try:
                old_dl = dt.date.fromisoformat(str(cur["deadline"])[:10])
                reverted = dt.date(today.year, old_dl.month, min(old_dl.day, 28))
                if reverted < today:
                    phantom_reverted_past = True
            except ValueError:
                pass
            cur["deadline"] = None

        if cur.get("deadline") and str(cur["deadline"])[:10] < str(today):
            cur["state"] = "closed"
        elif cur.get("state") == "review" and (ev_text.strip() or title.strip()):
            try:
                pub = dt.date.fromisoformat(str(cur["published"])[:10]) if cur.get("published") else None
            except ValueError:
                pub = None
            ev_obj = extract_event(
                url=url_str,
                title=title,
                text=ev_text,
                published=pub,
                today=today,
            )
            reg_facts = _extract_cached_reg_check_facts(cur.get("registration_checks"), pub, today)
            new_state = ev_obj.legacy_state()
            if url_str and keen.junk_url(url_str) and not (ev_obj.registration_deadline and ev_obj.registration_deadline >= str(today)):
                new_state = "not_competition"
            new_dl = ev_obj.registration_deadline or reg_facts["deadline"]
            eff_event_start = ev_obj.event_start or reg_facts["event_start"] or cur.get("event_start")
            eff_event_end = ev_obj.event_end or reg_facts["event_end"] or cur.get("event_end")

            if reg_facts["closed"] and not (ev_obj.registration_deadline and ev_obj.registration_deadline >= str(today)):
                new_state = "closed"
                ev_obj.lifecycle_state = "closed"
                if reg_facts["closed_reason"]:
                    ev_obj.lifecycle_reasons.append(reg_facts["closed_reason"])
            elif reg_facts["restricted"] and new_state == "review":
                new_state = "restricted"
                ev_obj.lifecycle_state = "restricted"
                ev_obj.lifecycle_reasons.append("reg_check_restricted")

            has_confirmed_future = bool(
                (new_dl and new_dl >= str(today))
                or (eff_event_end and eff_event_end >= str(today))
            )
            if phantom_reverted_past and new_state == "review" and not has_confirmed_future:
                new_state = "closed"
                ev_obj.lifecycle_state = "closed"
                ev_obj.lifecycle_reasons.append("phantom_rollover_reverted_to_past")

            cur["state"] = new_state
            cur["v2_state"] = ev_obj.lifecycle_state
            cur["lifecycle_reasons"] = ev_obj.lifecycle_reasons
            if eff_event_start:
                cur["event_start"] = eff_event_start
            cur["event_end"] = eff_event_end

            # DEF-08: Preserve check_registration()-enriched non-cash/cash prize fields; never reset to empty!
            prev_prize_type = cur.get("prize_type")
            if ev_obj.prize_type and ev_obj.prize_type != "none":
                cur["prize_type"] = ev_obj.prize_type
            elif reg_facts["prize_type"] and reg_facts["prize_type"] != "none":
                cur["prize_type"] = reg_facts["prize_type"]
            elif prev_prize_type and prev_prize_type != "none":
                cur["prize_type"] = prev_prize_type
            else:
                cur["prize_type"] = "none"

            if cur.get("prize_rub") is None:
                if ev_obj.prize_rub is not None:
                    cur["prize_rub"] = ev_obj.prize_rub
                elif reg_facts["prize_rub"] is not None:
                    cur["prize_rub"] = reg_facts["prize_rub"]
            cur["has_prize"] = bool(
                ev_obj.has_prize
                or reg_facts["has_prize"]
                or cur.get("has_prize")
                or cur.get("prize_rub")
            )
            cur["entry_fee_rub"] = ev_obj.entry_fee_rub if ev_obj.entry_fee_rub is not None else cur.get("entry_fee_rub")
            cur["format_mode"] = ev_obj.format if ev_obj.format != "unknown" else (cur.get("format_mode") or "unknown")
            if ev_obj.registration_links:
                cur["registration_links"] = list(
                    dict.fromkeys(list(ev_obj.registration_links) + list(cur.get("registration_links") or []))
                )[:4]

            # DEF-04 & DEF-05: Strict deadline hygiene (never hallucinate unverified v1 dates;
            # shift legacy event_end-as-deadline to future event_start when valid).
            if new_dl is not None:
                cur["deadline"] = new_dl
                if new_dl < str(today) and cur["state"] == "review":
                    cur["state"] = "closed"
                    cur["v2_state"] = "closed"
            elif cur.get("deadline"):
                if eff_event_end and cur["deadline"] == eff_event_end and ev_obj.registration_deadline is None:
                    if eff_event_start and eff_event_start >= str(today) and eff_event_start < eff_event_end:
                        cur["deadline"] = eff_event_start
                    else:
                        cur["deadline"] = None
                elif (
                    not cur.get("evidence_full")
                    and pub is None
                    and eff_event_end is None
                    and not _OPEN_REG_CTA_RE.search(blob)
                ):
                    cur["deadline"] = None

            if cur["state"] == "review":
                cur.update(scoring.score_item_v2(cur, today))
        elif cur.get("state") == "review":
            cur.update(scoring.score_item_v2(cur, today))

        state[url_str] = cur
        if cur.get("last_seen", str(today)) < str(today - dt.timedelta(days=180)):
            del state[url_str]

    return state, changes


def build_catalog_clusters(
    state: dict[str, Any],
    today: dt.date,
    *,
    filter_noise_gate: bool = True,
    return_all_clusters: bool = False,
) -> tuple:
    """Run Mode B full-history EventCluster v2 dedup + HGB-LCB v2.0 scoring."""
    all_records = list(state.values())
    clusters = dedup.cluster_events(all_records, today)

    review_clusters: list[dict[str, Any]] = []
    noise_clusters: list[dict[str, Any]] = []

    for c in clusters:
        if c["reconciled_state"] != "review":
            continue
        scored = scoring.score_item_v2(c, today)
        c.update(scored)
        c["priority"] = (
            "high"
            if (scored["prize_rub"] and scored["prize_rub"] >= 250_000)
            or scored["tier"] in ("S", "A")
            else "normal"
        )
        c.pop("evidence_full", None)
        if filter_noise_gate and (scored["tier"] == "filtered_noise" or c.get("has_conflict_ended")):
            c["state"] = "closed" if c.get("has_conflict_ended") else "filtered_noise"
            noise_clusters.append(c)
        else:
            review_clusters.append(c)

    review_clusters.sort(
        key=lambda x: (
            -float(x.get("rank_score", 0.0)),
            -float(x.get("confidence", 0.0)),
            x.get("deadline") or "9999",
            x.get("title") or "",
        )
    )
    noise_clusters.sort(key=lambda x: -float(x.get("rank_score", 0.0)))

    stats = {
        "raw_records_in_history": len(all_records),
        "total_canonical_clusters": len(clusters),
        "duplicates_collapsed": len(all_records) - len(clusters),
        "multi_source_clusters_total": sum(1 for c in clusters if c.get("independent_sources_count", 1) >= 2),
        "review_clusters": len(review_clusters),
        "review_multi_source_clusters": sum(1 for c in review_clusters if c.get("independent_sources_count", 1) >= 2),
        "filtered_noise_clusters": len(noise_clusters),
    }
    if return_all_clusters:
        return review_clusters, noise_clusters, stats, clusters
    return review_clusters, noise_clusters, stats


def replay_history(
    history_path: Path,
    output: Path,
    today: dt.date,
    *,
    write_updated_history: bool = False,
    preserve_health_meta: bool = True,
) -> dict[str, Any]:
    """Deterministic offline replay of history.json through R07 + R08 + R06 (zero network, $0)."""
    old = json.loads(history_path.read_text(encoding="utf-8")) if history_path.exists() else {}
    prev_checks: list[dict[str, Any]] = []
    prev_keenable: dict[str, Any] = {"status": "disabled", "reason": "offline_replay"}
    prev_status = "offline_replay"
    prev_health_extra: dict[str, Any] = {}
    if preserve_health_meta:
        for src_file in (output / "health.json", output / "catalog.json"):
            if src_file.exists():
                try:
                    prev_obj = json.loads(src_file.read_text(encoding="utf-8"))
                    if isinstance(prev_obj.get("checks"), list) and not prev_checks:
                        prev_checks = prev_obj["checks"]
                    if isinstance(prev_obj.get("keenable"), dict) and prev_keenable.get("reason") == "offline_replay":
                        prev_keenable = prev_obj["keenable"]
                    if prev_obj.get("status") in ("partial", "configured_sources_checked"):
                        prev_status = prev_obj["status"]
                    for k in (
                        "runner", "reachability_summary", "geo_retry_queue", "providers", "contract_integrity",
                        "discovered", "detail_attempted", "detail_errors", "registration_pages_checked",
                    ):
                        if prev_obj.get(k) is not None and k not in prev_health_extra:
                            prev_health_extra[k] = prev_obj[k]
                except Exception:
                    pass

    state, _ = merge(old, [], today)
    review, noise, dedup_stats, all_clusters = build_catalog_clusters(
        state, today, return_all_clusters=True
    )

    member_reconciled: dict[str, str] = {}
    for c in all_clusters:
        for u in c.get("member_urls", []):
            member_reconciled[u] = c["reconciled_state"]
    for c in noise:
        for u in c.get("member_urls", []):
            member_reconciled[u] = c["state"]
    updated_state = {}
    for u, rec in state.items():
        rc = dict(rec)
        if u in member_reconciled and rc.get("state") == "review" and member_reconciled[u] != "review":
            rc["state"] = member_reconciled[u]
        updated_state[u] = rc

    report: dict[str, Any] = {
        "schema_version": "2.0",
        "date": str(today),
        "status": prev_status,
        "model_version": "hgb-lcb-v2.0",
        **prev_health_extra,
        "checks": prev_checks,
        "keenable": prev_keenable,
        "dedup_stats": dedup_stats,
        "review_count": len(review),
        "filtered_noise_count": len(noise),
        "changes": [],
        "review": review,
        "filtered_noise": noise,
    }
    if write_updated_history:
        write_json(output / "history.json", updated_state)
    write_json(output / "catalog.json", report)
    # DEF-06: Always keep health.json synchronized with v2 schema, dedup_stats, and review_count
    # while preserving historical checks/keenable/telemetry metadata loaded above.
    write_json(
        output / "health.json",
        {k: v for k, v in report.items() if k not in ("review", "changes", "filtered_noise")},
    )
    return report


def _load_fresh_overlay(overlay_path: Path | None, max_age_hours: float = 48.0) -> tuple[dict[str, Any] | None, float | None]:
    if not overlay_path or not overlay_path.exists():
        return None, None
    try:
        data = json.loads(overlay_path.read_text(encoding="utf-8"))
        gen_iso = data.get("generated_at_utc")
        if not gen_iso:
            return None, None
        gen_dt = dt.datetime.fromisoformat(gen_iso.replace("Z", "+00:00"))
        age_hours = (dt.datetime.now(dt.timezone.utc) - gen_dt).total_seconds() / 3600.0
        if 0 <= age_hours <= max_age_hours:
            return data, round(age_hours, 2)
    except (OSError, ValueError, TypeError):
        return None, None
    return None, None


def _build_reachability_summary(
    checks: list[dict[str, Any]],
    items: list[dict[str, Any]],
    overlay_ok_hosts: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    err_counter: Counter[str] = Counter()
    waf_counter: Counter[str] = Counter()
    tier_counter: Counter[str] = Counter()
    geo_queue: list[dict[str, Any]] = []
    seen_geo: set[str] = set()

    for c in checks:
        ec = c.get("error_class") or ("ok" if not c.get("error") else "network_or_parse_error")
        err_counter[ec] += 1
        if c.get("waf_vendor"):
            waf_counter[c["waf_vendor"]] += 1
        if not c.get("error"):
            tier_counter[c.get("tier_used") or "tier1_direct"] += 1

    for it in items:
        ec = it.get("error_class") or ("ok" if not it.get("detail_error") else "network_or_parse_error")
        host = (urlsplit(it["url"]).hostname or "").lower()
        if ec == "geo_block_suspected" and host in overlay_ok_hosts:
            ec = "geo_block_confirmed"
            it["error_class"] = ec
        if it.get("waf_vendor"):
            waf_counter[it["waf_vendor"]] += 1
        if it.get("detail_error") and ec in ("geo_block_suspected", "geo_block_confirmed", "waf_ozon_antibot", "soft_block_spa_shell"):
            if it["url"] not in seen_geo and len(geo_queue) < 40:
                seen_geo.add(it["url"])
                geo_queue.append({"url": it["url"], "reason": ec, "failed_tiers": [it.get("tier_used") or "tier1_direct"]})
        elif not it.get("detail_error"):
            tier_counter[it.get("tier_used") or "tier1_direct"] += 1

    gnews_checks = [c for c in checks if c.get("kind") == "google_news"]
    summary = {
        "total_checks": len(checks),
        "by_tier_ok": dict(tier_counter),
        "by_error_class": dict(err_counter),
        "waf_detected": dict(waf_counter),
        "gnews_batches_sent": len(gnews_checks),
        "gnews_429_count": sum(1 for c in gnews_checks if c.get("error_class") == "rate_limit_429"),
    }
    return summary, geo_queue


_ORIG_DISCOVER = discover
_ORIG_FETCH = fetch
_ORIG_KEEN_COLLECT = keen.collect


def _merge_candidate(cand: dict[str, dict[str, Any]], raw_entry: dict[str, Any], source_kind: str) -> None:
    u = canonical(raw_entry["url"])
    ck = canonicalize_url(u)
    ctx = raw_entry.get("context") or ""
    if ck not in cand:
        cand[ck] = {**raw_entry, "url": u, "context": ctx, "sources": set()}
    cand[ck]["sources"].add(source_kind)
    if len(ctx) > len(cand[ck].get("context") or ""):
        cand[ck]["context"] = ctx
    # Preserve richest structured metadata across sources (R02 cross-source enrichment!).
    for field in (
        "competition_metrics", "deadline", "start_date", "end_date", "prize_raw",
        "format", "location", "organizer", "ics_metadata", "forward", "audience_tag",
    ):
        if raw_entry.get(field) and not cand[ck].get(field):
            cand[ck][field] = raw_entry[field]
    if raw_entry.get("competition_metrics") and cand[ck].get("competition_metrics", {}).get("count_scope") == "unavailable":
        cand[ck]["competition_metrics"] = raw_entry["competition_metrics"]
    if raw_entry.get("registration_urls"):
        existing = cand[ck].get("registration_urls") or []
        cand[ck]["registration_urls"] = list(dict.fromkeys(existing + list(raw_entry["registration_urls"])))[:5]
    if raw_entry.get("registration_bots"):
        existing_b = cand[ck].get("registration_bots") or []
        cand[ck]["registration_bots"] = list(dict.fromkeys(existing_b + list(raw_entry["registration_bots"])))[:3]
    if raw_entry.get("keenable_content"):
        cand[ck]["keenable_content"] = raw_entry["keenable_content"]
    if raw_entry.get("prefetched_content"):
        cand[ck]["prefetched_content"] = raw_entry["prefetched_content"]


def run(
    config: dict[str, Any],
    output: Path,
    today: dt.date,
    limit: int = 260,
    *,
    runner_profile: str = "ci-global",
    overlay_path: Path | None = None,
    allow_tun_fakeip: bool = False,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    cand: dict[str, dict[str, Any]] = {}
    engine_name = "python-fallback"
    go_meta: dict[str, Any] = {}
    stage_traces: list[dict[str, Any]] = []

    use_go_discovery = (
        discover is _ORIG_DISCOVER
        and fetch is _ORIG_FETCH
        and go_bridge.fetcher_mode() != "python"
        and go_bridge.find_go_binary() is not None
    )

    channel_state_path = output / "channel_state.json"
    discovered_channels_path = output / "discovered_channels.json"
    now_utc = dt.datetime.now(dt.timezone.utc)
    now_iso = now_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    channel_state = telegram_discovery.load_channel_state(channel_state_path)
    discovered_channels = telegram_discovery.load_discovered_channels(discovered_channels_path)

    disc_jobs = build_discovery_jobs(
        config,
        today,
        channel_state=channel_state,
        discovered_channels=discovered_channels,
        now_utc=now_utc,
    )
    pol = config.get("domain_policies") or {}
    host_policies = {
        h: {"min_delay_ms": int(ms)}
        for h, ms in (pol.get("per_host_delay_ms") or {}).items()
    }

    t_disc = time.monotonic()
    if use_go_discovery and disc_jobs:
        go_rep = go_bridge.fetch_batch(
            disc_jobs,
            workers=24,
            default_timeout_ms=12_000,
            runner_profile=runner_profile,
            host_policies=host_policies,
            allow_tun_fakeip=allow_tun_fakeip,
        )
        go_meta = go_rep.get("meta") or {}
        engine_name = f"go-fetcher/{go_meta.get('go_version', 'go')}"
        waf_disc_recovered = 0
        for res in go_rep.get("results") or []:
            entries = res.get("entries") or []
            check_rec = {
                "kind": res.get("kind"),
                "url": res.get("url"),
                "count": len(entries),
                "error": res.get("error") or None,
                "error_class": res.get("error_class") or ("ok" if not res.get("error") else "network_or_parse_error"),
                "tier_used": res.get("tier_used") or "tier1_direct_go",
                "http_status": res.get("status_code") or None,
                "proto": res.get("http_proto") or None,
                "latency_ms": res.get("latency_ms", 0),
                "tls_issuer": res.get("tls_issuer") or None,
                "waf_vendor": res.get("waf_vendor") or None,
            }
            # Tier 1.5 free curl_cffi recovery for direct/links/rss discovery checks blocked by WAF/bot-filter
            if (
                check_rec["error"]
                and waf_disc_recovered < 6
                and check_rec["kind"] in ("links", "hacklist", "codenrock", "rss")
                and check_rec["error_class"] not in ("waf_captcha_gate", "ssrf_blocked", "unsupported_content_type", "http_404", "http_410")
                and check_rec["url"]
            ):
                cffi_res = fetch_with_curl_cffi(check_rec["url"])
                waf_disc_recovered += 1
                if cffi_res.status == "ok" and cffi_res.raw_html:
                    try:
                        entries = parse_rss(cffi_res.raw_html) if check_rec["kind"] == "rss" else parse_listing(check_rec["kind"], cffi_res.final_url, cffi_res.raw_html)
                        check_rec.update({
                            "count": len(entries),
                            "error": None,
                            "error_class": "ok",
                            "tier_used": cffi_res.tier_used,
                            "http_status": cffi_res.http_status,
                            "waf_vendor": cffi_res.waf_vendor or check_rec["waf_vendor"],
                        })
                    except Exception:
                        pass
                elif cffi_res.status == "captcha_blocked":
                    check_rec.update({
                        "error": "captcha_gate_detected",
                        "error_class": "waf_captcha_gate",
                        "tier_used": cffi_res.tier_used,
                        "waf_vendor": cffi_res.waf_vendor or check_rec["waf_vendor"],
                    })
            checks.append(check_rec)
            for e in entries:
                _merge_candidate(cand, e, res.get("kind") or "direct")
    else:
        task_list = tasks(config, today)
        with cf.ThreadPoolExecutor(max_workers=6) as pool:
            for result, found in pool.map(discover, task_list):
                checks.append(result)
                for c_item in found:
                    _merge_candidate(cand, c_item, result["kind"])

    stage_traces.append({
        "stage": "discover",
        "provider": engine_name,
        "latency_ms": int((time.monotonic() - t_disc) * 1000),
        "items_in": len(disc_jobs),
        "items_out": len(cand),
    })

    # Optional RU-local overlay merge (R03 §4.2, <=48h fresh).
    overlay_data, overlay_age = _load_fresh_overlay(overlay_path)
    overlay_ok_hosts: set[str] = set()
    if overlay_data:
        for ov_entry in overlay_data.get("entries") or []:
            if ov_entry.get("url"):
                _merge_candidate(cand, ov_entry, "ru_local_overlay")
        for ok_u in overlay_data.get("ok_urls") or []:
            overlay_ok_hosts.add((urlsplit(ok_u).hostname or "").lower())

    # Broaden discovery through authenticated Keenable (preserving Ziza's 20,000 reserve 100%).
    # DEF-07: Share ONE verified keen.Client and DAILY_MAX budget between keen.collect() and ProviderRegistry.
    utc_today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    keen_sink: dict[str, Any] = {}
    keen_mode = os.getenv("KEENABLE_MODE", "disabled")
    if keen.collect is _ORIG_KEEN_COLLECT:
        extra, keen_stats, keen_checks = keen.collect(config, today, keen_mode, canonical, client_sink=keen_sink)
    else:
        extra, keen_stats, keen_checks = keen.collect(config, today, keen_mode, canonical)
        keen_sink.update({"client": None, "budget": {}, "stats": keen_stats, "mode": keen_mode, "utc_today": utc_today})
    checks.extend(keen_checks)
    for c_item in extra:
        _merge_candidate(cand, c_item, "keenable")

    # Initialize $0 multi-provider registry (secondary search APIs + FetchCascade) reusing keen_sink.
    registry = ProviderRegistry.from_env(quota_state_path=output / "quota_state.json", keenable_context=keen_sink)
    if discover is _ORIG_DISCOVER:
        registry.preflight_all(utc_today)
        sec_rows, sec_checks = registry.run_secondary_search_discovery(
            today,
            canonical,
            keenable_active=(keen_stats.get("status") in ("checked", "partial")),
        )
        checks.extend(sec_checks)
        for row in sec_rows:
            for pname in row.get("providers") or ["search"]:
                _merge_candidate(cand, row, pname)

    if not any(c["count"] for c in checks):
        write_json(
            output / "health.json",
            {"schema_version": "2.0", "date": str(today), "status": "no_usable_results", "checks": checks},
        )
        raise SystemExit("No usable results; previous catalogue preserved")

    # Skip low-value noise domains during detail fetching (e.g., bezformata.com, R03 §2.3).
    skip_noise = set(pol.get("skip_detail_noise") or ())
    prefer_jina_hosts = set(pol.get("prefer_jina_tier2") or ()) if runner_profile == "ci-global" else set()

    # Re-fetch cached active review URLs with missing deadlines or legacy short excerpts ($0 via Go/HTTP).
    hist_path = output / "history.json"
    if hist_path.exists():
        try:
            cached_hist = json.loads(hist_path.read_text(encoding="utf-8"))
        except Exception:
            cached_hist = {}
        recheck_added = 0
        for h_url, h_item in cached_hist.items():
            if recheck_added >= 45:
                break
            if not isinstance(h_item, dict) or h_item.get("state") != "review":
                continue
            if h_item.get("deadline") and len(h_item.get("evidence_excerpt") or "") > 460:
                continue
            ck = canonical(h_url)
            if ck in cand or not keen.public_url(h_url) or keen.junk_url(h_url):
                continue
            cand[ck] = {
                "url": h_url,
                "canonical_url": ck,
                "title": h_item.get("title") or h_url,
                "context": h_item.get("evidence_excerpt") or "",
                "published": h_item.get("published"),
                "sources": set(h_item.get("source_kinds") or ["recheck"]),
                "recheck": True,
            }
            recheck_added += 1

    LIVE_STRUCTURED_PRIORITY_KINDS = frozenset({
        "codenrock_api", "leaderid_api", "ods_nextdata", "devpost_api",
        "kaggle_rpc", "ctftime_api", "zindi_api", "cups_api", "ict_nextdata",
        "mlh_microdata", "hacklist", "codenrock", "lotva_api",
    })
    today_int = int(today.strftime("%Y%m%d"))
    ranked = sorted(
        cand.values(),
        key=lambda c: (
            0 if (c["sources"] & LIVE_STRUCTURED_PRIORITY_KINDS) else (
                1 if (c.get("recheck") or (c["sources"] & TRUSTED_DIRECT_KINDS)) else 2
            ),
            -int((c.get("published") or "").replace("-", "")[:8])
            if (c.get("published") or "").replace("-", "")[:8].isdigit()
            else (-today_int if (c["sources"] & LIVE_STRUCTURED_PRIORITY_KINDS) else 0),
            c["url"],
        ),
    )

    detail_targets = ranked[:limit]
    go_detail_by_ck: dict[str, dict[str, Any]] = {}
    use_go_detail = use_go_discovery and bool(detail_targets)

    t_det = time.monotonic()
    if use_go_detail:
        det_jobs = []
        for idx, c_item in enumerate(detail_targets):
            if c_item.get("keenable_content") or c_item.get("prefetched_content"):
                continue
            host = (urlsplit(c_item["url"]).hostname or "").lower()
            if any(host == sn or host.endswith("." + sn) for sn in skip_noise):
                continue
            target_url = c_item["url"] + ("?embed=1" if host == "t.me" and not urlsplit(c_item["url"]).query else "")
            det_jobs.append({"id": f"det-{idx}", "stage": "detail", "kind": "detail", "url": target_url})
        if det_jobs:
            det_rep = go_bridge.fetch_batch(
                det_jobs,
                workers=28,
                default_timeout_ms=8_000,
                runner_profile=runner_profile,
                host_policies=host_policies,
                allow_tun_fakeip=allow_tun_fakeip,
            )
            for job, res in zip(det_jobs, det_rep.get("results") or []):
                base_ck = canonicalize_url(job["url"].replace("?embed=1", ""))
                go_detail_by_ck[base_ck] = res

    if use_go_detail:
        items = [
            detail(
                c_item,
                today,
                go_result=go_detail_by_ck.get(canonicalize_url(c_item["url"])),
                registry=registry,
                prefer_jina_hosts=prefer_jina_hosts,
            )
            for c_item in detail_targets
        ]
    else:
        eff_registry = registry if fetch is _ORIG_FETCH else None
        with cf.ThreadPoolExecutor(max_workers=6) as pool:
            items = list(
                pool.map(
                    lambda c_item: detail(c_item, today, registry=eff_registry, prefer_jina_hosts=prefer_jina_hosts),
                    detail_targets,
                )
            )

    # Already-fetched Keenable / provider pages do not require a second network read.
    fetched_tail = [
        c_item for c_item in ranked[limit:] if c_item.get("keenable_content") or c_item.get("prefetched_content")
    ]
    items.extend(detail(c_item, today) for c_item in fetched_tail)

    stage_traces.append({
        "stage": "detail",
        "provider": engine_name,
        "latency_ms": int((time.monotonic() - t_det) * 1000),
        "items_in": len(detail_targets) + len(fetched_tail),
        "items_out": len(items),
    })

    usable = [i for i in items if not i["detail_error"] or i["evidence_excerpt"]]
    if not usable:
        write_json(
            output / "health.json",
            {"schema_version": "2.0", "date": str(today), "status": "no_usable_details", "checks": checks},
        )
        raise SystemExit("No usable details; previous catalogue preserved")

    # Stage 3: Registration link verification & enrichment (capped at 25 highest-priority review items).
    shortlist = sorted(
        (x for x in usable if x["state"] == "review" and x["registration_links"]),
        key=lambda x: (x["priority"] != "high", x["deadline"] or "9999"),
    )[:25]

    if use_go_detail and shortlist:
        reg_jobs = [
            {"id": f"reg-{i}", "stage": "reg_check", "kind": "reg_check", "url": x["registration_links"][0]}
            for i, x in enumerate(shortlist)
        ]
        reg_rep = go_bridge.fetch_batch(
            reg_jobs,
            workers=12,
            default_timeout_ms=8_000,
            runner_profile=runner_profile,
            host_policies=host_policies,
            allow_tun_fakeip=allow_tun_fakeip,
        )
        for item, res in zip(shortlist, reg_rep.get("results") or []):
            check_registration(item, today, go_result=res, registry=registry, allow_waf_fallback=True)
    else:
        eff_reg = registry if fetch is _ORIG_FETCH else None
        with cf.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda x: check_registration(x, today, registry=eff_reg, allow_waf_fallback=(fetch is _ORIG_FETCH)), shortlist))

    history = output / "history.json"
    old = json.loads(history.read_text(encoding="utf-8")) if history.exists() else {}
    prev_health_path = output / "health.json"
    prev_health = None
    if prev_health_path.exists():
        try:
            prev_health = json.loads(prev_health_path.read_text(encoding="utf-8"))
        except ValueError:
            prev_health = None

    state, raw_changes = merge(old, usable, today)

    # Full-history entity resolution (R08 Mode B) + HGB-LCB v2.0 mathematical ranking (R06)
    review, noise, dedup_stats = build_catalog_clusters(state, today)

    # Deduplicate changes by cluster_id (eliminating duplicate alerts for reposts)
    changed_urls = {canonicalize_url(ch["url"]): ch["change"] for ch in raw_changes}
    cluster_changes: list[dict[str, Any]] = []
    for cl in review:
        member_cks = [canonicalize_url(u) for u in cl.get("member_urls", [cl["url"]])]
        matched_kinds = [changed_urls[ck] for ck in member_cks if ck in changed_urls]
        if matched_kinds:
            kind_lbl = "new" if "new" in matched_kinds else "updated"
            cluster_changes.append({"change": kind_lbl, **cl})

    # Refresh unified Keenable client telemetry after Tier-3 FetchCascade (DEF-07)
    shared_keen_client = keen_sink.get("client")
    if shared_keen_client is not None:
        keen_stats = {**keen_stats, **shared_keen_client.report()}
        if keen_stats.get("status") == "checked" and (keen_stats.get("errors") or keen_stats.get("stop_reason")):
            keen_stats["status"] = "partial"

    reachability_summary, geo_retry_queue = _build_reachability_summary(checks, items, overlay_ok_hosts)
    contract_integrity = source_contracts.evaluate_catalog_contracts(usable, today=today, prev_health=prev_health)

    status = (
        "partial"
        if any(x["error"] for x in checks)
        or any(x["detail_error"] for x in items)
        or len(cand) > len(items)
        or keen_stats["status"] != "checked"
        or not sum(x["count"] for x in checks if x["kind"] == "google_news")
        else "configured_sources_checked"
    )

    report = {
        "schema_version": "2.0",
        "date": str(today),
        "status": status,
        "model_version": "hgb-lcb-v2.0",
        "runner": {
            "profile": runner_profile,
            "engine": engine_name,
            "ru_ca_bundle_loaded": bool(go_meta.get("ru_ca_bundle_loaded", False)),
            "aia_pool_loaded": bool(go_meta.get("aia_pool_loaded", False)),
            "ru_local_overlay_age_hours": overlay_age,
        },
        "reachability_summary": reachability_summary,
        "geo_retry_queue": geo_retry_queue,
        "providers": registry.health_report(keenable_legacy_stats=keen_stats),
        "contract_integrity": contract_integrity,
        "stage_traces": stage_traces + registry.cascade.stage_traces[:50],
        "checks": checks,
        "keenable": keen_stats,
        "dedup_stats": dedup_stats,
        "discovered": len(cand),
        "detail_attempted": len(items),
        "detail_errors": sum(bool(i["detail_error"]) for i in items),
        "registration_pages_checked": sum(len(x.get("registration_checks", [])) for x in shortlist),
        "review_count": len(review),
        "filtered_noise_count": len(noise),
        "changes": cluster_changes,
        "review": review,
        "filtered_noise": noise,
    }
    seed_handles = {
        h
        for ch in (config.get("telegram_channels") or [])
        if (h := telegram_discovery.normalize_handle(ch.get("handle")))
    }
    newly_discovered_channels = telegram_discovery.harvest_snowball_channels(
        cand,
        seed_handles,
        discovered_channels,
        now_iso=now_iso,
    )
    telegram_discovery.update_channel_state(channel_state, checks, now_iso=now_iso)
    report["telegram_discovery"] = {
        "seed_channels": len(seed_handles),
        "discovered_channels_total": len(discovered_channels.get("channels") or {}),
        "polled_telegram_jobs": sum(1 for c in checks if c.get("kind") == "telegram"),
        "newly_discovered_channels": newly_discovered_channels,
    }
    write_json(channel_state_path, channel_state)
    write_json(discovered_channels_path, discovered_channels)
    write_json(history, state)
    try:
        import llm_judge as _llm_judge
        report = _llm_judge.curate_catalog(report, today=today, live=False, cache_path=output / "llm_cache.json")
    except Exception:
        pass
    write_json(output / "catalog.json", report)
    write_json(
        output / "health.json",
        {k: v for k, v in report.items() if k not in ("review", "changes", "filtered_noise")},
    )
    print(
        json.dumps(
            {
                k: v
                for k, v in report.items()
                if k not in ("review", "changes", "checks", "filtered_noise", "stage_traces", "contract_integrity")
            },
            ensure_ascii=False,
        )
    )
    return report


def run_geo_overlay(health_path: Path, overlay_out: Path, allow_tun_fakeip: bool = False) -> dict[str, Any]:
    """Optional `--profile ru-local` overlay collector (R03 §4.2): retries geo_retry_queue locally."""
    health = json.loads(health_path.read_text(encoding="utf-8")) if health_path.exists() else {}
    queue = health.get("geo_retry_queue") or []
    jobs = [
        {"id": f"ov-{i}", "stage": "detail", "kind": "detail", "url": q["url"]}
        for i, q in enumerate(queue[:30])
        if q.get("url")
    ]
    entries = []
    ok_urls = []
    if jobs:
        rep = go_bridge.fetch_batch(
            jobs,
            workers=8,
            default_timeout_ms=10_000,
            runner_profile="ru-local",
            allow_tun_fakeip=allow_tun_fakeip,
        )
        for res in rep.get("results") or []:
            det = res.get("detail")
            if not res.get("error") and det and res.get("content_quality") == "ok":
                ok_urls.append(res["url"])
                entries.append({
                    "url": canonical(res["url"]),
                    "title": det.get("title") or res["url"],
                    "context": " ".join(det.get("evidence_blocks") or [])[:2500],
                    "registration_urls": det.get("registration_links") or [],
                })
    payload = {
        "schema_version": 1,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile": "ru-local",
        "attempted": len(jobs),
        "ok_urls": ok_urls,
        "entries": entries,
    }
    write_json(overlay_out, payload)
    return payload


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Hackathon Radar v2 Polyglot Discovery, Dedup & Math Ranking Engine")
    p.add_argument("--output", type=Path, default=ROOT / "docs")
    p.add_argument("--limit", type=int, default=260)
    p.add_argument("--profile", choices=["ci-global", "ru-local", "kz-relay"], default="ci-global")
    p.add_argument("--overlay", type=Path, default=None)
    p.add_argument("--only-geo-blocked", action="store_true")
    p.add_argument("--allow-tun-fakeip", action="store_true")
    p.add_argument("--replay", action="store_true", help="Deterministic offline replay from history.json ($0, no network)")
    p.add_argument("--history", type=Path, default=None, help="Source history.json path for --replay")
    p.add_argument("--today", type=str, default=None, help="Reference ISO date YYYY-MM-DD (defaults to Moscow today)")
    a = p.parse_args()
    ref_today = dt.date.fromisoformat(a.today) if a.today else dt.datetime.now(MOSCOW).date()
    if a.only_geo_blocked:
        run_geo_overlay(
            a.output / "health.json",
            a.overlay or (a.output / "ru_local_overlay.json"),
            allow_tun_fakeip=a.allow_tun_fakeip,
        )
    elif a.replay:
        h_path = a.history or (a.output / "history.json")
        rep = replay_history(h_path, a.output, ref_today)
        print(
            json.dumps(
                {k: v for k, v in rep.items() if k not in ("review", "changes", "checks", "filtered_noise")},
                ensure_ascii=False,
            )
        )
    else:
        run(
            json.loads((ROOT / "sources.json").read_text(encoding="utf-8")),
            a.output,
            ref_today,
            a.limit,
            runner_profile=a.profile,
            overlay_path=a.overlay or (a.output / "ru_local_overlay.json"),
            allow_tun_fakeip=a.allow_tun_fakeip,
        )
