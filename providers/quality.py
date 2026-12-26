"""ContentQualityGate, URL hygiene, and WAF/CAPTCHA detection shared across providers (R03/R04)."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import keenable_provider as keen
from providers.types import FetchDocument

CAPTCHA_RE = re.compile(
    r"smartcaptcha|recaptcha|hcaptcha|cf-turnstile|turnstile|g-recaptcha|altcha|"
    r"captcha\.yandex\.ru|showcaptcha|"
    r"подтвердите,?\s*что вы не робот|verify you are human|antibot challenge page|"
    r"attention required!\s*\|\s*cloudflare|cdn2\.ozone\.ru/s3/abt-challenge",
    re.I,
)

SOFT_BLOCK_RE = re.compile(
    r"\b403\s+forbidden\b|access denied|ddos-guard|just a moment|checking your browser|"
    r"performing security verification|security service to protect against malicious bots|"
    r"enable javascript|attention required|service unavailable|"
    r"warning:\s*this page maybe not yet fully loaded",
    re.I,
)

WAF_INTERSTITIAL_TITLE_RE = re.compile(
    r"^(?:just\s+a\s+moment\.{0,3}|attention\s+required!?.*|checking\s+your\s+browser.*|"
    r"performing\s+security\s+verification.*|access\s+denied|ddos-guard|403\s+forbidden)$",
    re.I,
)

CYRILLIC_RE = re.compile(r"[А-Яа-яЁё]")


def norm_ws(s: str) -> str:
    return " ".join((s or "").split())


def public_url(url: str) -> bool:
    """Rejects private/loopback/local URLs and IP literals (delegates to keenable_provider)."""
    if not keen.public_url(url):
        return False
    try:
        host = (urlsplit(url).hostname or "").strip()
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


def junk_url(url: str) -> bool:
    return keen.junk_url(url)


def validate_fetched_document(
    doc: FetchDocument,
    *,
    min_chars: int = 120,
    require_cyrillic_for_ru: bool = False,
) -> FetchDocument:
    """Enforces ContentQualityGate after every FetchProvider (R03 §3.1 & R04 §7.2).

    - Interactive CAPTCHA -> status='captcha_blocked', retryable=False (NEVER bypass!)
    - 200-OK soft-block (e.g. r.jina.ai returning '403 Forbidden' on leader-id.ru)
      -> status='soft_blocked', retryable=True (advance cascade to next Tier)
    - Sparse/empty content -> status='empty', retryable=True
    """
    if doc.status != "ok":
        return doc

    cleaned = norm_ws(doc.content)
    title_norm = norm_ws(doc.title)
    head = f"{title_norm} {cleaned[:600]}"

    # 1. Interactive CAPTCHA / PoW gate — strictly fail-closed, stop cascade.
    if len(cleaned) < 1800 and CAPTCHA_RE.search(head):
        doc.status = "captcha_blocked"
        doc.retryable = False
        doc.error_class = "waf_captcha_gate"
        doc.error = "captcha_gate_detected"
        return doc

    # 2. HTTP-200 soft-block (e.g., leader-id.ru 403 via Jina, Cloudflare "Just a moment").
    if WAF_INTERSTITIAL_TITLE_RE.match(title_norm) or (len(cleaned) < 2500 and SOFT_BLOCK_RE.search(head)):
        doc.status = "soft_blocked"
        doc.retryable = True
        doc.error_class = doc.error_class or "soft_block_spa_shell"
        doc.error = "soft_block_detected"
        return doc

    # 3. Empty / unhydrated SPA shell.
    if len(cleaned) < min_chars:
        doc.status = "empty"
        doc.retryable = True
        doc.error_class = doc.error_class or "soft_block_spa_shell"
        doc.error = f"content_too_short:{len(cleaned)}"
        return doc

    # 4. Optional Cyrillic sanity check for .ru domains via third-party Markdown proxies.
    if require_cyrillic_for_ru:
        host = (urlsplit(doc.final_url or doc.url).hostname or "").lower()
        if host.endswith((".ru", ".xn--p1ai", ".xn--p1acf", ".su")) and len(CYRILLIC_RE.findall(cleaned)) < 40 and len(cleaned) < 600:
            doc.status = "soft_blocked"
            doc.retryable = True
            doc.error_class = "soft_block_spa_shell"
            doc.error = "insufficient_cyrillic_content"
            return doc

    return doc
