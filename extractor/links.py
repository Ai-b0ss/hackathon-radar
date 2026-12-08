"""Stage 3D: Context-aware hidden registration link extraction, unwrapping, and blacklisting (R07)."""
from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from url_canon import canonicalize_url, clean_display_url, unwrap_redirect

MD_LINK_RE = re.compile(r"\[([^\]]{1,220})\]\((https?://[^\s)]+)\)")
BARE_URL_RE = re.compile(r"(https?://[^\s<>()\[\]\"']+)")
PROTOCOL_LESS_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@./-])([a-z0-9][a-z0-9.-]{2,60}\.(?:ru|com|io|dev|ai|org|space|events|tech|app|me|gle|cc)(?:/[^\s<>()\[\]\"',;]*)*)",
    re.I,
)

CTA_CUE_RE = re.compile(
    r"регистрир|регистрац|подать\s+заяв|участвова|принять\s+участие|записаться|"
    r"забронировать\s+место|личный\s+кабинет|мини-?апп|ссылк[аеу]|подробнее\s+и\s+регистрац|"
    r"официальн\w+\s+сайт|на\s+сайте\s+(?:хакатона|конкурса|чемпионата)|"
    r"\b(?:register|apply|sign\s*up|join\s+now|registration|submit)\b",
    re.I,
)

DOC_OR_NON_REG_CUE_RE = re.compile(
    r"положени[еяю]|регламент|инструкц|источник|сообщает|подписаться|фотоотч|итоги\s+прошлого|политик\w+\s+конфиденц",
    re.I,
)

REG_DOMAIN_STRONG_RE = re.compile(
    r"(?:forms\.gle|docs\.google\.com/forms|forms\.yandex\.ru|yandex\.ru/forms|"
    r"timepad\.ru|leader-id\.ru/events/\d|codenrock\.com/contests/|itmo\.events/events/|"
    r"dorahacks\.io/hackathon/|t\.me/[A-Za-z0-9_]*bot\b|sber\.ru/it_meetup/|"
    r"sberbank\.com/.{0,40}forms/|academrosta\.|vk\.cc/|2w\.ru/|quiz|register|reg(?:istration)?)",
    re.I,
)

BLACKLIST_EXT_RE = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|pdf|docx?|xlsx?|pptx?|zip|rar|mp4|mp3|avi|css|js)(?:\?|$)",
    re.I,
)

AGGREGATOR_HOSTS_BLACKLIST: frozenset[str] = frozenset({
    "xn--80aa3anexr8c.xn--p1acf",
    "hacklist.ru",
    "all-conf.com",
    "networkly.app",
    "ict.moscow",
    "news.google.com",
    "max.ru",
    "telega.in",
    "tgstat.ru",
    "telemetr.me",
})


def _is_valid_reg_candidate(raw_url: str, source_url: str = "") -> str | None:
    """Unwrap, canonicalize, and apply strict R07 §5.3-3D blacklist."""
    if not raw_url:
        return None
    u = raw_url.strip().rstrip(".,;:!?)")
    if "://" not in u:
        u = "https://" + u
    u = unwrap_redirect(u)
    cleaned = clean_display_url(u)
    p = urlsplit(cleaned)
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    host = p.hostname.lower().removeprefix("www.")
    path = (p.path or "/").rstrip("/") or "/"

    # Reject binary/document/media extensions
    if BLACKLIST_EXT_RE.search(path):
        return None

    # Reject social promo channels, EXCEPT Telegram bots (t.me/*bot)
    if host == "t.me":
        seg = path.strip("/").split("/")
        if not seg or seg[0] == "s":
            return None
        if not seg[0].lower().endswith("bot"):
            return None
    if host == "vk.com" and any(path.startswith(pref) for pref in ("/share", "/wall", "/photo", "/video")):
        return None

    # Reject aggregator root/listing/topic/catalog pages
    if host in AGGREGATOR_HOSTS_BLACKLIST:
        if path == "/":
            return None
        if host == "hacklist.ru" and (path.startswith("/itevents/") or path.startswith("/events/")):
            return None
        if host == "all-conf.com" and ("/topics/" in path or "/events/" in path or path in ("/ru", "/en")):
            return None

    if host == "leader-id.ru" and path == "/events":
        return None
    if host.startswith(("priem.", "abiturient.", "magistrant.")) or path.endswith("/login"):
        return None

    # Reject same-domain root URL or exact self news URL
    if source_url:
        sp = urlsplit(clean_display_url(source_url))
        shost = (sp.hostname or "").lower().removeprefix("www.")
        if host == shost and path == "/":
            # Allow dedicated root only if it's clearly a standalone event domain
            if host in AGGREGATOR_HOSTS_BLACKLIST or any(host.endswith(d) for d in (".edu", ".ru", ".net", ".org")):
                if not any(k in host for k in ("hack", "champ", "challenge", "cup", "game", "ctf", "code", "finopolis")):
                    return None
        if canonicalize_url(cleaned) == canonicalize_url(source_url):
            return None

    # Reject generic news article links unless strongly matching registration domain
    if re.search(r"/(?:news|novosti|press-center|articles)/[^/]+", path, re.I) and not REG_DOMAIN_STRONG_RE.search(cleaned):
        return None

    return cleaned


def extract_registration_links(
    raw_clean_text: str,
    source_url: str = "",
    jsonld_links: Iterable[str] = (),
    hydration_links: Iterable[str] = (),
    dom_links: Iterable[tuple[str, str]] = (),
    limit: int = 3,
) -> list[str]:
    """5-source priority hidden registration link extractor (R07 §5.3-3D)."""
    scored: dict[str, tuple[int, str]] = {}  # canon_key -> (priority_score, display_url)

    def _add(url: str, score: int) -> None:
        valid = _is_valid_reg_candidate(url, source_url)
        if not valid:
            return
        ck = canonicalize_url(valid)
        if REG_DOMAIN_STRONG_RE.search(valid):
            score += 20
        prev = scored.get(ck)
        if prev is None or score > prev[0]:
            scored[ck] = (score, valid)

    # Priority 1: JSON-LD Event URLs
    for u in jsonld_links:
        _add(u, 100)

    # Priority 2: __NEXT_DATA__ hydration URLs
    for u in hydration_links:
        _add(u, 92)

    # Priority 3: DOM CTA anchors
    for label, u in dom_links:
        if DOC_OR_NON_REG_CUE_RE.search(label or ""):
            continue
        if CTA_CUE_RE.search(label or "") or REG_DOMAIN_STRONG_RE.search(u or ""):
            _add(u, 85)

    text = raw_clean_text or ""

    # Priority 4: Markdown links [label](url) with 135-char pre-window & label check
    for m in MD_LINK_RE.finditer(text):
        label, link = m.group(1).strip(), m.group(2).strip()
        pre_win = text[max(0, m.start() - 135) : m.start()]
        post_win = text[m.end() : min(len(text), m.end() + 45)]
        if DOC_OR_NON_REG_CUE_RE.search(label) or DOC_OR_NON_REG_CUE_RE.search(pre_win[-45:]):
            continue
        is_url_anchor = bool(re.match(r"^https?://", label, re.I) or re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,10}/?.*", label, re.I))
        if (
            CTA_CUE_RE.search(label)
            or CTA_CUE_RE.search(pre_win)
            or CTA_CUE_RE.search(post_win)
            or REG_DOMAIN_STRONG_RE.search(link)
            or (is_url_anchor and CTA_CUE_RE.search(pre_win))
        ):
            _add(link, 78)

    # Priority 5a: Bare https:// URLs near CTA or strong reg domain
    for m in BARE_URL_RE.finditer(text):
        link = m.group(1)
        pre_win = text[max(0, m.start() - 110) : m.start()]
        if DOC_OR_NON_REG_CUE_RE.search(pre_win[-45:]):
            continue
        if CTA_CUE_RE.search(pre_win) or REG_DOMAIN_STRONG_RE.search(link):
            _add(link, 70)

    # Priority 5b: Protocol-less domains in 110-char window after CTA cue (e.g. hegai.space/hackathon_2105)
    for m in PROTOCOL_LESS_DOMAIN_RE.finditer(text):
        dom = m.group(1).rstrip(".,;:!?)")
        # Skip if already part of an http(s):// URL
        prefix = text[max(0, m.start() - 8) : m.start()].lower()
        if "://" in prefix or "@" in prefix:
            continue
        pre_win = text[max(0, m.start() - 110) : m.start()]
        if DOC_OR_NON_REG_CUE_RE.search(pre_win[-45:]):
            continue
        if CTA_CUE_RE.search(pre_win) or REG_DOMAIN_STRONG_RE.search(dom):
            _add("https://" + dom, 65)

    ranked = sorted(scored.values(), key=lambda x: -x[0])
    return [u for _, u in ranked[:limit]]
