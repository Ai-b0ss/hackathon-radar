"""Registration page verifier & structural form/status analyzer for Hackathon Radar v2 (W01).

Adapts production safety & specificity patterns from local collector modules
(`link_verifier.py`, `http_client.py`, `telegram_public.py`) and integrates with the
$0 anti-WAF fetch stack (`providers/waf_fetch.py`):

1. URL Specificity Guard: distinguishes concrete registration pages / forms / Telegram bots
   from aggregator homepages & container hubs (preventing false closures from FAQ text).
2. Short-Link & Redirect Expansion: unwraps static wrappers (`vk.com/away.php`, `google.com/url`,
   `api.vc.ru/redirect`, `t.me/iv`) and safely resolves live shorteners (`vk.cc`, `clck.ru`,
   `forms.gle`, `2w.ru`, `bit.ly`, `ya.cc`, `away.vk.ru`) hop-by-hop with SSRF DNS checks.
3. Anti-WAF Fetch & Honest Liveness: classifies `alive`, `dead` (404/410/soft-404),
   `unverified_blocked` (401/403/WAF), `captcha_blocked` (NEVER bypassed!), `transient_error`,
   and `skipped_non_concrete`.
4. Structural DOM & Semantic Analysis: detects `<form>` inputs, embedded form iframes
   (Yandex/Google Forms, Timepad, Tilda, Airtable, Typeform, Tally), active vs disabled CTA
   buttons, explicit "registration open" vs "registration closed" banners (with FAQ guard),
   and enriches `registration_checks`, `deadline`, `prize_rub`, `prize_type`, `has_prize`,
   `event_start`, `event_end`, `format_mode`, `cities`, and `state`.
5. Optional SQLite WAL TTL cache (opt-in via `cache_db_path`, disabled by default).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from bs4 import BeautifulSoup

from extractor import enrich_from_registration_page, extract_event
from extractor.normalize import decode_html_bytes, norm_whitespace
from providers.types import FetchRequest
from providers.waf_fetch import (
    WafFetchResult,
    classify_waf_response,
    detect_waf_vendor,
    fetch_with_browser,
    fetch_with_curl_cffi,
    normalize_redirect_location,
    resolve_browser_waf_config,
    validate_public_url,
)
from url_canon import canonicalize_url, clean_display_url, is_container_item, unwrap_redirect

UrlSpecificity = Literal[
    "concrete_registration",
    "short_link",
    "telegram_bot",
    "telegram_post",
    "non_concrete_container",
    "invalid_url",
]
LivenessStatus = Literal[
    "alive",
    "dead",
    "unverified_blocked",
    "captcha_blocked",
    "transient_error",
    "skipped_non_concrete",
]
RegistrationStatus = Literal[
    "open",
    "closed",
    "not_started",
    "restricted",
    "dead",
    "blocked",
    "captcha_blocked",
    "unknown",
]

SHORTENER_HOSTS: frozenset[str] = frozenset({
    "vk.cc",
    "clck.ru",
    "bit.ly",
    "tinyurl.com",
    "goo.su",
    "2w.ru",
    "ya.cc",
    "t.co",
    "u.to",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "goo.gl",
    "shorturl.at",
    "surl.li",
    "kutt.it",
    "forms.gle",
    "away.vk.ru",
    "away.vk.com",
    "vk.me",
})

FORM_PLATFORM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("yandex_forms", re.compile(r"(?:forms\.yandex\.(?:ru|com)|yandex\.ru/forms)", re.I)),
    ("google_forms", re.compile(r"(?:docs\.google\.com/forms|forms\.gle/)", re.I)),
    ("timepad", re.compile(r"timepad\.ru/event/", re.I)),
    ("leader_id", re.compile(r"leader-id\.ru/events/\d+", re.I)),
    ("codenrock", re.compile(r"codenrock\.com/contests/", re.I)),
    ("itmo_events", re.compile(r"itmo\.events/events/", re.I)),
    ("dorahacks", re.compile(r"dorahacks\.io/hackathon/", re.I)),
    ("typeform", re.compile(r"typeform\.com/to/", re.I)),
    ("tally", re.compile(r"tally\.so/r/", re.I)),
    ("airtable", re.compile(r"airtable\.com/(?:app|shr|pag)", re.I)),
    ("academrosta_quiz", re.compile(r"academrosta\.[^/]+/quiz/", re.I)),
    ("tilda", re.compile(r"tilda\.ws/|project\d+\.tilda", re.I)),
    ("bitrix24", re.compile(r"bitrix24\.(?:ru|site)/pub/form/", re.I)),
)

EMBEDDED_FORM_IFRAME_RE = re.compile(
    r"forms\.yandex\.|docs\.google\.com/forms|forms\.gle|timepad\.ru|typeform\.com|"
    r"tally\.so|airtable\.com|bitrix24\.(?:ru|site)/pub/form|tilda\.ws|quiz",
    re.I,
)

BLACKLIST_EXT_RE = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|pdf|docx?|xlsx?|pptx?|zip|rar|7z|mp4|mp3|avi|css|js)(?:\?|$)",
    re.I,
)

REG_SIGNAL_RE = re.compile(
    r"регистрац|при[её]м заяв|подать заяв|дедлайн|призов|₽|рубл|участник|команд|"
    r"организатор|формат|финал|студент|зарегистрир|анкет|форма|заявк|"
    r"\b(?:register|registration|deadline|prize|submission|apply|team|event)\b|"
    r"\d{1,2}\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)",
    re.I,
)

CTA_BUTTON_RE = re.compile(
    r"зарегистрир\w*|регистрац\w*|подать\s+заявк\w*|отправить\s+заявк\w*|принять\s+участие|"
    r"участвовать|записаться|заполнить\s+анкет\w*|перейти\s+к\s+регистрац|войти\s+и\s+зарегистрир|"
    r"начать\s+регистрац|оставить\s+заявк\w*|податься|"
    r"\b(?:register(?:\s+now)?|apply(?:\s+now)?|sign\s*up|submit\s+application|join\s+(?:now|hackathon|event)|participate)\b",
    re.I,
)

DISABLED_CLASS_RE = re.compile(r"\b(?:disabled|is-disabled|btn-disabled|inactive|closed|ended|finished)\b", re.I)

FAQ_QUESTION_RE = re.compile(
    r"\?|(?:^|\b)(?:можно\s+ли|могу\s+ли|как\s+зарегистрир|как\s+подать|как\s+принять|"
    r"что\s+нужно|где\s+пройд|кто\s+может|почему|can\s+i\s+|how\s+to\s+|how\s+do\s+i)\b",
    re.I,
)

EXPLICIT_OPEN_RE = re.compile(
    r"регистрация\s+(?:уже\s+)?открыта|открыт[ао]?\s+(?:регистрац\w*|набор|при[её]м\s+заяв\w*)|"
    r"ид[её]т\s+(?:регистрац\w*|при[её]м\s+заяв\w*|набор)|при[её]м\s+заявок\s+открыт|"
    r"заявки\s+принимаются|успей(?:те)?\s+(?:зарегистрир\w*|подать\s+заявк\w*)|"
    r"\b(?:registration\s+(?:is\s+)?open|applications?\s+(?:are\s+)?open|register\s+now|apply\s+now)\b",
    re.I,
)

EXPLICIT_NOT_STARTED_RE = re.compile(
    r"регистрация\s+(?:скоро\s+)?откроется|скоро\s+откроется\s+регистрац\w*|"
    r"при[её]м\s+заявок\s+(?:начн[её]тся|откроется)|"
    r"\b(?:registration\s+opens\s+(?:soon|on)|coming\s+soon)\b",
    re.I,
)

EXPLICIT_CLOSED_RE = re.compile(
    r"регистрация\s+(?:на\s+[^.!?\n]{1,70}?\s+)?(?:уже\s+)?(?:закрыта|завершена|окончена|приостановлена)|"
    r"при[её]м\s+заявок\s+(?:на\s+[^.!?\n]{1,60}?\s+)?(?:уже\s+)?(?:закрыт|заверш[её]н|окончен|приостановлен|подош[её]л\s+к\s+концу)|"
    r"набор\s+(?:участников\s+|команд\s+)?(?:закрыт|заверш[её]н|окончен)|"
    r"форма\s+(?:уже\s+)?(?:закрыта|больше\s+не\s+принимает\s+ответ|не\s+принимает\s+заяв)|"
    r"опрос\s+(?:заверш[её]н|закрыт)|места\s+закончились|лимит\s+участников\s+исчерпан|"
    r"(?:мероприятие|хакатон|конкурс|чемпионат|соревнование)\s+(?:уже\s+)?(?:завершено|заверш[её]н|окончено|состоялся|прош[её]л)|"
    r"подведены\s+итоги|"
    r"\b(?:registration\s+(?:is\s+)?(?:closed|ended|over)|applications?\s+(?:are\s+)?(?:closed|ended)|"
    r"no\s+longer\s+accepting\s+(?:responses|applications|submissions)|this\s+form\s+is\s+closed|"
    r"submissions?\s+(?:are\s+)?closed|event\s+has\s+ended|contest\s+has\s+ended)\b",
    re.I,
)

# Guard against generic FAQ/conditional sentences like "Или регистрация на них уже закрыта"
HYPOTHETICAL_CLOSED_PREFIX_RE = re.compile(
    r"(?:^|\b)(?:или|если|когда|после|до\s+того\s+как|успей(?:те)?\s+до|в\s+случае|whether|if|when|before)\s+[^.!?\n]{0,40}$",
    re.I,
)

SOFT_404_RE = re.compile(
    r"форма\s+не\s+найдена|опрос\s+не\s+найден|анкета\s+не\s+найдена|"
    r"страница\s+не\s+найдена|ошибка\s+404|мероприятие\s+не\s+найдено|удалено\s+владельцем|"
    r"\b(?:404\s+not\s+found|page\s+not\s+found|form\s+not\s+found|this\s+form\s+does\s+not\s+exist)\b",
    re.I,
)

NON_REG_FORM_ACTION_RE = re.compile(r"/(?:search|login|signin|auth|logout|subscribe|newsletter|cookie)\b", re.I)
REG_INPUT_NAME_HINT_RE = re.compile(
    r"name|fio|фио|email|mail|phone|tel|telegram|tg|team|команд|university|вуз|city|город|github|role|track|трек|answer|question",
    re.I,
)

_ALIVE_TTL_SEC = 6 * 3600
_DEAD_TTL_SEC = 2 * 3600
_TRANSIENT_TTL_SEC = 30 * 60


@dataclass
class RegistrationVerificationResult:
    """Structured outcome of verifying a single candidate registration URL."""

    original_url: str
    final_url: str
    specificity: UrlSpecificity
    liveness: LivenessStatus
    registration_status: RegistrationStatus
    http_status: int | None = None
    title: str = ""
    evidence: list[str] = field(default_factory=list)
    redirect_chain: list[str] = field(default_factory=list)
    short_link_expanded: bool = False
    has_registration_form: bool = False
    form_field_count: int = 0
    form_provider: str | None = None
    cta_buttons: list[str] = field(default_factory=list)
    disabled_cta_buttons: list[str] = field(default_factory=list)
    status_signals: list[str] = field(default_factory=list)
    tier_used: str = "tier1_direct_python"
    waf_vendor: str | None = None
    error: str | None = None
    error_class: str | None = None
    extracted_deadline: str | None = None
    extracted_prize_rub: int | None = None
    extracted_prize_type: str | None = None
    extracted_has_prize: bool = False
    extracted_event_start: str | None = None
    extracted_event_end: str | None = None
    extracted_format: str | None = None
    extracted_cities: list[str] = field(default_factory=list)
    restricted_for_uni_students: bool = False
    outbound_reg_links: list[str] = field(default_factory=list)
    latency_ms: int = 0
    from_cache: bool = False

    def to_check_dict(self) -> dict[str, Any]:
        """Convert to backward-compatible `registration_checks[]` entry with W01 enrichments."""
        if self.liveness == "alive":
            legacy_status = "read" if (self.evidence or self.has_registration_form or self.cta_buttons or self.registration_status != "unknown") else "no_event_evidence"
        elif self.liveness == "skipped_non_concrete":
            legacy_status = "skipped_non_concrete"
        elif self.liveness == "captcha_blocked":
            legacy_status = "captcha_blocked"
        elif self.liveness == "dead":
            legacy_status = "dead"
        elif self.liveness == "unverified_blocked":
            legacy_status = "blocked"
        else:
            legacy_status = "error"

        rec: dict[str, Any] = {
            "url": self.final_url,
            "status": legacy_status,
            "title": self.title[:180],
            "evidence": self.evidence[:8],
            "specificity": self.specificity,
            "liveness": self.liveness,
            "registration_status": self.registration_status,
            "http_status": self.http_status,
            "has_registration_form": self.has_registration_form,
            "cta_buttons": self.cta_buttons[:5],
            "tier_used": self.tier_used,
        }
        if self.original_url and canonicalize_url(self.original_url) != canonicalize_url(self.final_url):
            rec["original_url"] = self.original_url
        if self.short_link_expanded:
            rec["short_link_expanded"] = True
        if len(self.redirect_chain) > 1:
            rec["redirect_chain"] = self.redirect_chain[:8]
        if self.form_provider:
            rec["form_provider"] = self.form_provider
        if self.disabled_cta_buttons:
            rec["disabled_cta_buttons"] = self.disabled_cta_buttons[:3]
        if self.status_signals:
            rec["status_signals"] = self.status_signals[:6]
        if self.waf_vendor:
            rec["waf_vendor"] = self.waf_vendor
        if self.error:
            rec["error"] = self.error
        if self.error_class and self.error_class != "ok":
            rec["error_class"] = self.error_class
        if self.extracted_deadline:
            rec["extracted_deadline"] = self.extracted_deadline
        if self.extracted_prize_rub is not None:
            rec["extracted_prize_rub"] = self.extracted_prize_rub
        if self.outbound_reg_links:
            rec["outbound_reg_links"] = self.outbound_reg_links[:3]
        return rec


def detect_form_provider(url: str, html_str: str = "") -> str | None:
    """Identify the registration form / event platform from URL or embedded HTML."""
    u = url or ""
    p = urlsplit(u)
    host = (p.hostname or "").lower().removeprefix("www.")
    path = (p.path or "/").strip("/")

    if host in ("t.me", "telegram.me", "telegram.dog") and path and path.split("/")[0].lower().endswith("bot"):
        return "telegram_bot"
    for name, pat in FORM_PLATFORM_PATTERNS:
        if pat.search(u):
            return name
    if html_str:
        head = html_str[:25_000]
        for name, pat in FORM_PLATFORM_PATTERNS:
            if name in ("yandex_forms", "google_forms", "timepad", "typeform", "tally", "airtable", "bitrix24") and pat.search(head):
                return name
        if "tilda" in head.lower() and ("t-form" in head.lower() or "t-rec" in head.lower()):
            return "tilda"
    return None


def unwrap_static_redirect(url: str) -> tuple[str, bool]:
    """Unwrap zero-network redirect wrappers (`vk.com/away.php`, `google.com/url`, `t.me/iv`)."""
    raw = (url or "").strip()
    if not raw:
        return "", False
    cur = unwrap_redirect(raw)
    # Also handle t.me/iv?url=...
    p = urlsplit(cur)
    host = (p.hostname or "").lower().removeprefix("www.")
    if host in ("t.me", "telegram.me") and p.path.rstrip("/") == "/iv":
        q = dict(parse_qsl(p.query))
        if q.get("url"):
            cand = unquote(q["url"]).strip()
            if cand.startswith(("http://", "https://")):
                cur = cand
    changed = cur != raw
    return cur, changed


def is_shortener_url(url: str) -> bool:
    """Return True if URL belongs to a known URL shortener or interstitial redirect host."""
    p = urlsplit((url or "").strip())
    host = (p.hostname or "").lower().removeprefix("www.")
    if host in SHORTENER_HOSTS:
        return True
    if host == "vk.com" and p.path.lower().startswith("/away.php"):
        return True
    if host == "google.com" and p.path.lower() == "/url":
        return True
    return False


def classify_registration_url_specificity(url: str) -> tuple[UrlSpecificity, str]:
    """Classify whether `url` points to a concrete registration page, short link, TG bot, or container hub."""
    raw = (url or "").strip()
    if not raw:
        return "invalid_url", "empty_url"
    p = urlsplit(raw)
    if p.scheme.lower() not in ("http", "https") or not p.hostname or p.username or p.password:
        return "invalid_url", "non_http_or_unsafe_url"
    host = p.hostname.lower().removeprefix("www.")
    path = (p.path or "/").rstrip("/") or "/"

    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.endswith((".local", ".internal", ".localhost")):
        return "invalid_url", "private_or_local_host"
    if BLACKLIST_EXT_RE.search(path):
        return "invalid_url", "binary_or_document_extension"

    if is_shortener_url(raw):
        return "short_link", f"shortener_host:{host}"

    # Telegram links: distinguish registration bots, concrete posts, and non-concrete channels
    if host in ("t.me", "telegram.me", "telegram.dog"):
        segs = [s for s in path.split("/") if s]
        if not segs:
            return "non_concrete_container", "telegram_root"
        if segs[0] == "s":
            if len(segs) >= 3 and segs[2].isdigit():
                return "telegram_post", "telegram_concrete_post"
            return "non_concrete_container", "telegram_channel_stream"
        if len(segs) >= 2 and segs[1].isdigit():
            return "telegram_post", "telegram_concrete_post"
        if segs[0].lower().endswith("bot"):
            return "telegram_bot", f"telegram_bot:{segs[0]}"
        if segs[0].startswith("+") or segs[0].lower() == "joinchat":
            return "concrete_registration", "telegram_invite_link"
        return "non_concrete_container", "telegram_channel_without_post_id"

    # Known form/contest platforms are always concrete registration targets
    if detect_form_provider(raw):
        return "concrete_registration", "known_form_or_contest_platform"

    # Container / aggregator hub guard (from url_canon.py + R08 Gate 0)
    if is_container_item(raw):
        return "non_concrete_container", "container_or_aggregator_hub"

    return "concrete_registration", "concrete_event_or_registration_url"


def _has_non_hypothetical_closed_match(text_s: str) -> str | None:
    """Return matched explicit-closed phrase if NOT preceded by FAQ/conditional cues."""
    for m in EXPLICIT_CLOSED_RE.finditer(text_s or ""):
        prefix = (text_s or "")[max(0, m.start() - 55) : m.start()]
        if HYPOTHETICAL_CLOSED_PREFIX_RE.search(prefix):
            continue
        return norm_whitespace(m.group(0))
    return None


def _inspect_dom_structure(html_str: str, url: str) -> dict[str, Any]:
    """Structurally inspect HTML DOM for registration forms, embedded form iframes, and CTA buttons."""
    out: dict[str, Any] = {
        "has_registration_form": False,
        "form_field_count": 0,
        "cta_buttons": [],
        "disabled_cta_buttons": [],
        "embedded_form_urls": [],
        "telegram_bot_alive": False,
        "telegram_bot_missing": False,
        "title": "",
        "visible_blocks": [],
    }
    if not html_str or not html_str.strip():
        return out

    try:
        page = BeautifulSoup(html_str, "html.parser")
    except Exception:
        return out

    if page.title:
        out["title"] = norm_whitespace(page.title.get_text(" ", strip=True))[:220]

    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
    if host in ("t.me", "telegram.me", "telegram.dog"):
        tg_title = page.select_one(".tgme_page_title")
        tg_btn = page.select_one("a.tgme_action_button_new, a.tgme_action_button")
        if tg_title and norm_whitespace(tg_title.get_text(" ", strip=True)):
            out["telegram_bot_alive"] = True
            if not out["title"]:
                out["title"] = norm_whitespace(tg_title.get_text(" ", strip=True))[:220]
            if tg_btn:
                btn_lbl = norm_whitespace(tg_btn.get_text(" ", strip=True))
                if btn_lbl:
                    out["cta_buttons"].append(btn_lbl[:80])
        elif "if you have telegram, you can contact" in html_str.lower() and not tg_title:
            out["telegram_bot_missing"] = True

    # 1. Inspect <form> elements (ignore pure search/login/newsletter forms)
    best_form_fields = 0
    for form in page.find_all("form"):
        action = str(form.get("action") or "")
        role = str(form.get("role") or "").lower()
        cls_id = f"{' '.join(form.get('class') or [])} {form.get('id') or ''}".lower()
        if role == "search" or NON_REG_FORM_ACTION_RE.search(action) or "search" in cls_id or "cookie" in cls_id:
            continue

        interactive_inputs = []
        has_password = False
        has_reg_hint = False
        for el in form.find_all(["input", "select", "textarea"]):
            tag = el.name.lower()
            itype = str(el.get("type") or "text").lower() if tag == "input" else tag
            if itype in ("hidden", "submit", "button", "image", "reset", "search"):
                continue
            if itype == "password":
                has_password = True
            interactive_inputs.append(el)
            meta_s = " ".join(
                str(el.get(attr) or "")
                for attr in ("name", "id", "placeholder", "aria-label")
            )
            if REG_INPUT_NAME_HINT_RE.search(meta_s):
                has_reg_hint = True

        # Pure login form (only email/username + password, <= 2 inputs) is not a standalone reg form
        if has_password and len(interactive_inputs) <= 2 and not re.search(r"регистр|register|signup", form.get_text(" ", strip=True), re.I):
            continue

        form_text = norm_whitespace(form.get_text(" ", strip=True))
        if len(interactive_inputs) >= 2 or (len(interactive_inputs) == 1 and (has_reg_hint or CTA_BUTTON_RE.search(form_text))):
            best_form_fields = max(best_form_fields, len(interactive_inputs))
            out["has_registration_form"] = True

    out["form_field_count"] = best_form_fields

    # 2. Inspect embedded form <iframe>s (Yandex/Google Forms, Timepad, Typeform, Tally, etc.)
    for ifr in page.find_all("iframe"):
        src = str(ifr.get("src") or ifr.get("data-src") or "").strip()
        if src and EMBEDDED_FORM_IFRAME_RE.search(src):
            abs_src = urljoin(url, src)
            out["embedded_form_urls"].append(abs_src)
            out["has_registration_form"] = True

    # 3. Inspect hosted form platform DOM markers (Yandex Forms / Google Forms / Quiz SPAs)
    provider_hint = detect_form_provider(url, html_str)
    is_closed_form_url = urlsplit(url).path.rstrip("/").lower().endswith("/closedform")
    if is_closed_form_url:
        out["has_registration_form"] = False
    elif provider_hint in ("yandex_forms", "google_forms", "typeform", "tally", "academrosta_quiz"):
        if not SOFT_404_RE.search(html_str) and not _has_non_hypothetical_closed_match(html_str):
            if any(tok in html_str.lower() for tok in ("<input", "<textarea", "survey", "quiz", "form", "вопрос", "анкет", "submit", "отправить", "начать")):
                out["has_registration_form"] = True

    # 4. Inspect CTA buttons / links / submit inputs
    seen_cta: set[str] = set()
    seen_dis: set[str] = set()
    for el in page.find_all(["button", "a", "input"]):
        tag = el.name.lower()
        if tag == "input":
            if str(el.get("type") or "").lower() not in ("submit", "button"):
                continue
            label = norm_whitespace(str(el.get("value") or el.get("aria-label") or ""))
        else:
            label = norm_whitespace(el.get_text(" ", strip=True) or str(el.get("aria-label") or ""))
        if not label or len(label) > 55:
            continue
        if FAQ_QUESTION_RE.search(label):
            continue
        if not CTA_BUTTON_RE.search(label):
            continue

        classes_str = " ".join(el.get("class") or [])
        is_disabled = (
            el.has_attr("disabled")
            or str(el.get("aria-disabled") or "").lower() == "true"
            or bool(DISABLED_CLASS_RE.search(classes_str))
        )
        key = label.lower()
        if is_disabled:
            if key not in seen_dis:
                seen_dis.add(key)
                out["disabled_cta_buttons"].append(label)
        else:
            if key not in seen_cta:
                seen_cta.add(key)
                out["cta_buttons"].append(label)

    # 5. Clean visible evidence lines (stripping script/style/nav/footer)
    body = page.select_one("main") or page.select_one("article") or page.body or page
    for bad in body.select("script,style,noscript,svg,nav,footer,aside"):
        bad.decompose()
    blocks = [norm_whitespace(s)[:180] for s in body.stripped_strings if norm_whitespace(s)]
    out["visible_blocks"] = blocks
    return out


def analyze_registration_content(
    *,
    original_url: str,
    final_url: str,
    today: dt.date,
    raw_html: bytes | None = None,
    text: str = "",
    title: str = "",
    evidence_blocks: list[str] | None = None,
    json_ld_events: list[dict[str, Any]] | None = None,
    http_status: int | None = 200,
    tier_used: str = "tier1_direct_python",
    waf_vendor: str | None = None,
    redirect_chain: list[str] | None = None,
    short_link_expanded: bool = False,
) -> RegistrationVerificationResult:
    """Analyze fetched registration page HTML/text for form, CTAs, open/closed status, and event facts."""
    canon_final = clean_display_url(final_url or original_url)
    spec, spec_reason = classify_registration_url_specificity(canon_final)
    chain = list(redirect_chain or ([original_url] if original_url == canon_final else [original_url, canon_final]))

    html_str = decode_html_bytes(raw_html) if raw_html else ""
    dom = _inspect_dom_structure(html_str, canon_final) if html_str else {
        "has_registration_form": False,
        "form_field_count": 0,
        "cta_buttons": [],
        "disabled_cta_buttons": [],
        "embedded_form_urls": [],
        "telegram_bot_alive": False,
        "telegram_bot_missing": False,
        "title": title or "",
        "visible_blocks": list(evidence_blocks or []),
    }

    eff_title = (title or dom.get("title") or "")[:220]
    blocks = list(evidence_blocks or dom.get("visible_blocks") or [])
    evidence = [
        norm_whitespace(x)[:180]
        for x in blocks
        if REG_SIGNAL_RE.search(x) and not SOFT_404_RE.search(x)
    ][:8]
    combined_text = norm_whitespace(" ".join([eff_title, text or ""] + blocks))[:10_000]
    form_provider = detect_form_provider(canon_final, html_str)
    if not form_provider and dom["has_registration_form"]:
        form_provider = "custom_form"

    # Extract structured deadline/prize/lifecycle via R07 extractor
    reg_ev = extract_event(
        url=canon_final,
        title=eff_title,
        text=combined_text,
        html_raw=raw_html,
        today=today,
    )
    # Honor Go-parsed JSON-LD hints if present
    jsonld_dl = None
    jsonld_start = None
    jsonld_end = None
    for jev in json_ld_events or []:
        if not isinstance(jev, dict):
            continue
        if not jsonld_start and isinstance(jev.get("startDate"), str) and len(jev["startDate"]) >= 10:
            jsonld_start = jev["startDate"][:10]
        if not jsonld_end and isinstance(jev.get("endDate"), str) and len(jev["endDate"]) >= 10:
            jsonld_end = jev["endDate"][:10]
        offers = jev.get("offers")
        if isinstance(offers, dict) and isinstance(offers.get("validThrough"), str) and not jsonld_dl:
            jsonld_dl = offers["validThrough"][:10]
        elif isinstance(offers, list):
            for of in offers:
                if isinstance(of, dict) and isinstance(of.get("validThrough"), str) and not jsonld_dl:
                    jsonld_dl = of["validThrough"][:10]

    ext_deadline = reg_ev.registration_deadline or jsonld_dl
    ext_start = reg_ev.event_start or jsonld_start
    ext_end = reg_ev.event_end or jsonld_end
    outbound_links = [
        u for u in dict.fromkeys(list(dom["embedded_form_urls"]) + list(reg_ev.registration_links))
        if not urlsplit(u).path.rstrip("/").lower().endswith("/abuse")
    ][:3]

    # Container pages MUST NOT infer open/closed state from generic portal FAQ text!
    if spec == "non_concrete_container":
        return RegistrationVerificationResult(
            original_url=original_url,
            final_url=canon_final,
            specificity=spec,
            liveness="skipped_non_concrete",
            registration_status="unknown",
            http_status=http_status,
            title=eff_title,
            evidence=evidence,
            redirect_chain=chain,
            short_link_expanded=short_link_expanded,
            form_provider=form_provider,
            status_signals=[f"container_guard:{spec_reason}"],
            tier_used=tier_used,
            waf_vendor=waf_vendor,
        )

    # Check soft-404 / deleted form or missing Telegram bot
    status_signals: list[str] = []
    if http_status in (404, 410):
        return RegistrationVerificationResult(
            original_url=original_url,
            final_url=canon_final,
            specificity=spec,
            liveness="dead",
            registration_status="dead",
            http_status=http_status,
            title=eff_title,
            evidence=evidence,
            redirect_chain=chain,
            short_link_expanded=short_link_expanded,
            form_provider=form_provider,
            status_signals=[f"http_{http_status}"],
            tier_used=tier_used,
            waf_vendor=waf_vendor,
            error=f"HTTP_{http_status}",
            error_class=f"http_{http_status}",
        )

    if dom.get("telegram_bot_missing"):
        return RegistrationVerificationResult(
            original_url=original_url,
            final_url=canon_final,
            specificity=spec,
            liveness="dead",
            registration_status="dead",
            http_status=http_status,
            title=eff_title,
            evidence=evidence,
            redirect_chain=chain,
            short_link_expanded=short_link_expanded,
            form_provider="telegram_bot",
            status_signals=["telegram_bot_not_found"],
            tier_used=tier_used,
            waf_vendor=waf_vendor,
            error="telegram_bot_not_found",
        )

    if (
        SOFT_404_RE.search(f"{eff_title} {combined_text[:1200]}")
        and not dom["has_registration_form"]
        and not dom["cta_buttons"]
        and len(evidence) == 0
    ):
        return RegistrationVerificationResult(
            original_url=original_url,
            final_url=canon_final,
            specificity=spec,
            liveness="dead",
            registration_status="dead",
            http_status=http_status,
            title=eff_title,
            evidence=[],
            redirect_chain=chain,
            short_link_expanded=short_link_expanded,
            form_provider=form_provider,
            status_signals=["soft_404_not_found"],
            tier_used=tier_used,
            waf_vendor=waf_vendor,
            error="soft_404",
            error_class="http_404",
        )

    # Determine registration_status with strict precedence
    closed_match = _has_non_hypothetical_closed_match(combined_text)
    if not closed_match and urlsplit(canon_final).path.rstrip("/").lower().endswith("/closedform"):
        closed_match = "google_forms_closedform"
    open_match = EXPLICIT_OPEN_RE.search(combined_text)
    not_started_match = EXPLICIT_NOT_STARTED_RE.search(combined_text)
    has_future_dl = bool(ext_deadline and ext_deadline >= today.isoformat())
    has_past_dl = bool(ext_deadline and ext_deadline < today.isoformat())

    reg_status: RegistrationStatus = "unknown"
    if closed_match:
        reg_status = "closed"
        status_signals.append(f"explicit_closed:{closed_match[:60]}")
    elif "structured_is_finished" in reg_ev.lifecycle_reasons:
        reg_status = "closed"
        status_signals.append("extractor_closed:structured_is_finished")
    elif has_past_dl:
        reg_status = "closed"
        status_signals.append(f"deadline_passed:{ext_deadline}")
    elif dom["disabled_cta_buttons"] and not dom["cta_buttons"] and not dom["has_registration_form"]:
        reg_status = "closed"
        status_signals.append(f"disabled_cta:{dom['disabled_cta_buttons'][0][:40]}")
    elif reg_ev.restricted_for_uni_students:
        reg_status = "restricted"
        status_signals.append("restricted_school_only")
    elif not_started_match and not dom["has_registration_form"] and not open_match:
        reg_status = "not_started"
        status_signals.append(f"not_started:{norm_whitespace(not_started_match.group(0))[:50]}")
    else:
        if dom["has_registration_form"]:
            status_signals.append(f"form_detected:{form_provider or 'html_form'}")
        if dom["cta_buttons"]:
            status_signals.append(f"cta_button:{dom['cta_buttons'][0][:40]}")
        if open_match:
            status_signals.append(f"explicit_open:{norm_whitespace(open_match.group(0))[:50]}")
        if has_future_dl:
            status_signals.append(f"future_deadline:{ext_deadline}")
        if dom.get("telegram_bot_alive"):
            status_signals.append("telegram_bot_active")
        if status_signals:
            reg_status = "open"

    return RegistrationVerificationResult(
        original_url=original_url,
        final_url=canon_final,
        specificity=spec,
        liveness="alive",
        registration_status=reg_status,
        http_status=http_status,
        title=eff_title,
        evidence=evidence,
        redirect_chain=chain,
        short_link_expanded=short_link_expanded,
        has_registration_form=bool(dom["has_registration_form"]),
        form_field_count=int(dom["form_field_count"]),
        form_provider=form_provider,
        cta_buttons=list(dom["cta_buttons"][:5]),
        disabled_cta_buttons=list(dom["disabled_cta_buttons"][:3]),
        status_signals=status_signals,
        tier_used=tier_used,
        waf_vendor=waf_vendor,
        extracted_deadline=ext_deadline,
        extracted_prize_rub=reg_ev.prize_rub,
        extracted_prize_type=reg_ev.prize_type if reg_ev.prize_type != "none" else None,
        extracted_has_prize=bool(reg_ev.has_prize),
        extracted_event_start=ext_start,
        extracted_event_end=ext_end,
        extracted_format=reg_ev.format if reg_ev.format != "unknown" else None,
        extracted_cities=list(reg_ev.cities),
        restricted_for_uni_students=bool(reg_ev.restricted_for_uni_students),
        outbound_reg_links=outbound_links,
    )


class RegistrationCheckCache:
    """Optional SQLite WAL TTL cache for registration verifications (adapted from link_verifier.py)."""

    _SCHEMA = """
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    CREATE TABLE IF NOT EXISTS reg_verify_cache (
        url_hash TEXT PRIMARY KEY,
        canonical_url TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        expires_at REAL NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_reg_cache_exp ON reg_verify_cache(expires_at ASC);
    """

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            with conn:
                conn.executescript(self._SCHEMA)
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 10000;")
        return conn

    @staticmethod
    def _key(url: str) -> str:
        return hashlib.sha256(canonicalize_url(url).encode("utf-8")).hexdigest()[:32]

    def get(self, url: str, *, now_ts: float | None = None) -> RegistrationVerificationResult | None:
        ts = time.time() if now_ts is None else now_ts
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT payload_json FROM reg_verify_cache WHERE url_hash = ? AND expires_at > ?",
                (self._key(url), ts),
            ).fetchone()
            if not row:
                return None
            data = json.loads(row["payload_json"])
            data["from_cache"] = True
            return RegistrationVerificationResult(**data)
        except Exception:
            return None
        finally:
            conn.close()

    def put(self, result: RegistrationVerificationResult, *, now_ts: float | None = None) -> None:
        ts = time.time() if now_ts is None else now_ts
        if result.liveness == "alive":
            ttl = _ALIVE_TTL_SEC
        elif result.liveness == "dead":
            ttl = _DEAD_TTL_SEC
        else:
            ttl = _TRANSIENT_TTL_SEC
        payload = {
            k: v
            for k, v in result.__dict__.items()
            if k != "from_cache"
        }
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO reg_verify_cache (url_hash, canonical_url, payload_json, expires_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(url_hash) DO UPDATE SET
                        canonical_url = excluded.canonical_url,
                        payload_json = excluded.payload_json,
                        expires_at = excluded.expires_at
                    """,
                    (
                        self._key(result.original_url),
                        canonicalize_url(result.original_url),
                        json.dumps(payload, ensure_ascii=False),
                        ts + ttl,
                    ),
                )
        finally:
            conn.close()


def _result_from_waf_failure(
    original_url: str,
    waf_res: WafFetchResult,
    short_link_expanded: bool,
    specificity: UrlSpecificity,
) -> RegistrationVerificationResult:
    final_u = clean_display_url(waf_res.final_url or original_url)
    if waf_res.status == "captcha_blocked" or waf_res.error_class == "waf_captcha_gate":
        liveness: LivenessStatus = "captcha_blocked"
        reg_status: RegistrationStatus = "captcha_blocked"
    elif waf_res.http_status in (404, 410):
        liveness = "dead"
        reg_status = "dead"
    elif waf_res.http_status in (401, 403) or waf_res.status == "soft_blocked":
        liveness = "unverified_blocked"
        reg_status = "blocked"
    else:
        liveness = "transient_error"
        reg_status = "unknown"

    return RegistrationVerificationResult(
        original_url=original_url,
        final_url=final_u,
        specificity=specificity,
        liveness=liveness,
        registration_status=reg_status,
        http_status=waf_res.http_status,
        title=waf_res.title[:180],
        redirect_chain=list(waf_res.redirect_chain or [original_url]),
        short_link_expanded=short_link_expanded,
        form_provider=detect_form_provider(final_u),
        status_signals=[f"fetch_{liveness}:{waf_res.error_class or waf_res.error or 'unknown'}"],
        tier_used=waf_res.tier_used,
        waf_vendor=waf_res.waf_vendor,
        error=waf_res.error,
        error_class=waf_res.error_class,
        latency_ms=waf_res.latency_ms,
    )


def verify_registration_url(
    url: str,
    today: dt.date,
    *,
    direct_fetch_fn: Callable[[str], tuple[str, bytes]] | None = None,
    enable_curl_cffi: bool = True,
    enable_browser: bool | None = None,
    cascade: Any = None,
    cache: RegistrationCheckCache | None = None,
    timeout: float = 14.0,
    allow_local_test: bool = False,
    resolve_dns: bool = True,
) -> RegistrationVerificationResult:
    """Verify a registration URL end-to-end: static unwrap -> specificity -> direct/WAF fetch -> DOM analysis."""
    t0 = time.monotonic()
    raw_url = (url or "").strip()

    if cache is not None:
        cached = cache.get(raw_url)
        if cached is not None:
            return cached

    unwrapped, static_expanded = unwrap_static_redirect(raw_url)
    spec, spec_reason = classify_registration_url_specificity(unwrapped)
    short_expanded = static_expanded or (spec == "short_link")

    if spec in ("invalid_url", "non_concrete_container"):
        res = RegistrationVerificationResult(
            original_url=raw_url,
            final_url=clean_display_url(unwrapped or raw_url),
            specificity=spec,
            liveness="skipped_non_concrete",
            registration_status="unknown",
            redirect_chain=[raw_url] if unwrapped == raw_url else [raw_url, unwrapped],
            short_link_expanded=static_expanded,
            status_signals=[f"static_guard:{spec_reason}"],
            tier_used="static_guard",
            latency_ms=int((time.monotonic() - t0) * 1000),
        )
        return res

    # For Telegram post links, fetch lightweight ?embed=1 page
    fetch_target = unwrapped
    p_u = urlsplit(unwrapped)
    if spec == "telegram_post" and not p_u.query:
        fetch_target = unwrapped + "?embed=1"

    best_waf_res: WafFetchResult | None = None
    direct_error: str | None = None

    # Stage 1: Direct fetch (if provided, e.g. radar.fetch)
    if direct_fetch_fn is not None and spec != "short_link":
        try:
            final_u, raw_bytes = direct_fetch_fn(fetch_target)
            cls = classify_waf_response(raw_bytes, status_code=200, url=final_u)
            if cls["status"] == "ok":
                chain = [raw_url]
                if unwrapped != raw_url:
                    chain.append(unwrapped)
                if final_u not in chain:
                    chain.append(final_u)
                res = analyze_registration_content(
                    original_url=raw_url,
                    final_url=final_u,
                    today=today,
                    raw_html=raw_bytes,
                    http_status=200,
                    tier_used="tier1_direct_python",
                    waf_vendor=cls["waf_vendor"],
                    redirect_chain=chain,
                    short_link_expanded=short_expanded or (canonicalize_url(final_u) != canonicalize_url(raw_url)),
                )
                res.latency_ms = int((time.monotonic() - t0) * 1000)
                if cache is not None:
                    cache.put(res)
                return res
            if cls["status"] == "captcha_blocked":
                best_waf_res = WafFetchResult(
                    url=raw_url,
                    final_url=final_u,
                    provider="direct_python",
                    tier_used="tier1_direct_python",
                    status="captcha_blocked",
                    http_status=200,
                    raw_html=raw_bytes,
                    waf_vendor=cls["waf_vendor"],
                    error_class="waf_captcha_gate",
                    error="captcha_gate_detected",
                    retryable=False,
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
            else:
                direct_error = cls["error"] or cls["error_class"]
        except Exception as exc:
            direct_error = f"{type(exc).__name__}: {str(exc)[:140]}"
            low = direct_error.lower()
            # Definite HTTP 404 / 410 or SSRF error — don't waste WAF retries
            if "404" in low or "410" in low:
                code = 410 if "410" in low else 404
                res = RegistrationVerificationResult(
                    original_url=raw_url,
                    final_url=clean_display_url(unwrapped),
                    specificity=spec,
                    liveness="dead",
                    registration_status="dead",
                    http_status=code,
                    redirect_chain=[raw_url] if unwrapped == raw_url else [raw_url, unwrapped],
                    short_link_expanded=short_expanded,
                    status_signals=[f"http_{code}"],
                    tier_used="tier1_direct_python",
                    error=f"HTTP_{code}",
                    error_class=f"http_{code}",
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
                if cache is not None:
                    cache.put(res)
                return res
            if "unsafe url" in low or "non-public" in low or "unsupported content type" in low:
                return RegistrationVerificationResult(
                    original_url=raw_url,
                    final_url=clean_display_url(unwrapped),
                    specificity="invalid_url",
                    liveness="skipped_non_concrete",
                    registration_status="unknown",
                    status_signals=[f"blocked:{direct_error[:80]}"],
                    tier_used="tier1_direct_python",
                    error=direct_error,
                    error_class="ssrf_blocked" if "unsafe" in low or "non-public" in low else "unsupported_content_type",
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )

    # Stage 1.5: curl_cffi TLS/JA3 browser impersonation + short-link redirect expansion ($0)
    if best_waf_res is None and enable_curl_cffi:
        cffi_res = fetch_with_curl_cffi(
            fetch_target,
            timeout=timeout,
            allow_local_test=allow_local_test,
            resolve_dns=resolve_dns,
        )
        best_waf_res = cffi_res
        if cffi_res.status == "ok":
            chain = [raw_url]
            for h in cffi_res.redirect_chain:
                if h not in chain:
                    chain.append(h)
            res = analyze_registration_content(
                original_url=raw_url,
                final_url=cffi_res.final_url,
                today=today,
                raw_html=cffi_res.raw_html,
                text=cffi_res.text,
                title=cffi_res.title,
                http_status=cffi_res.http_status,
                tier_used=cffi_res.tier_used,
                waf_vendor=cffi_res.waf_vendor,
                redirect_chain=chain,
                short_link_expanded=short_expanded or len(chain) > 1,
            )
            res.latency_ms = int((time.monotonic() - t0) * 1000)
            if cache is not None:
                cache.put(res)
            return res

    # If interactive CAPTCHA or definite 404/410 or SSRF — STOP immediately (fail-closed!)
    if best_waf_res is not None and (
        best_waf_res.status == "captcha_blocked"
        or not best_waf_res.retryable
        or best_waf_res.http_status in (404, 410)
    ):
        final_spec, _ = classify_registration_url_specificity(best_waf_res.final_url or unwrapped)
        res = _result_from_waf_failure(raw_url, best_waf_res, short_expanded, final_spec)
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        if cache is not None:
            cache.put(res)
        return res

    # Stage 2: Optional FetchCascade ($0 providers only — NEVER spend Keenable/paid credits on reg checks)
    next_target = (best_waf_res.final_url if best_waf_res and best_waf_res.final_url else fetch_target)
    if cascade is not None:
        fb_req = FetchRequest(
            url=next_target,
            priority="normal",
            prefer_js=(best_waf_res is not None and best_waf_res.error_class == "soft_block_spa_shell"),
            waf_hint=best_waf_res.waf_vendor if best_waf_res else None,
        )
        # Filter cascade invocation to $0 unmetered providers only (Class D: jina_anon, markdown_new, browser_waf)
        zero_cost_provs = [
            p for p in getattr(cascade, "providers", [])
            if getattr(p, "name", "") in ("jina_anon", "markdown_new", "browser_waf")
        ]
        if zero_cost_provs:
            from providers.router import FetchCascade
            sub_cascade = FetchCascade(zero_cost_provs)
            fb_doc = sub_cascade.fetch_fallback(fb_req)
            if fb_doc.status == "ok" and (fb_doc.content or fb_doc.raw_html):
                chain = [raw_url]
                for h in (best_waf_res.redirect_chain if best_waf_res else []) + list(fb_doc.redirect_chain or [fb_doc.final_url]):
                    if h and h not in chain:
                        chain.append(h)
                res = analyze_registration_content(
                    original_url=raw_url,
                    final_url=fb_doc.final_url or next_target,
                    today=today,
                    raw_html=fb_doc.raw_html,
                    text=fb_doc.content,
                    title=fb_doc.title,
                    http_status=fb_doc.http_status or 200,
                    tier_used=fb_doc.tier_used or f"tier2_{fb_doc.provider}",
                    waf_vendor=fb_doc.waf_vendor or (best_waf_res.waf_vendor if best_waf_res else None),
                    redirect_chain=chain,
                    short_link_expanded=short_expanded or len(chain) > 1,
                )
                res.latency_ms = int((time.monotonic() - t0) * 1000)
                if cache is not None:
                    cache.put(res)
                return res
            if fb_doc.status == "captcha_blocked":
                res = RegistrationVerificationResult(
                    original_url=raw_url,
                    final_url=clean_display_url(fb_doc.final_url or next_target),
                    specificity=spec,
                    liveness="captcha_blocked",
                    registration_status="captcha_blocked",
                    http_status=fb_doc.http_status,
                    tier_used=fb_doc.tier_used or f"tier2_{fb_doc.provider}",
                    waf_vendor=fb_doc.waf_vendor,
                    error="captcha_gate_detected",
                    error_class="waf_captcha_gate",
                    status_signals=["captcha_blocked"],
                    latency_ms=int((time.monotonic() - t0) * 1000),
                )
                if cache is not None:
                    cache.put(res)
                return res
    else:
        # Stage 2.5 standalone optional local browser fallback (for SPA shells / JS-rendered pages)
        is_br_en, _, _ = resolve_browser_waf_config(enabled=enable_browser)
        if is_br_en:
            br_res = fetch_with_browser(
                next_target,
                enabled=enable_browser,
                timeout_ms=int(timeout * 1200),
                allow_local_test=allow_local_test,
                resolve_dns=resolve_dns,
            )
            if br_res.status == "ok":
                chain = [raw_url]
                for h in (best_waf_res.redirect_chain if best_waf_res else []) + list(br_res.redirect_chain):
                    if h and h not in chain:
                        chain.append(h)
                res = analyze_registration_content(
                    original_url=raw_url,
                    final_url=br_res.final_url,
                    today=today,
                    raw_html=br_res.raw_html,
                    text=br_res.text,
                    title=br_res.title,
                    http_status=br_res.http_status,
                    tier_used=br_res.tier_used,
                    waf_vendor=br_res.waf_vendor,
                    redirect_chain=chain,
                    short_link_expanded=short_expanded or len(chain) > 1,
                )
                res.latency_ms = int((time.monotonic() - t0) * 1000)
                if cache is not None:
                    cache.put(res)
                return res
            if br_res.status == "captcha_blocked":
                best_waf_res = br_res

    if best_waf_res is not None:
        final_spec, _ = classify_registration_url_specificity(best_waf_res.final_url or unwrapped)
        res = _result_from_waf_failure(raw_url, best_waf_res, short_expanded, final_spec)
        res.latency_ms = int((time.monotonic() - t0) * 1000)
        if cache is not None:
            cache.put(res)
        return res

    res = RegistrationVerificationResult(
        original_url=raw_url,
        final_url=clean_display_url(unwrapped),
        specificity=spec,
        liveness="transient_error",
        registration_status="unknown",
        redirect_chain=[raw_url] if unwrapped == raw_url else [raw_url, unwrapped],
        short_link_expanded=short_expanded,
        status_signals=[f"direct_error:{direct_error or 'unknown'}"],
        tier_used="tier1_direct_python",
        error=direct_error or "fetch_failed",
        latency_ms=int((time.monotonic() - t0) * 1000),
    )
    if cache is not None:
        cache.put(res)
    return res


def enrich_item_from_verification(
    item: dict[str, Any],
    ver: RegistrationVerificationResult,
    today: dt.date,
    *,
    raw_html: bytes | None = None,
) -> dict[str, Any]:
    """Enrich empty fields & lifecycle state on a catalog item from a verified concrete registration page."""
    if ver.specificity in ("non_concrete_container", "invalid_url") or ver.liveness != "alive":
        return item

    # If raw_html is provided, also run enrich_from_registration_page for full provenance/extraction parity
    if raw_html:
        cur_ev = extract_event(
            url=item.get("url", ""),
            title=item.get("title", ""),
            text=item.get("evidence_full") or item.get("evidence_excerpt") or "",
            published=item.get("published"),
            today=today,
        )
        if item.get("deadline") and cur_ev.registration_deadline is None:
            cur_ev.registration_deadline = item["deadline"]
        if item.get("prize_rub") and cur_ev.prize_rub is None:
            cur_ev.prize_rub = item["prize_rub"]
        enriched = enrich_from_registration_page(cur_ev, raw_html, ver.final_url, today)
        if ver.extracted_deadline is None and enriched.registration_deadline is not None:
            ver.extracted_deadline = enriched.registration_deadline
        if ver.extracted_prize_rub is None and enriched.prize_rub is not None:
            ver.extracted_prize_rub = enriched.prize_rub
            ver.extracted_has_prize = True
            if enriched.prize_type and enriched.prize_type != "none":
                ver.extracted_prize_type = enriched.prize_type
        if enriched.has_prize and not ver.extracted_has_prize:
            ver.extracted_has_prize = True
            if not ver.extracted_prize_type and enriched.prize_type != "none":
                ver.extracted_prize_type = enriched.prize_type
        if ver.extracted_event_start is None and enriched.event_start is not None:
            ver.extracted_event_start = enriched.event_start
        if ver.extracted_event_end is None and enriched.event_end is not None:
            ver.extracted_event_end = enriched.event_end
        if ver.extracted_format is None and enriched.format != "unknown":
            ver.extracted_format = enriched.format
        if not ver.extracted_cities and enriched.cities:
            ver.extracted_cities = list(enriched.cities)
        if enriched.restricted_for_uni_students:
            ver.restricted_for_uni_students = True

    # 1. Explicit closed registration overrides active/review state
    if ver.registration_status == "closed":
        item["state"] = "closed"
        item["v2_state"] = "closed"
    elif (ver.registration_status == "restricted" or ver.restricted_for_uni_students) and item.get("state") == "review":
        item["state"] = "restricted"
        item["v2_state"] = "restricted"

    # 2. Deadline enrichment (never overwrites existing confirmed deadline)
    if item.get("deadline") is None and ver.extracted_deadline is not None:
        item["deadline"] = ver.extracted_deadline
        if ver.extracted_deadline < today.isoformat():
            item["state"] = "closed"
            item["v2_state"] = "closed"

    # 3. Prize enrichment (preserving cash & non-cash goods like PS5 Slim, Q02 DEF-08!)
    if item.get("prize_rub") is None and ver.extracted_prize_rub is not None:
        item["prize_rub"] = ver.extracted_prize_rub
        item["prize_rub_extracted"] = ver.extracted_prize_rub
        item["has_prize"] = True
        if ver.extracted_prize_type and ver.extracted_prize_type != "none":
            item["prize_type"] = ver.extracted_prize_type
    elif ver.extracted_has_prize and not item.get("has_prize"):
        item["has_prize"] = True
    if item.get("prize_type") in (None, "", "none") and ver.extracted_prize_type and ver.extracted_prize_type != "none":
        item["prize_type"] = ver.extracted_prize_type

    # 4. Event window, format, and cities
    if item.get("event_start") is None and ver.extracted_event_start is not None:
        item["event_start"] = ver.extracted_event_start
    if item.get("event_end") is None and ver.extracted_event_end is not None:
        item["event_end"] = ver.extracted_event_end
    if item.get("format_mode") in (None, "", "unknown") and ver.extracted_format:
        item["format_mode"] = ver.extracted_format
    if not item.get("cities") and ver.extracted_cities:
        item["cities"] = list(ver.extracted_cities)

    return item


__all__ = [
    "LivenessStatus",
    "RegistrationCheckCache",
    "RegistrationStatus",
    "RegistrationVerificationResult",
    "SHORTENER_HOSTS",
    "UrlSpecificity",
    "analyze_registration_content",
    "classify_registration_url_specificity",
    "detect_form_provider",
    "enrich_item_from_verification",
    "is_shortener_url",
    "unwrap_static_redirect",
    "verify_registration_url",
]
