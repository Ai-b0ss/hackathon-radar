"""Stage 0 preprocessing: encoding decoding, typography normalization, boilerplate & homoglyph repair."""
from __future__ import annotations

import html
import re

UNICODE_DASHES_RE = re.compile(r"[\u2010\u2011\u2012\u2013\u2014\u2015\u2212]")
INVISIBLE_CHARS_RE = re.compile(r"[\ufe0f\u20e3\u200b\u200c\u200d\ufeff\u00ad]")
NBSP_RE = re.compile(r"[\u00a0\u202f\u2009\u2007]")

# Known aggregator cross-site banners & sidebar injections (R07 §5.3 + R08 §1.3)
BOILERPLATE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Хакос B2B banner on хакатоны.рус (pollutes tags with CTF/ИБ & Онлайн)
    re.compile(
        r"Хакос\s*[-–—]\s*B2B-?платформа\s+экосистемы\s+Хакрус.{0,420}?(?:инструменте\.?|подробнее\.?|$)",
        re.I | re.S,
    ),
    re.compile(
        r"Хакос\s*[-–—]\s*B2B-?платформа.{0,300}?(?:ML-?чемпионат[а-я]*|хакатон[а-я]*|инструменте\.?)",
        re.I | re.S,
    ),
    # Hacklist sidebar related-events markdown cards
    re.compile(r"#{2,4}\s*\[[^\]]+\]\(https?://hacklist\.ru/itevents/[^)]+\).{0,260}", re.I),
    # Hacklist footer tag links (including 450-char truncated links) that poison school restriction detection
    re.compile(r"\[[^\]]{1,60}\]\(https?://(?:www\.)?hacklist(?:\.ru/events/tags/[^)]*\)|(?:\.ru)?[^\s)]*$)", re.I),
    # Telegram channel footer promo / navigation noise
    re.compile(r"(?:Подписаться на канал|Поделиться постом|Посмотреть в Telegram)\s*$", re.I),
)

MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\([^)]+\)")
MD_LINK_RE = re.compile(r"\[([^\]]{1,240})\]\((https?://[^\s)]+)\)")

# Homoglyph tables (Latin <-> Cyrillic confusables)
CYR_TO_LAT: dict[str, str] = {
    "А": "A", "а": "a", "В": "B", "Е": "E", "е": "e", "К": "K", "к": "k",
    "М": "M", "Н": "H", "О": "O", "о": "o", "Р": "P", "р": "p", "С": "C",
    "с": "c", "Т": "T", "У": "Y", "у": "y", "Х": "X", "х": "x", "І": "I", "і": "i",
}
LAT_TO_CYR: dict[str, str] = {
    "A": "А", "a": "а", "B": "В", "E": "Е", "e": "е", "K": "К", "k": "к",
    "M": "М", "H": "Н", "O": "О", "o": "о", "P": "Р", "p": "р", "C": "С",
    "c": "с", "T": "Т", "y": "у", "X": "Х", "x": "х",
}

BILINGUAL_WHITELIST: frozenset[str] = frozenset({
    "юkassa", "sibкод", "прокачai", "ииai", "aiии", "vibeкод", "гигаchat",
})

WORD_ALNUM_RE = re.compile(r"[A-Za-zА-Яа-яЁё0-9]+")


def decode_html_bytes(raw: bytes | str, charset_hint: str | None = None) -> str:
    """Decode raw HTTP bytes strictly BEFORE passing to lxml (eliminates UTF-8 mojibake)."""
    if isinstance(raw, str):
        return raw
    if not raw:
        return ""
    if charset_hint:
        cs = charset_hint.strip().strip("\"'").lower()
        if cs in ("utf8", "utf-8"):
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                pass
        elif cs:
            try:
                return raw.decode(cs)
            except (LookupError, UnicodeDecodeError):
                pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("cp1251")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def normalize_typography(text: str) -> str:
    """Unify Unicode dashes (including U+2011), remove keycap/zero-width chars, normalize spaces."""
    if not text:
        return ""
    s = html.unescape(text)
    s = UNICODE_DASHES_RE.sub("-", s)
    s = INVISIBLE_CHARS_RE.sub("", s)
    s = NBSP_RE.sub(" ", s)
    return s


def repair_homoglyphs(text: str) -> str:
    """Repair mixed-script Latin/Cyrillic homoglyphs strictly inside single alphanumeric words.

    Fixes `Кeep-Alive` -> `Keep-Alive`, `Xакатон` -> `Хакатон`, `Becаme` -> `Became`
    without damaging hyphenated bilingual tokens (`FinTech-хакатон`, `AI-Старт`) or
    whitelisted bilingual brands (`ЮKassa`, `SibКод`, `ПрокачAI`).
    """
    if not text:
        return ""

    def _fix_word(m: re.Match[str]) -> str:
        w = m.group(0)
        if w.lower() in BILINGUAL_WHITELIST:
            return w
        n_lat = sum(1 for ch in w if "A" <= ch <= "Z" or "a" <= ch <= "z")
        n_cyr = sum(1 for ch in w if "А" <= ch <= "Я" or "а" <= ch <= "я" or ch in "Ёё")
        if n_lat == 0 or n_cyr == 0:
            return w
        if n_lat >= n_cyr:
            # Convert Cyrillic confusables only if ALL Cyrillic chars are confusable
            if all(ch in CYR_TO_LAT for ch in w if ("А" <= ch <= "Я" or "а" <= ch <= "я" or ch in "Ёё")):
                return "".join(CYR_TO_LAT.get(ch, ch) for ch in w)
            return w
        else:
            if all(ch in LAT_TO_CYR for ch in w if ("A" <= ch <= "Z" or "a" <= ch <= "z")):
                return "".join(LAT_TO_CYR.get(ch, ch) for ch in w)
            return w

    return WORD_ALNUM_RE.sub(_fix_word, text)


def strip_boilerplate(text: str) -> str:
    """Remove known aggregator cross-site banners, sidebars, and footer tag lists."""
    if not text:
        return ""
    s = text
    for pat in BOILERPLATE_PATTERNS:
        s = pat.sub(" ", s)
    return re.sub(r"[ \t]{2,}", " ", s).strip()


def to_nlp_text(raw_clean_text: str) -> str:
    """Produce NLP-ready text where markdown images are dropped and [label](url) -> label.

    Prevents dots inside domain names (`itmo.events`, `sberbank.com`) from breaking clauses.
    """
    if not raw_clean_text:
        return ""
    s = MD_IMAGE_RE.sub(" ", raw_clean_text)

    def _replace_link(m: re.Match[str]) -> str:
        label = m.group(1).strip()
        if re.match(r"^https?://", label, re.I):
            return " "
        return label

    s = MD_LINK_RE.sub(_replace_link, s)
    s = re.sub(r"[*`_~]{1,3}", "", s)
    s = re.sub(r"[ \t]{2,}", " ", s)
    return s.strip()


def norm_whitespace(text: str) -> str:
    return " ".join((text or "").split())
