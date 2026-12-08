"""Analytics and ranking engine for Hackathon Radar.

Computes prize extraction, profit score, competition estimate, hype score,
actionability, tags, and composite ROI score (profit vs competition).
"""
import datetime as dt
import math
import re
from urllib.parse import urlsplit

USD_TO_RUB = 95

PRIZE_CONTEXT = re.compile(
    r"(?:приз(?:ов[а-я]*)?|фонд|наград[а-я]*|грант[а-я]*|разыгр[а-я]*|выигр[а-я]*|денежн[а-я]*|бюджет|вознагражден)",
    re.I,
)
MILLION_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:млн|миллион[а-я]*)\s*(?:₽|руб(?:л[а-я]*)?\.?)?", re.I)
THOUSAND_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*(?:тыс\.?|тысяч[а-я]*)\s*(?:₽|руб(?:л[а-я]*)?\.?)?", re.I)
EXACT_RUB_RE = re.compile(r"(\d{1,3}(?:[\s\u00a0\u202f]\d{3})+)\s*(?:₽|руб(?:л[а-я]*)?\.?)", re.I)
USD_RE = re.compile(r"(?:\$|USD\s*)(\d{1,3}(?:[\s,\u00a0]\d{3})+|\d+(?:[.,]\d+)?\s*[kKкК]?)", re.I)

BIG_BRANDS = re.compile(
    r"\b(?:yandex|яндекс|sber|сбер|vk|вк|tbank|т-банк|т-инвестиц|vtb|втб|mts|мтс|avito|авито|"
    r"ozon|озон|t1|т1|rosatom|росатом|kaspersky|касперск|codenrock|megafon|мегафон|yadro|ядро|"
    r"yookassa|юkassa|юкасс|google|иннополис|сколково)\b",
    re.I,
)
UNI_OR_REGIONAL = re.compile(
    r"студенческ|вуз|университет|институт|региональн|областн|краев|республик|межвуз|"
    r"мисис|мфти|вшэ|итмо|бауман|мгту|мифи|мирэа|миэт|тусур|тгу|юфу|кфу|урфу|нгу|двфу|самарск|кузбасс|лэти",
    re.I,
)
UNI_DOMAINS = (
    ".edu", "misis.ru", "mipt.ru", "hse.ru", "itmo.ru", "bmstu.ru", "mephi.ru",
    "mirea.ru", "tusur.ru", "tsu.ru", "sfedu.ru", "kpfu.ru", "urfu.ru", "nsu.ru",
    "dvfu.ru", "ssau.ru", "etu.ru", "spbstu.ru", "spbu.ru", "msu.ru", "mtuci.ru",
    "mai.ru", "fa.ru", "unn.ru", "volgatech.net", "toipkro.ru",
)
HYPE_TOPICS = (
    ("AI/LLM", re.compile(r"\b(?:ai|llm|rag|gpt|ии|нейросет|искусственн\w+ интеллект)\b", re.I)),
    ("Агенты/MCP", re.compile(r"\b(?:mcp|agentic|агент[а-я]*)\b", re.I)),
    ("ML/DS", re.compile(r"\b(?:ml|data science|машинн\w+ обучен|компьютерн\w+ зрен|cv|nlp)\b", re.I)),
    ("CTF/ИБ", re.compile(r"\b(?:ctf|информационн\w+ безопасн|кибербезопасн|иб)\b", re.I)),
    ("Геймдев", re.compile(r"геймтон|геймджем|мини-игр|веб-игр|game\s*jam", re.I)),
)


def parse_prize_rub(text):
    """Extract maximum plausible prize pool in RUB from prize-related windows."""
    if not text:
        return None
    best = 0
    # Scan windows around prize keywords and currency symbols
    windows = []
    for m in PRIZE_CONTEXT.finditer(text):
        windows.append(text[max(0, m.start() - 40):min(len(text), m.end() + 90)])
    for m in re.finditer(r"₽|\$", text):
        windows.append(text[max(0, m.start() - 50):min(len(text), m.end() + 50)])
    if not windows:
        return None
    for w in windows:
        for m in MILLION_RE.finditer(w):
            val = float(m.group(1).replace(",", "."))
            if 0.05 <= val <= 100:
                best = max(best, int(round(val * 1_000_000)))
        for m in THOUSAND_RE.finditer(w):
            val = float(m.group(1).replace(",", "."))
            if 10 <= val <= 50_000:
                best = max(best, int(round(val * 1_000)))
        for m in EXACT_RUB_RE.finditer(w):
            val = int(re.sub(r"\D", "", m.group(1)))
            if 10_000 <= val <= 100_000_000:
                best = max(best, val)
        for m in USD_RE.finditer(w):
            raw = m.group(1).strip().lower().replace(" ", "").replace("\u00a0", "")
            mult = 1000 if raw.endswith(("k", "к")) else 1
            raw = raw.rstrip("kк")
            try:
                if "," in raw and len(raw.split(",")[-1]) == 3:
                    val = float(raw.replace(",", ""))
                else:
                    val = float(raw.replace(",", "."))
                rub = int(round(val * mult * USD_TO_RUB))
                if 20_000 <= rub <= 100_000_000:
                    best = max(best, rub)
            except ValueError:
                pass
    return best or None


def format_prize(rub):
    if not rub:
        return None
    if rub >= 1_000_000:
        mln = rub / 1_000_000
        s = f"{mln:.1f}".rstrip("0").rstrip(".")
        return f"{s} млн ₽"
    if rub >= 1_000:
        return f"{rub // 1_000} тыс. ₽"
    return f"{rub} ₽"


def score_item(title, evidence, url, deadline, published, source_kinds, registration_links, today):
    text = f"{title or ''} {evidence or ''}"
    host = (urlsplit(url or "").hostname or "").lower()
    prize_rub = parse_prize_rub(text)

    # 1. Profit score (0..100)
    if prize_rub:
        # Log curve: 50k -> ~28, 250k -> ~54, 1M -> ~76, 3M -> ~92, 5M+ -> 100
        profit = min(100, max(15, int(round(16 * math.log10(prize_rub) - 44))))
        if re.search(r"денежн|призов\w* фонд|₽|рубл", text, re.I):
            profit = min(100, profit + 5)
    elif re.search(r"приз|грант|стипенд|стажировк|оффер", text, re.I):
        profit = 25
    else:
        profit = 10

    # 2. Competition score (0..100; higher = tougher competition)
    comp = 52
    is_big = bool(BIG_BRANDS.search(text) or BIG_BRANDS.search(host) or "codenrock" in host)
    is_uni = bool(UNI_OR_REGIONAL.search(text) or any(host.endswith(d) for d in UNI_DOMAINS))
    if is_big:
        comp += 24
    if re.search(r"всероссийск|международн|федеральн", text, re.I):
        comp += 14
    if prize_rub and prize_rub >= 2_000_000:
        comp += 10
    if is_uni:
        comp -= 22
    if re.search(r"локальн|факультет|региональн|областн", text, re.I):
        comp -= 10
    if re.search(r"очн[а-я]*|офлайн|offline", text, re.I) and not re.search(r"онлайн|online", text, re.I):
        comp -= 10
    comp = max(15, min(95, comp))
    comp_level = "low" if comp <= 42 else ("medium" if comp <= 68 else "high")

    # 3. Hype score (0..100)
    hype = 20
    tags = []
    for label, pat in HYPE_TOPICS:
        if pat.search(text):
            tags.append(label)
            hype += 14
    if is_big:
        hype += 18
    if len(source_kinds or []) >= 2:
        hype += 15 * min(2, len(source_kinds) - 1)
    if prize_rub and prize_rub >= 1_000_000:
        hype += 12
    if published:
        try:
            age = (today - dt.date.fromisoformat(published)).days
            if 0 <= age <= 7:
                hype += 12
            elif age <= 14:
                hype += 6
        except ValueError:
            pass
    hype = max(10, min(100, hype))

    # 4. Actionability score (0..100)
    act = 10
    if deadline:
        try:
            days_left = (dt.date.fromisoformat(deadline) - today).days
            if 0 <= days_left <= 14:
                act += 65
            elif 15 <= days_left <= 45:
                act += 50
            elif days_left > 45:
                act += 30
        except ValueError:
            pass
    if registration_links:
        act += 20
    if published:
        try:
            if (today - dt.date.fromisoformat(published)).days <= 14:
                act += 10
        except ValueError:
            pass
    act = min(100, act)

    # 5. Tags
    if is_uni:
        tags.append("Вуз/Регион")
    elif is_big:
        tags.append("Топ-бренд")
    if re.search(r"онлайн|online", text, re.I):
        tags.append("Онлайн")
    if re.search(r"очн[а-я]*|офлайн|offline", text, re.I):
        tags.append("Очно")

    # 6. Composite ROI score (0..100): high prize + low competition + actionable + hype
    roi = int(round(0.38 * profit + 0.24 * (100 - comp) + 0.16 * hype + 0.22 * act))
    return {
        "prize_rub": prize_rub,
        "prize_display": format_prize(prize_rub),
        "profit_score": profit,
        "competition_score": comp,
        "competition_level": comp_level,
        "hype_score": hype,
        "roi_score": max(0, min(100, roi)),
        "tags": list(dict.fromkeys(tags))[:5],
    }
