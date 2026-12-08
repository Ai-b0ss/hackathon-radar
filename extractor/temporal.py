"""Stage 3A: Bilingual (RU/EN) temporal extraction, rollover guard, leap-year validator, and lifecycle automaton (R07)."""
from __future__ import annotations

import calendar
import datetime as dt
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from url_canon import is_container_item

try:
    import dateparser
    HAS_DATEPARSER = True
except ImportError:
    dateparser = None
    HAS_DATEPARSER = False

MONTHS_RU: dict[str, int] = {
    "января": 1, "январь": 1, "январе": 1, "янв": 1,
    "февраля": 2, "февраль": 2, "феврале": 2, "фев": 2,
    "марта": 3, "март": 3, "марте": 3, "мар": 3,
    "апреля": 4, "апрель": 4, "апреле": 4, "апр": 4,
    "мая": 5, "май": 5, "мае": 5,
    "июня": 6, "июнь": 6, "июне": 6, "июн": 6,
    "июля": 7, "июль": 7, "июле": 7, "июл": 7,
    "августа": 8, "август": 8, "августе": 8, "авг": 8,
    "сентября": 9, "сентябрь": 9, "сентябре": 9, "сен": 9, "сент": 9,
    "октября": 10, "октябрь": 10, "октябре": 10, "окт": 10,
    "ноября": 11, "ноябрь": 11, "ноябре": 11, "ноя": 11, "нояб": 11,
    "декабря": 12, "декабрь": 12, "декабре": 12, "дек": 12,
}

MONTHS_EN: dict[str, int] = {
    "january": 1, "jan": 1,
    "february": 2, "feb": 2,
    "march": 3, "mar": 3,
    "april": 4, "apr": 4,
    "may": 5,
    "june": 6, "jun": 6,
    "july": 7, "jul": 7,
    "august": 8, "aug": 8,
    "september": 9, "sep": 9, "sept": 9,
    "october": 10, "oct": 10,
    "november": 11, "nov": 11,
    "december": 12, "dec": 12,
}

_RU_MON_PAT = "|".join(sorted(MONTHS_RU.keys(), key=len, reverse=True))
_EN_MON_PAT = "|".join(sorted(MONTHS_EN.keys(), key=len, reverse=True))
_ORD_SUFFIX = r"(?:-(?:го|е|й|ое|ье|ее))?"
_TIME_OPT = r"(?:,?\s*\d{1,2}:\d{2}(?:\s*(?:мск|msk|utc[+-]?\d{1,2}))?)?"
_YR_RU_OPT = r"(?:\s+(20\d{2})(?:\s*г(?:\.|ода)?)?)?"

# 1. RU two-month range: "с 31 октября по 1 ноября", "1 ноября 2026 г. - 9 декабря 2026 г.", "8 декабря 2026, 10:00 - 9 декабря 2026, 20:00"
RU_TWO_MON_RANGE_RE = re.compile(
    rf"(?<!\d)(?:с\s+|со\s+)?(\d{{1,2}}){_ORD_SUFFIX}\s+({_RU_MON_PAT}){_YR_RU_OPT}{_TIME_OPT}"
    rf"\s*(?:-|по|до)\s*"
    rf"(\d{{1,2}}){_ORD_SUFFIX}\s+({_RU_MON_PAT}){_YR_RU_OPT}{_TIME_OPT}",
    re.I,
)

# 2. RU single-month range: "с 1-го по 23-е ноября", "10 и 11 декабря", "12-13 декабря 2026"
RU_ONE_MON_RANGE_RE = re.compile(
    rf"(?<!\d)(?:с\s+|со\s+)?(\d{{1,2}}){_ORD_SUFFIX}\s*(?:-|по|и)\s*(\d{{1,2}}){_ORD_SUFFIX}"
    rf"\s+({_RU_MON_PAT}){_YR_RU_OPT}",
    re.I,
)

# 2b. RU month-only range: "с мая по сентябрь", "с октября по декабрь 2026"
RU_MONTH_RANGE_RE = re.compile(
    rf"(?<![\d-])(?:с|со)\s+({_RU_MON_PAT})\s+(?:по|до)\s+({_RU_MON_PAT}){_YR_RU_OPT}\b",
    re.I,
)

# 3. Numeric range with 2- or 4-digit year: "04.01.26 - 18.01.26", "30.10 - 1.11.2026"
NUM_RANGE_RE = re.compile(
    r"(?<!\d)(\d{1,2})\.(\d{2})(?:\.(20\d{2}|\d{2}))?\s*(?:-|по|до)\s*(\d{1,2})\.(\d{2})(?:\.(20\d{2}|\d{2}))?(?!\d)"
)

# 4. EN range: "27 November 2026, 12:00 - 29 November 2026, 15:00", "27-29 November 2026"
EN_TWO_MON_RANGE_RE = re.compile(
    rf"(?<!\d)(\d{{1,2}})\s+({_EN_MON_PAT})(?:\s+(20\d{{2}}))?{_TIME_OPT}"
    rf"\s*(?:-|to|until)\s*"
    rf"(\d{{1,2}})\s+({_EN_MON_PAT})(?:\s+(20\d{{2}}))?{_TIME_OPT}",
    re.I,
)
EN_ONE_MON_RANGE_RE = re.compile(
    rf"(?<!\d)(\d{{1,2}})\s*(?:-|to|and)\s*(\d{{1,2}})\s+({_EN_MON_PAT})(?:\s+(20\d{{2}}))?",
    re.I,
)

# 5. ISO YYYY-MM-DD (excluding Telegram message timestamps like "2026-12-03 14:22 UTC")
ISO_FULL_RE = re.compile(r"(?<!\d)(20\d{2})-(\d{2})-(\d{2})(?!\d)(?!\s+\d{2}:\d{2}\s*(?:UTC|GMT|Z))", re.I)

# 6a. Fuzzy RU end-of-month: "до конца марта 2026"
RU_END_OF_MONTH_RE = re.compile(
    rf"(?:до\s+конца|в\s+конце)\s+({_RU_MON_PAT})(?:\s+(20\d{{2}})(?:\s*г(?:\.|ода)?)?)?",
    re.I,
)

# 6b. Single RU date: "22 ноября 2026 г.", "18 января"
RU_SINGLE_RE = re.compile(
    rf"(?<!\d)(\d{{1,2}}){_ORD_SUFFIX}\s+({_RU_MON_PAT}){_YR_RU_OPT}",
    re.I,
)

# 6c. Single EN dates: "November 24", "Oct 23, 2026", "27 November 2026"
EN_MD_RE = re.compile(
    rf"\b({_EN_MON_PAT})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s+(20\d{{2}}))?(?!\d)",
    re.I,
)
EN_DM_RE = re.compile(
    rf"(?<!\d)(\d{{1,2}})(?:st|nd|rd|th)?\s+({_EN_MON_PAT})\.?(?:,?\s+(20\d{{2}}))?(?!\d)",
    re.I,
)

# 6d. Single numeric date: DD.MM(.YY/YYYY)
NUM_SINGLE_RE = re.compile(r"(?<!\d)(\d{1,2})\.(\d{2})(?:\.(20\d{2}|\d{2}))?(?!\d)")

# 6e. URL slug date: DD-MM-YYYY
URL_SLUG_DATE_RE = re.compile(r"(?<!\d)(\d{2})-(\d{2})-(20\d{2})(?!\d)")

# 7. Relative deadline: "Регистрация закончится через 1 день" / "через 3 дня" / "через 12 часов"
REL_DEADLINE_RE = re.compile(
    r"(?:регистрац\w*|при[её]м\w*\s+заяв\w*|дедлайн)[^.!?\n]{0,45}"
    r"(?:закончит\w*|закроет\w*|осталось|через)\s+(?:через\s+)?(\d{1,2})\s*(дн(?:я|ей)|день|час(?:а|ов)?)",
    re.I,
)

# Role cues
REG_CUE_RE = re.compile(
    r"регистрац|зарегистрир|при[её]м[ае]?\s+заяв|заявки\s+принима|"
    r"пода(?:ть|ча|чи)\s+заяв|работы\s+принима\w*|при[её]м\s+работ|"
    r"дедлайн|окончани[ея]\s+регистрац|успей(?:те)?\s+зарегистрир|"
    r"\b(?:register(?:\s+by|\s+until|\s+before)?|registration\s+(?:deadline|closes|ends|until|by)|"
    r"apply\s+(?:by|until|before)|deadline)\b",
    re.I,
)

REG_RIGHT_START_RE = re.compile(
    r"^\s*[-:,]?\s*(?:регистрац|подача\s+заяв|при[её]м\s+заяв|отбор\s+заяв)",
    re.I,
)

REG_BREAK_RE = re.compile(
    r"мероприятие\s*:|финал\s*[:—-]|старт\s+хакатона|даты\s+проведения|формат\s*:|призовой\s+фонд|2-?(?:й|го)\s+тур",
    re.I,
)

EVENT_CUE_RE = re.compile(
    r"пройд[её]т|проходит|состоится|стартует|провед[её]т|проведут|даты\s+проведения|"
    r"когда\s*:?|финал|этап|таймлайн|продлится|мероприятие|геймтон|хакатон|"
    r"\b(?:takes\s+place|starts|event\s+dates|when|schedule)\b",
    re.I,
)

QA_WEBINAR_EXCLUSION_RE = re.compile(
    r"онлайн-?встреч\w*\s+для\s+ответ|q&a|вопрос[а-я]*\s+и\s+ответ|консультац",
    re.I,
)

SUBMISSION_NOT_REG_RE = re.compile(
    r"сдач[аиу]\s+решени|отправк[аи]\s+решени|загрузк[аи]\s+решени",
    re.I,
)

# Lifecycle classifiers (R07 §5.3-3A + holdout fixes + R10 Bug #3 & #6 + Q02 DEF-03)
NON_COMP_RE = re.compile(
    r"программа\s+вебинара|вебинар\s+для\s+(?:организаторов|hr|ит-?руководителей)|"
    r"приглашаем\s+на.{0,35}вебинар|рейтинг\s+superjob|получают\s+\d+\s*тыс|"
    r"организация\s+хакатонов\s+под\s+ключ|идеатоны\s+и\s+хакатоны\s+для\s+сотрудников|"
    r"платформа\s+для\s+(?:проведения\s+)?хакатонов|актуальный\s+список\s+.{0,30}хакатон|"
    r"как\s+поступить\s+в\s+вуз|подготовка\s+к\s+«?kaggle»?|сотрудники\s*\|\s*вмк|"
    r"бакалаврам\s+и\s+специалистам|набор\s+на\s+(?:магистерскую\s+|образовательную\s+)?программу\b|"
    r"встретил(?:ась|ись|ся)\s+со\s+студентами|руководитель\s+нового\s+скб|"
    r"^хакатоны\s*\|\||"
    r"какие\s+задачи\s+решают\s+вузовские|мы\s+проверили\s+этот\s+подход\s+на\s+трех\s+вайбатонах|"
    r"молодежный\s+форум(?!.{0,50}хакатон)|список\s+победителей\s+и\s+призеров|"
    r"материалы\s+ректорского|выпуск\s+газеты|send\s+by\s+email|\.p65\b|в\s+экспозицию\s+вошло",
    re.I,
)

SELECTION_REVIEW_RE = re.compile(
    r"(\d{1,2})(?:\s*[-–—]\s*\d{1,2})?\s+(января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)(?:\s+(20\d{2}))?[^.;]{0,45}(?:проверка отборочных|оценка отборочных|проверка заданий отбора|подведение итогов отбора)",
    re.I,
)

CLOSED_OR_PAST_CUE_RE = re.compile(
    r"регистрация\s+(?:уже\s+)?закрыта|при[её]м\s+заявок\s+(?:закрыт|заверш[её]н|подош[её]л\s+к\s+концу|окончен)|"
    r"весь\s*день\s*завершено|\bмероприятие\s+завершено\b|\bстатус\s*:?\s*завершено\b|"
    r"(?:хакатон|чемпионат|конкурс|марафон|соревнование|турнир)\s+(?:уже\s+)?завершил(?:ся|ась|ось| работу)|"
    r"завершил(?:ся|ась|ись)\s+(?:[а-яёa-z0-9-]+\s+){0,6}(?:хакатон|чемпионат|конкурс|марафон|кейс|соревнован|сезон)|"
    r"подвел[аи]?\s+итоги|подведен[ыа]?\s+итоги|по\s+итогам\s+конкурса|лучшими\s+стали|итоги\s+(?:хакатона|соревнования|конкурса|20\d{2})|"
    r"результаты\s+уже\s+доступны|наградили\s+победителей|церемония\s+награждения|"
    r"победители\s+хакатона|названы\s+победители|определены\s+победители|"
    r"стал[аио]?\s+(?:победител|приз[её]р)|(?:серебрян|бронзов|золот)\w+\s+приз[её]р|"
    r"в\s+тройке\s+лучших|среди\s+лучших\s+участников|"
    r"занял[аи]?\s+[123](?:-?е|-?ое)?\s*мест|выиграл[аи]?\s+(?:хакатон|главный\s+приз|\d)|"
    r"разделили\s+(?:общий\s+)?призовой\s+фонд|забрал[аи]?\s+главный\s+приз|"
    r"состоялось\s+награждение|финишировал\s+хакатон|выбирает\s+финалистов|отобрали\s+финалистов|определены\s+финалисты|"
    r"(?:как\s+)?прош[её]л\s+(?:[а-яёa-z0-9-]+\s+){0,5}(?:хакатон|кейс-?чемпионат|чемпионат|марафон)|"
    r"прошли\s+.{0,45}(?:соревнован|хакатон|чемпионат)|"
    r"(?:финал|хакатон[а-я]*|кейс-?чемпионат[а-я]*|чемпионат[а-я]*).{0,90}\bпрош[её]л\b|"
    r"(?:хакатон|кейс-?чемпионат|чемпионат)\s+(?:прош[её]л|состоялся|завершился|проходил)|"
    r"это\s+был.{0,45}(?:хакатон|чемпионат|конкурс)|"
    r"состоялся\s+(?:[а-яёa-z0-9-]+\s+){0,5}(?:хакатон|финал|запуск)|"
    r"проводил\s+.{0,45}(?:хакатон|чемпионат|соревнован)|собрались\s+на\s+хакатон|"
    r"принял[аи]?\s+участие\s+в\s+(?:финале|хакатоне)|выступили\s+на\s+хакатоне|успешно\s+выступил[аи]?|"
    r"работали\s+над\s+реальной\s+производст|получил[аи]?\s+приглашение\s+на\s+стажировку|"
    r"разработали\s+на\s+хакатоне|создали\s+.{0,45}на\s+хакатоне|"
    r"объединил\w*\s+(?:более\s+)?\d|\d+.{0,45}\bобъединил(?:а|о|и)?\b|"
    r"собрал[аои]?\s+(?:(?:более\s+|свыше\s+)?\d|сегодня|вчера|вместе|участников|разработчиков|студентов|команды)|"
    r"решения\s+вышли\s+на\s+проектную\s+мощность|создали\s+готовые\s+решения|"
    r"\b(?:started\s+at|concluded|winners\s+(?:announced|awarded)|registration\s+closed)\b",
    re.I,
)

STARTED_PAST_VERB_RE = re.compile(r"\b(?:стартовал[аои]?|начал\s+работу)\b", re.I)

REG_CLOSING_STUB_RE = re.compile(
    r"(?:okonchanie-(?:registracii|priema-zaiavok)|окончани[ея]\s+(?:регистрации|при[её]ма\s+заявок))",
    re.I,
)
OPEN_CTA_SIMPLE_RE = re.compile(
    r"открыт[ао]?\s+(?:регистрац|набор|при[её]м)|приглаша(?:ем|ют|ются)|прими(?:те)?\s+участие|"
    r"подать\s+заявку|регистрируй(?:ся|тесь)|участвуй(?:те)?",
    re.I,
)

TIMEZONE_RE = re.compile(
    r"\b(UTC\s*[+-]\s*\d{1,2}|МСК|MSK|Екатеринбург\w*|Новосибирск\w*)\b",
    re.I,
)


@dataclass
class DateMention:
    start_pos: int
    end_pos: int
    d_start: dt.date
    d_end: dt.date
    explicit_year: bool
    is_range: bool
    raw: str
    source: str = "text_regex"


def _expand_two_digit_year(y_str: str) -> int:
    y = int(y_str)
    if y < 100:
        return 2000 + y
    return y


def _safe_date(year: int, month: int, day: int) -> tuple[dt.date | None, bool]:
    """Return (date, leap_year_anomaly). Detects Feb 29 in non-leap years."""
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None, False
    if month == 2 and day == 29 and not calendar.isleap(year):
        return None, True
    try:
        return dt.date(year, month, day), False
    except ValueError:
        return None, False


def _infer_year(
    month: int,
    ref: dt.date,
    anchor_year: int | None,
    allow_rollover: bool,
) -> int:
    if anchor_year is not None:
        return anchor_year
    year = ref.year
    if allow_rollover:
        if ref.month >= 11 and month <= 2:
            year += 1
        elif ref.month <= 2 and month >= 11:
            year -= 1
    return year


def _find_anchor_year(
    title: str,
    url: str,
    text: str,
    published_date: dt.date | None,
    published_is_trusted: bool,
    today: dt.date,
) -> int | None:
    """Compute anchor_year strictly per R07 §5.3-3A hierarchy (NEVER max(content_years)!)."""
    # 1. Explicit year 2015..today.year+1 in title or URL path (ignore 2030/2035 strategy years)
    path = urlsplit(url or "").path or ""
    valid_min, valid_max = 2015, today.year + 1
    tu_years = [
        int(y)
        for y in re.findall(r"(?<!\d)(20(?:1[5-9]|2\d))(?!\d)", f"{title or ''} {path}")
        if valid_min <= int(y) <= valid_max
    ]
    if tu_years:
        # Exclude strategic/copyright-looking future years unless it's explicitly in the event title
        title_only = [
            int(y)
            for y in re.findall(r"(?<!\d)(20(?:1[5-9]|2\d))(?!\d)", title or "")
            if valid_min <= int(y) <= valid_max
        ]
        if title_only:
            return max(title_only)
        return max(tu_years)

    # 2. Explicit year attached directly to a calendar date in text (e.g., "04.01.26 - 18.01.26" or "15 декабря 2025 года")
    dated_years: list[int] = []
    for m in re.finditer(rf"\d{{1,2}}{_ORD_SUFFIX}\s+(?:{_RU_MON_PAT}|{_EN_MON_PAT})\.?\s*,?\s*(20(?:1[5-9]|2\d))", text or "", re.I):
        y = int(m.group(1))
        if valid_min <= y <= valid_max:
            dated_years.append(y)
    for m in re.finditer(r"(?<!\d)\d{1,2}\.\d{2}\.(20(?:1[5-9]|2\d)|[12]\d)(?!\d)", text or ""):
        y = _expand_two_digit_year(m.group(1))
        if valid_min <= y <= valid_max:
            dated_years.append(y)
    if dated_years:
        # Take the most frequent / earliest-sensible event year (avoid footer copyright +1y)
        non_future = [y for y in dated_years if y <= today.year]
        if non_future:
            return max(non_future)
        return min(dated_years)

    # 3. Trusted published_date year (from JSON-LD/__NEXT_DATA__/Microdata/TG <time>, NOT crawl date!)
    if published_date is not None and published_is_trusted:
        if published_date.year < today.year:
            return published_date.year
    return None


def _extract_date_mentions(
    text: str,
    url: str,
    ref: dt.date,
    anchor_year: int | None,
    allow_rollover: bool,
    today: dt.date,
) -> tuple[list[DateMention], bool]:
    """8-stage overlap-safe RU/EN date mention extractor (R07 §5.3-3A)."""
    mentions: list[DateMention] = []
    used_spans: list[tuple[int, int]] = []
    leap_anomaly = False

    def _overlaps(a: int, b: int) -> bool:
        return any(not (b <= ua or a >= ub) for ua, ub in used_spans)

    def _add(a: int, b: int, d1: dt.date | None, d2: dt.date | None, exp_yr: bool, is_range: bool, raw: str, src: str = "text_regex") -> None:
        if d1 is None or d2 is None:
            return
        if not (2015 <= d1.year <= today.year + 1 and 2015 <= d2.year <= today.year + 1):
            return
        used_spans.append((a, b))
        mentions.append(DateMention(a, b, d1, d2, exp_yr, is_range, raw, src))

    s = text or ""

    # Stage 1: RU two-month ranges
    for m in RU_TWO_MON_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day1, mon1_s, yr1_s, day2, mon2_s, yr2_s = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), m.group(6)
        mon1, mon2 = MONTHS_RU[mon1_s.lower()], MONTHS_RU[mon2_s.lower()]
        exp = bool(yr1_s or yr2_s)
        y2 = int(yr2_s) if yr2_s else (int(yr1_s) if yr1_s else _infer_year(mon2, ref, anchor_year, allow_rollover))
        y1 = int(yr1_s) if yr1_s else (y2 - 1 if mon1 > mon2 else y2)
        d1, la1 = _safe_date(y1, mon1, int(day1))
        d2, la2 = _safe_date(y2, mon2, int(day2))
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    # Stage 2: RU single-month ranges with ordinals
    for m in RU_ONE_MON_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day1, day2, mon_s, yr_s = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
        mon = MONTHS_RU[mon_s.lower()]
        exp = bool(yr_s)
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        d1, la1 = _safe_date(y, mon, day1)
        d2, la2 = _safe_date(y, mon, day2)
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    # Stage 2b: RU month-only ranges ("с мая по сентябрь")
    for m in RU_MONTH_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        mon1 = MONTHS_RU[m.group(1).lower()]
        mon2 = MONTHS_RU[m.group(2).lower()]
        yr_s = m.group(3)
        exp = bool(yr_s)
        y2 = int(yr_s) if yr_s else _infer_year(mon2, ref, anchor_year, allow_rollover)
        y1 = y2 - 1 if mon1 > mon2 else y2
        last_day2 = calendar.monthrange(y2, mon2)[1]
        d1, la1 = _safe_date(y1, mon1, 1)
        d2, la2 = _safe_date(y2, mon2, last_day2)
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    # Stage 3: Numeric ranges (DD.MM(.YY/YYYY) - DD.MM(.YY/YYYY))
    for m in NUM_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        d1_i, m1_i, y1_s, d2_i, m2_i, y2_s = int(m.group(1)), int(m.group(2)), m.group(3), int(m.group(4)), int(m.group(5)), m.group(6)
        if not (1 <= m1_i <= 12 and 1 <= m2_i <= 12):
            continue
        exp = bool(y1_s or y2_s)
        y2 = _expand_two_digit_year(y2_s) if y2_s else (_expand_two_digit_year(y1_s) if y1_s else _infer_year(m2_i, ref, anchor_year, allow_rollover))
        y1 = _expand_two_digit_year(y1_s) if y1_s else (y2 - 1 if m1_i > m2_i else y2)
        d1, la1 = _safe_date(y1, m1_i, d1_i)
        d2, la2 = _safe_date(y2, m2_i, d2_i)
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    # Stage 4: EN ranges
    for m in EN_TWO_MON_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day1, mon1_s, yr1_s, day2, mon2_s, yr2_s = int(m.group(1)), m.group(2), m.group(3), int(m.group(4)), m.group(5), m.group(6)
        mon1, mon2 = MONTHS_EN[mon1_s.lower()], MONTHS_EN[mon2_s.lower()]
        exp = bool(yr1_s or yr2_s)
        y2 = int(yr2_s) if yr2_s else (int(yr1_s) if yr1_s else _infer_year(mon2, ref, anchor_year, allow_rollover))
        y1 = int(yr1_s) if yr1_s else (y2 - 1 if mon1 > mon2 else y2)
        d1, la1 = _safe_date(y1, mon1, day1)
        d2, la2 = _safe_date(y2, mon2, day2)
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    for m in EN_ONE_MON_RANGE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day1, day2, mon_s, yr_s = int(m.group(1)), int(m.group(2)), m.group(3), m.group(4)
        mon = MONTHS_EN[mon_s.lower()]
        exp = bool(yr_s)
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        d1, la1 = _safe_date(y, mon, day1)
        d2, la2 = _safe_date(y, mon, day2)
        leap_anomaly = leap_anomaly or la1 or la2
        _add(m.start(), m.end(), d1, d2, exp, True, m.group(0))

    # Stage 5: ISO YYYY-MM-DD
    for m in ISO_FULL_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        d, la = _safe_date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, True, False, m.group(0))

    # Stage 6a: Fuzzy RU "до конца <месяца>"
    for m in RU_END_OF_MONTH_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        mon = MONTHS_RU[m.group(1).lower()]
        yr_s = m.group(2)
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        last_day = calendar.monthrange(y, mon)[1]
        d, la = _safe_date(y, mon, last_day)
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, bool(yr_s), False, m.group(0))

    # Stage 6b: Single RU dates
    for m in RU_SINGLE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day, mon_s, yr_s = int(m.group(1)), m.group(2), m.group(3)
        mon = MONTHS_RU[mon_s.lower()]
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        d, la = _safe_date(y, mon, day)
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, bool(yr_s), False, m.group(0))

    # Stage 6c: Single EN dates
    for m in EN_MD_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        mon = MONTHS_EN[m.group(1).lower()]
        day, yr_s = int(m.group(2)), m.group(3)
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        d, la = _safe_date(y, mon, day)
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, bool(yr_s), False, m.group(0))

    for m in EN_DM_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day, mon_s, yr_s = int(m.group(1)), m.group(2), m.group(3)
        mon = MONTHS_EN[mon_s.lower()]
        y = int(yr_s) if yr_s else _infer_year(mon, ref, anchor_year, allow_rollover)
        d, la = _safe_date(y, mon, day)
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, bool(yr_s), False, m.group(0))

    # Stage 6d: Single numeric DD.MM(.YY/YYYY) with guard against versions ("2.0", "1.1.") and decimals ("2.6 млн")
    for m in NUM_SINGLE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        day_i, mon_i, yr_s = int(m.group(1)), int(m.group(2)), m.group(3)
        if not (1 <= mon_i <= 12 and 1 <= day_i <= 31):
            continue
        after_ch = s[m.end() : m.end() + 14]
        before_ch = s[max(0, m.start() - 25) : m.start()]
        # Reject decimals like "2.6 млн", section headers "1.1.", software versions "v2.0"
        if not yr_s:
            if re.match(r"^\.\d|\s*(?:млн|тыс|%|₽|руб)", after_ch, re.I):
                continue
            if re.search(r"(?:верси[яи]|challenge|v|п\.|пункт)\s*$", before_ch, re.I):
                continue
            if not re.search(r"до\s*$|по\s*$|с\s*$|регистрац|дедлайн|финал|keep-?alive|пройд|состоится|даты", before_ch + " " + after_ch, re.I):
                continue
        y = _expand_two_digit_year(yr_s) if yr_s else _infer_year(mon_i, ref, anchor_year, allow_rollover)
        d, la = _safe_date(y, mon_i, day_i)
        leap_anomaly = leap_anomaly or la
        _add(m.start(), m.end(), d, d, bool(yr_s), False, m.group(0))

    # Stage 6e: URL slug date DD-MM-YYYY
    path = urlsplit(url or "").path or ""
    for m in URL_SLUG_DATE_RE.finditer(path):
        d, la = _safe_date(int(m.group(3)), int(m.group(2)), int(m.group(1)))
        leap_anomaly = leap_anomaly or la
        if d is not None and 2015 <= d.year <= today.year + 1:
            mentions.append(DateMention(-1, -1, d, d, True, False, m.group(0), source="url_slug"))

    # Stage 7: Relative deadline ("Регистрация закончится через 1 день")
    for m in REL_DEADLINE_RE.finditer(s):
        if _overlaps(m.start(), m.end()):
            continue
        val = int(m.group(1))
        unit = m.group(2).lower()
        delta = dt.timedelta(days=val) if unit.startswith("д") else dt.timedelta(days=max(0, val // 24))
        d = ref + delta
        _add(m.start(), m.end(), d, d, True, False, m.group(0), "relative")

    mentions.sort(key=lambda x: x.start_pos)
    return mentions, leap_anomaly


def _dateparser_narrow_fallback(text: str, ref: dt.date, today: dt.date) -> dt.date | None:
    """Stage 8: Narrow dateparser.parse() fallback ONLY on a short <40-char chunk after REG_CUE_RE."""
    if not HAS_DATEPARSER or not text:
        return None
    for m in REG_CUE_RE.finditer(text):
        tail = text[m.end() : m.end() + 42]
        tail = re.split(r"[.!?\n;]", tail)[0].strip(" :—–-")
        if not tail or len(tail) > 40:
            continue
        # Reject pure duration strings ("2 дня", "48 часов")
        if re.search(r"^\d+\s*(?:дн|час|недел|месяц)", tail, re.I):
            continue
        if not re.search(r"\d", tail):
            continue
        try:
            parsed = dateparser.parse(
                tail,
                languages=["ru", "en"],
                settings={
                    "RELATIVE_BASE": dt.datetime(ref.year, ref.month, ref.day),
                    "DATE_ORDER": "DMY",
                    "PREFER_DAY_OF_MONTH": "last",
                },
            )
            if parsed:
                d = parsed.date()
                if 2018 <= d.year <= today.year + 1:
                    return d
        except Exception:
            continue
    return None


def _left_clause(text: str, pos: int, max_len: int = 120) -> str:
    win = text[max(0, pos - max_len) : pos]
    parts = re.split(r"[.!?\n;]", win)
    return parts[-1] if parts else win


def _right_clause(text: str, pos: int, max_len: int = 95) -> str:
    win = text[pos : min(len(text), pos + max_len)]
    parts = re.split(r"[.!?\n;]", win)
    return parts[0] if parts else win


def extract_temporal_and_lifecycle(
    nlp_text: str,
    title: str,
    url: str,
    published_date: dt.date | None,
    today: dt.date,
    *,
    published_source: str | None = None,
    structured_event_start: str | None = None,
    structured_event_end: str | None = None,
    structured_reg_deadline: str | None = None,
    structured_is_finished: bool = False,
    restricted_for_uni_students: bool = False,
    restriction_reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Full R07 Stage 3A temporal extractor + deterministic lifecycle state automaton."""
    full_text = f"{title or ''}\n{nlp_text or ''}".strip()
    published_is_trusted = published_source in (
        "jsonld:Article", "__NEXT_DATA__", "og", "microdata", "telegram_time", "html_time", "rss",
    )
    ref = published_date or today
    anchor_year = _find_anchor_year(title, url, full_text, published_date, published_is_trusted, today)
    # Rollover rule (R07 §5.3-3A): ONLY allowed when anchor_year is None AND published_date is in today.year
    allow_rollover = bool(
        anchor_year is None
        and published_date is not None
        and published_date.year == today.year
    )

    mentions, leap_anomaly = _extract_date_mentions(
        full_text, url, ref, anchor_year, allow_rollover, today
    )

    reg_deadlines: list[tuple[dt.date, float, str, str]] = []  # (date, conf, source, evidence)
    event_spans: list[tuple[dt.date, dt.date, str]] = []

    # Structured metadata first (highest confidence)
    if structured_reg_deadline:
        try:
            d = dt.date.fromisoformat(structured_reg_deadline[:10])
            reg_deadlines.append((d, 0.96, "structured", structured_reg_deadline))
        except ValueError:
            pass
    if structured_event_start or structured_event_end:
        try:
            es = dt.date.fromisoformat((structured_event_start or structured_event_end)[:10])
            ee = dt.date.fromisoformat((structured_event_end or structured_event_start)[:10])
            event_spans.append((es, ee, "structured"))
        except ValueError:
            pass

    # Bidirectional clause-level role binding
    for m in mentions:
        if m.source == "url_slug":
            event_spans.append((m.d_start, m.d_end, "url_slug"))
            continue
        if m.source == "relative":
            reg_deadlines.append((m.d_end, 0.88, "text_regex", m.raw))
            continue

        left = _left_clause(full_text, m.start_pos, 120)
        right = _right_clause(full_text, m.end_pos, 95)
        clause_ctx = f"{left} {m.raw} {right}"

        # Exclude Q&A consultation webinars
        if QA_WEBINAR_EXCLUSION_RE.search(clause_ctx):
            continue

        is_submission_only = bool(SUBMISSION_NOT_REG_RE.search(left) and not re.search(r"регистрац|заяв", left, re.I))
        reg_in_left = bool(REG_CUE_RE.search(left)) and not is_submission_only
        if reg_in_left:
            # Make sure an event break ("Мероприятие:", "Финал:", "2-й тур") did not intervene between cue and date
            last_reg = None
            for rm in REG_CUE_RE.finditer(left):
                last_reg = rm
            between = left[last_reg.end() :] if last_reg else left
            if REG_BREAK_RE.search(between):
                reg_in_left = False
            elif (
                re.search(r"прими(?:те)?\s+участие\s+в|в\s+хакатон[еа]|пройд[её]т|состоится", between, re.I)
                and not re.search(r"(?:до|по|until|by|before)\s*$", between[-18:], re.I)
            ):
                reg_in_left = False

        # Date to the LEFT of registration cue: "12 - 26 октября - регистрация участников"
        reg_in_right_start = bool(REG_RIGHT_START_RE.match(right))

        if reg_in_left or reg_in_right_start:
            conf = 0.92 if m.explicit_year else 0.84
            reg_deadlines.append((m.d_end, conf, m.source, clause_ctx.strip()[:140]))
        elif EVENT_CUE_RE.search(left) or EVENT_CUE_RE.search(right) or m.is_range:
            event_spans.append((m.d_start, m.d_end, m.source))

    # Stage 8: Narrow dateparser fallback ONLY if no registration deadline found yet
    if not reg_deadlines and REG_CUE_RE.search(full_text):
        fb = _dateparser_narrow_fallback(full_text, ref, today)
        if fb is not None:
            reg_deadlines.append((fb, 0.72, "dateparser_fallback", "dateparser_fallback"))

    # Select best registration deadline & event window
    reg_deadline: dt.date | None = None
    deadline_conf = 0.0
    deadline_source = ""
    deadline_ev = ""
    if reg_deadlines:
        # Prefer structured, then tight explicit deadline phrase ("регистрация до <date>"), else first match
        structured_dls = [x for x in reg_deadlines if x[2] == "structured"]
        explicit_tight = [
            x for x in reg_deadlines
            if x[2] != "structured"
            and re.search(r"(?:регистрац\w*|при[её]м\w*\s+заяв\w*|дедлайн)[^.!?\n]{0,28}(?:до|по|until|by|before)\b", x[3], re.I)
        ]
        chosen = structured_dls[0] if structured_dls else (explicit_tight[0] if explicit_tight else reg_deadlines[0])
        reg_deadline, deadline_conf, deadline_source, deadline_ev = chosen

    event_start: dt.date | None = None
    event_end: dt.date | None = None
    if event_spans:
        struct_ev = [x for x in event_spans if x[2] == "structured"]
        if struct_ev:
            event_start, event_end = struct_ev[0][0], struct_ev[0][1]
        else:
            event_start = min(x[0] for x in event_spans)
            event_end = max(x[1] for x in event_spans)

    # Timezone hint
    tz_hint = None
    m_tz = TIMEZONE_RE.search(full_text)
    if m_tz:
        raw_tz = m_tz.group(1).upper()
        if raw_tz in ("МСК", "MSK"):
            tz_hint = "Europe/Moscow"
        elif raw_tz.startswith("ЕКАТЕРИНБУРГ"):
            tz_hint = "Asia/Yekaterinburg"
        elif raw_tz.startswith("НОВОСИБИРСК"):
            tz_hint = "Asia/Novosibirsk"
        else:
            tz_hint = raw_tz.replace(" ", "")

    # Title explicit dates (for legacy & calendar past-date check)
    title_mentions, _ = _extract_date_mentions(title or "", "", ref, anchor_year, False, today)
    title_past = bool(title_mentions) and max(m.d_end for m in title_mentions) < today

    # Check if stale year in title or URL path
    path = urlsplit(url or "").path or ""
    tu_years = [int(y) for y in re.findall(r"(?<!\d)(20(?:1\d|2\d))(?!\d)", f"{title or ''} {path}")]
    stale_title_or_url_year = bool(tu_years) and max(tu_years) < today.year

    # Check "стартовал" with published_date > 7 days ago
    started_old = bool(
        STARTED_PAST_VERB_RE.search(full_text)
        and (
            (published_date is not None and (today - published_date).days >= 7)
            or (event_end is not None and event_end < today)
        )
    )

    has_future_dl = bool(reg_deadline is not None and reg_deadline >= today)
    has_future_ev = bool(event_end is not None and event_end >= today)
    reasons: list[str] = []

    # Deterministic lifecycle_state automaton (R07 §5.3-3A + test_radar.py compatibility)
    if (title_past and re.search(r"календарь\s+хакатонов", title or "", re.I)) and not has_future_dl:
        state = "old"
        reasons.append("past_calendar_title")
    elif (NON_COMP_RE.search(full_text) or (url and is_container_item(url, title, nlp_text))) and not has_future_dl:
        state = "not_competition"
        reasons.append("non_competition_or_container")
    elif structured_is_finished:
        state = "closed"
        reasons.append("structured_is_finished")
    elif re.search(r"регистрация\s+(?:уже\s+)?закрыта|при[её]м\s+заявок\s+(?:закрыт|заверш[её]н|подош[её]л\s+к\s+концу)", full_text, re.I):
        state = "closed"
        reasons.append("explicit_registration_closed")
    elif reg_deadline is not None and reg_deadline < today:
        state = "closed"
        reasons.append(f"deadline_passed:{reg_deadline.isoformat()}")
    elif event_end is not None and event_end < today and not has_future_dl:
        state = "closed"
        reasons.append(f"event_ended:{event_end.isoformat()}")
    elif event_start is not None and event_start <= today - dt.timedelta(days=2) and not has_future_dl:
        state = "closed"
        reasons.append(f"event_already_in_progress:{event_start.isoformat()}")
    elif not has_future_dl and any(
        (dt.date(int(m.group(3)) if m.group(3) else (anchor_year or today.year), MONTHS_RU[m.group(2).lower()], int(m.group(1))) <= today)
        for m in SELECTION_REVIEW_RE.finditer(full_text)
        if m.group(2).lower() in MONTHS_RU and 1 <= int(m.group(1)) <= 31
    ):
        state = "closed"
        reasons.append("selection_review_started")
    elif (CLOSED_OR_PAST_CUE_RE.search(full_text) or started_old) and not has_future_dl:
        state = "closed"
        reasons.append("past_tense_or_winners_report")
    elif leap_anomaly:
        state = "old"
        reasons.append("leap_year_anomaly_feb29")
    elif (stale_title_or_url_year or (anchor_year is not None and anchor_year < today.year)) and not has_future_dl:
        state = "old"
        reasons.append(f"stale_year:{anchor_year or max(tu_years)}")
    elif title_past and not has_future_dl and not has_future_ev:
        state = "old"
        reasons.append("past_date_in_title")
    elif published_date is not None and published_date < today - dt.timedelta(days=45) and not has_future_dl and not has_future_ev:
        state = "old"
        reasons.append(f"stale_published:{published_date.isoformat()}")
    elif (
        REG_CLOSING_STUB_RE.search(f"{title or ''} {path}")
        and reg_deadline is None
        and event_end is None
        and not OPEN_CTA_SIMPLE_RE.search(full_text)
    ):
        state = "old"
        reasons.append("undated_registration_closing_stub")
    elif restricted_for_uni_students:
        state = "restricted"
        reasons.extend(restriction_reasons or ["restricted_audience"])
    elif has_future_dl or (has_future_ev and reg_deadline is None):
        state = "active"
        reasons.append("future_deadline" if has_future_dl else "future_event_dates")
    else:
        state = "review"
        reasons.append("undated_candidate")

    return {
        "registration_deadline": reg_deadline.isoformat() if reg_deadline else None,
        "deadline_confidence": round(deadline_conf, 3),
        "deadline_source": deadline_source,
        "deadline_evidence": deadline_ev,
        "event_start": event_start.isoformat() if event_start else None,
        "event_end": event_end.isoformat() if event_end else None,
        "timezone_hint": tz_hint,
        "leap_year_anomaly": leap_anomaly,
        "lifecycle_state": state,
        "lifecycle_reasons": reasons,
        "anchor_year": anchor_year,
    }
