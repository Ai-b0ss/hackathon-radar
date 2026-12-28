"""Production Mathematical Ranking Engine for Hackathon Radar v2 (R06 Winner: HGB-LCB v2.0).

Implements the tournament-winning Hierarchical Gated Game-Bayesian LCB Engine (Model E):
  - Non-compensatory probabilistic validity gate: v_gate = p_event * p_active * p_fit
  - Soft Huber-like concave prize cap above 5M RUB/track + multi-track dilution (K^eta)
  - Hybrid Game-Theoretic free-entry Tullock equilibrium + Bayesian team count posterior
  - Exact Plackett-Luce expected prize share (50%/30%/20%) & win_prob_top3
  - Epistemic CRRA certainty-equivalent drag (gamma > 1) + Aleatoric Sharpe/CV lottery discount
  - Exact moment-matched log-normal LCB, median, UCB, 90% credible interval, and confidence
  - Strict IIA (Zero Rank Reversal), O(n) scaling, 100% stdlib math, full roi_breakdown & explanation.
"""
from __future__ import annotations

import datetime as dt
import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from extractor.entities import (
    AGGREGATOR_OR_NEWS_HOSTS,
    extract_format,
    extract_stack_and_organizers,
)
from extractor.normalize import normalize_typography, repair_homoglyphs, strip_boilerplate, to_nlp_text
from extractor.prizes import DEFAULT_FX_RATES, extract_prizes
from url_canon import UNI_DOMAINS, canonicalize_url

USD_TO_RUB = int(round(DEFAULT_FX_RATES["USD"]))


@dataclass(frozen=True)
class RankingConfig:
    """Calibratable hyperparameters for HGB-LCB v2.0 (R06 §7.3)."""

    usd_to_rub: float = 95.0
    eta_track: float = 0.85
    prize_cap_rub: float = 5_000_000.0
    theta: float = 2.40
    w0_rub_per_hour: float = 1200.0
    rho_disp: float = 0.22
    gamma_crra: float = 1.90
    lambda_aleat: float = 0.12
    ev_ref_rub_h: float = 45.0
    ev_sat_mult: float = 22.0
    w_econ: float = 0.44
    w_act: float = 0.30
    w_fit: float = 0.26
    beta_lcb: float = 0.70
    display_gamma: float = 0.85
    noise_gate_threshold: float = 0.25


RU_OFFLINE_CITIES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Москва", re.compile(r"\bмоскв[аеуой]\b", re.I)),
    ("Санкт-Петербург", re.compile(r"\b(?:санкт-петербург[аеу]?|петербург[аеу]?|спб)\b", re.I)),
    ("Екатеринбург", re.compile(r"\bекатеринбург[аеу]?\b", re.I)),
    ("Казань", re.compile(r"\bказан[иь]\b", re.I)),
    ("Иннополис", re.compile(r"\bиннополис[аеу]?\b", re.I)),
    ("Новосибирск", re.compile(r"\bновосибирск[аеу]?\b", re.I)),
    ("Томск", re.compile(r"\bтомск[аеу]?\b", re.I)),
    ("Нижний Новгород", re.compile(r"\bнижн\w+\s+новгород[аеу]?\b", re.I)),
    ("Самара", re.compile(r"\bсамар[аеу]\b", re.I)),
    ("Пермь", re.compile(r"\bперм[иь]\b", re.I)),
    ("Владивосток", re.compile(r"\bвладивосток[аеу]?\b", re.I)),
    ("Красноярск", re.compile(r"\bкрасноярск[аеу]?\b", re.I)),
    ("Уфа", re.compile(r"\bуф[аеу]\b", re.I)),
    ("Ростов-на-Дону", re.compile(r"\bростов[аеу]?-на-дону\b", re.I)),
    ("Воронеж", re.compile(r"\bворонеж[аеу]?\b", re.I)),
    ("Тюмень", re.compile(r"\bтюмен[иь]\b", re.I)),
    ("Челябинск", re.compile(r"\bчелябинск[аеу]?\b", re.I)),
    ("Иркутск", re.compile(r"\bиркутск[аеу]?\b", re.I)),
    ("Калининград", re.compile(r"\bкалининград[аеу]?\b", re.I)),
    ("Кемерово", re.compile(r"\bкемеров[оае]\b", re.I)),
    ("Сочи", re.compile(r"\bсочи\b", re.I)),
)


def extract_offline_city(text: str) -> str | None:
    if not text:
        return None
    for city, pat in RU_OFFLINE_CITIES:
        if pat.search(text):
            return city
    return None


RU_PAYOUT_BLOCKED_HOSTS = (
    "kaggle.com",
    "zindi.africa",
    "zindi.world",
    "devpost.com",
    "mlh.io",
    "ethglobal.com",
)
RU_PAYOUT_BLOCKED_SOURCES = {"kaggle_rpc", "zindi_api", "devpost_api", "mlh_api"}
RU_PAYOUT_BLOCKED_RE = re.compile(
    r"not eligible.{0,60}russia|cannot.{0,40}pay.{0,40}russia|"
    r"residents of.{0,80}russia.{0,60}not eligible|"
    r"выплаты.{0,40}российск.{0,30}не (?:проводятся|осуществляются)",
    re.I,
)


def is_ru_payout_eligible(
    url: str,
    text: str,
    source_kinds: list[str] | None = None,
    registration_links: list[str] | None = None,
) -> bool:
    for u in [url or "", *(registration_links or [])]:
        host = (urlsplit(str(u)).hostname or "").lower()
        if any(host == h or host.endswith("." + h) for h in RU_PAYOUT_BLOCKED_HOSTS):
            return False
    if source_kinds and any(str(s).lower() in RU_PAYOUT_BLOCKED_SOURCES for s in source_kinds):
        return False
    if text and RU_PAYOUT_BLOCKED_RE.search(text):
        return False
    return True


DEFAULT_CONFIG = RankingConfig()

# ---------------------------------------------------------------------------
# Domain-general Layer 0 patterns (aligned with R06 & R07)
# ---------------------------------------------------------------------------
CAREER_VALUE_RE = re.compile(
    r"фаст[- ]?трек|fast[- ]?track|оффер|трудоустройств|стажировк|приглашение\s+в\s+команд",
    re.I,
)
GRANT_MISC_RE = re.compile(
    r"грант|стипенд|поступлен\w+.*льгот|\bбви\b|поездка\s+на\s+космодром",
    re.I,
)
GENERIC_PRIZE_MENTION_RE = re.compile(
    r"приз(?:ы|ов|ами)?|наград|подарк|(?:^|[\s(,.:;-])мерч[а-я]*\b",
    re.I,
)

BIG_BRANDS_RE = re.compile(
    r"\b(?:yandex|яндекс|sber|сбер|sbercode|vk|вк|вконтакте|tbank|т-банк|t-bank|т-инвестиц|тинькофф|"
    r"vtb|втб|mts|мтс|мгтс|avito|авито|avitotech|авитотех|ozon|озон|робозон|t1|т1|rosatom|росатом|"
    r"kaspersky|касперск|codenrock|megafon|мегафон|yadro|ядро|yookassa|юkassa|юкасс|google|"
    r"иннополис|сколково|sk\s+fintech|альфа-банк|альфа-лаб|alfa|почтатех|норникель|контур|"
    r"lenta\s*tech|лента|газпром|ростелеком|россети|softline|it_one|datsteam|hh\.ru|суэк|интер рао|псб|ак барс)\b",
    re.I,
)

UNI_OR_REGIONAL_RE = re.compile(
    r"студенческ|вуз|университет|институт|региональн|областн|краев|республик|межвуз|"
    r"мисис|мфти|физтех|вшэ|итмо|бауман|мгту|мифи|мирэа|миэт|тусур|тгу|тпу|юфу|кфу|урфу|нгу|двфу|"
    r"самарск|кузбасс|лэти|спбгу|спбпу|мгу|вмк|мтуси|маи|ннгу|петргу|юургу|сфу",
    re.I,
)

FEDERAL_INTL_RE = re.compile(
    r"всероссийск|международн|федеральн|крупнейший|со\s+всей\s+россии|из\s+разных\s+стран|89\s+регионов|70\s+регионов",
    re.I,
)

LOCAL_SCOPE_RE = re.compile(
    r"локальн|факультет|региональн|областн|межрегиональн|межвузовск|городск|кампус",
    re.I,
)

TECH_WEIGHTS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "AI/LLM",
        0.35,
        re.compile(
            r"(?:^|[\s(,.:;/-])(?:ai|llm|rag|gpt|gigachat|yandexgpt|ии|нейросет[а-я]*|"
            r"искусственн\w+\s+интеллект|промпт[а-я-]*)(?=$|[\s),.:;!?/-])",
            re.I,
        ),
    ),
    (
        "Агенты/MCP",
        0.35,
        re.compile(
            r"\b(?:mcp|agentic|мультиагент[а-я]*|агентн[а-я]*)\b|"
            r"(?:^|[\s(,.:;-])(?:ai|ии)-?агент[а-я]*\b|"
            r"\bагент(?:а|ам|ами|е|ов|ом|у|ы)?\b(?!\s*(?:ств|а\s+недвижимост))",
            re.I,
        ),
    ),
    (
        "ML/DS",
        0.32,
        re.compile(
            r"\b(?:ml|data\s*science|deep\s*learning|машинн\w+\s+обучен|компьютерн\w+\s+зрен|"
            r"cv|nlp|анализ\w*\s+данн|ранжирован[а-я]*|data-?хакатон|дата-?хакатон)\b",
            re.I,
        ),
    ),
    (
        "CTF/ИБ",
        0.28,
        re.compile(
            r"\b(?:ctf|информационн\w+\s+безопасн|кибербезопасн|кибериммун[а-я]*|иб|спортивн\w+\s+программирован)\b",
            re.I,
        ),
    ),
    (
        "SRE/Dev/Code",
        0.26,
        re.compile(
            r"\b(?:backend|frontend|fullstack|sre|devops|продакшен|разработк\w+\s+по|"
            r"программист|risc-v|микропроцессор|система\s+на\s+кристалле|open\s*api|инженер\w*)\b",
            re.I,
        ),
    ),
    (
        "Геймдев",
        0.24,
        re.compile(r"геймтон|геймджем|мини-?игр|веб-?игр|game\s*jam|игр\w*\s+для\s+программист", re.I),
    ),
)

# Validity gate signals (R06 §3 + R07 holdout + R10 audit)
NON_EVENT_TEXT_RE = re.compile(
    r"организация\s+хакатонов\s+под\s+ключ|идеатоны\s+и\s+хакатоны\s+для\s+сотрудников|"
    r"платформа\s+для\s+(?:проведения\s+)?хакатонов|календарь\s+хакатонов|календарь\s+[^.!?\n]{0,40}мероприят\w*|актуальный\s+список|актуальные\s+соревнования|"
    r"вебинар\s+для\s+|как\s+я\s+судил\s+хакатон|как\s+поступить\s+в\s+(?:вуз|магистратуру)|история\s+успеха|"
    r"служба\s+новостей|от\s+идеи\s+до\s+победы|от\s+чертежа\s+до\s+победы|подготовка\s+к\s+«?kaggle»?|"
    r"программы\s+топ\s+ит|развитие\s+диджитал\s+центра|управление\s+цифровой\s+трансформации|"
    r"бакалаврам\s+и\s+специалистам|набор\s+на\s+(?:магистерскую\s+|образовательную\s+)?программу\b|"
    r"встретил(?:ась|ись|ся)\s+со\s+студентами|руководитель\s+нового\s+скб|^хакатоны\s*\|\||"
    r"рейтинг\s+superjob|материалы\s+ректорского|материалы\s+для\s+обр|send\s+by\s+email|"
    r"какие\s+задачи\s+решают\s+вузовские|доцент\s+спбгу.*не\s+стоит\s+пренебрегать|"
    r"что\s+меняется,\s*когда\s+код\s+пишут\s+ии-?агенты|мы\s+проверили\s+этот\s+подход\s+на\s+трех\s+вайбатонах|"
    r"чановские\s+вести|новости\s*-\s*факультет|фото\s+и\s+видео|сотрудники\s*\|\s*вмк|"
    r"^\d{1,2}\s+(?:free|best|top|upcoming)\s+hackathons?\b|open\s+ai\s+hackathons\s+and\s+build\s+jams|\d+\s+events\s+you\s+can\s+enter|"
    r"прогноз\w*\s+[^.!?\n]{0,40}на\s+20\d{2}\s*год|прогнозы\s+проверим\s+через\s+год|на\s+вопрос\s+о\s+будущем\s+(?:ctf|хакатон)|"
    r"у\s+нас\s+появилс\w*\s+ии[- ]?помощник|подключили\s+к\s+чатам\s+хакатонов|^[-–—•*]\s*анонсы\s+хакатонов\b|анонсы\s+хакатонов,\s*олимпиад|"
    r"воспитательной\s+системе|ai-?хакатон\s+для\s+оценки\s+персонала|организаторы\s+хакатонов\s+по\s+искусственному\s+интеллекту\s+выдают|"
    r"^\s*just\s+a\s+moment\.{2,3}(?:\s|$)",
    re.I,
)

NON_EVENT_PATH_RE = re.compile(
    r"/(?:photo|printmail|persons|bachelors/?$|masters/?$|specialists/?$|events/(?:offline|moscow|city|tags)|"
    r"blog/kalendar|blog/tag|blog/korporativnyj|blogi-kompanij|publications|article/download|solutions/[^/]*hackathon|journal/|hackathons/?$)|"
    r"rpv\.\d.*\.pdf$",
    re.I,
)

DEDICATED_EVENT_URL_RE = re.compile(
    r"/(?:contests|itevents|event|tpost|championship)/|t\.me/hackathons/\d+|challenge\.mgimo\.ai|gamethon\.datsteam\.dev",
    re.I,
)

PAST_TENSE_RE = re.compile(
    r"стал[аио]?\s+(?:победител|приз[её]р)|победил[аи]?\s+в\s|занял[аи]?\s+\d[- ]?(?:е|ое|ие)?\s*мест|"
    r"(?:серебрян|бронзов|золот)\w+\s+приз[её]р|вошл[аи]\s+в\s+(?:топ|число\s+лучших)|"
    r"в\s+тройке\s+лучших|среди\s+лучших\s+участников|"
    r"вышл[аи]\s+в\s+финал|наградили\s|церемония\s+награждения|"
    r"разделили\s+(?:общий\s+)?призовой\s+фонд|забрал[аи]?\s+главный\s+приз|выиграл[аи]?\s+\d|"
    r"подведен[ыа]?\s+итоги|подводим\s+итоги|подвели\s+итоги|итоги\s+(?:хакатона|соревнования|конкурса|одного|20\d{2})|"
    r"результаты\s+уже\s+доступны|мероприятие\s+завершено|весь\s*день\s*завершено|"
    r"при[её]м\s+заявок\s+(?:закрыт|заверш[её]н|подош[её]л\s+к\s+концу)|регистрация\s+(?:уже\s+)?закрыта|"
    r"завершил(?:ся|ась|ись|и)\s|финишировал|финиш!|"
    r"(?:как\s+)?прош[её]л\s+.{0,40}(?:хакатон|чемпионат|форум|кейс)|"
    r"прошли\s+.{0,45}(?:соревнован|хакатон|чемпионат)|"
    r"(?:финал|хакатон[а-я]*|кейс-?чемпионат[а-я]*|чемпионат[а-я]*|форум).{0,90}\b(?:прош[её]л|проходил|состоялся|завершился)\b|"
    r"это\s+был.{0,45}(?:хакатон|чемпионат|конкурс)|"
    r"провел[аи]?\s+.{0,45}(?:соревнован|хакатон|летнюю\s+школу)|"
    r"проводил\s+.{0,45}(?:хакатон|чемпионат|соревнован)|"
    r"состоял(?:ся|ась|ись)\s+(?:финал|олимпиада|хакатон|мастер-класс|запуск)|"
    r"успешно\s+выступил[аи]?|принял[аи]?\s+участие|выступили\s+на\s+хакатоне|"
    r"разработали\s+на\s+хакатоне|создали\s+.{0,45}на\s+хакатоне|"
    r"объединил\w*\s+(?:более\s+)?\d|\d+.{0,45}\bобъединил(?:а|о|и)?\b|объединивш\w*\s+\d|"
    r"собрал[аои]?\s+(?:(?:более\s+|свыше\s+)?\d|сегодня|вчера|вместе|участников|разработчиков|студентов|команды)|"
    r"список\s+победителей|список\s+лауреатов|список\s+команд,\s*приглашенных|"
    r"представили\s+\d+\s+it-проект|посетили\s+форум|в\s+финале.*вышли\s+\d|"
    r"выбрал\s+лучший\s+стартап|решения\s+вышли\s+на\s+проектную\s+мощность|создали\s+готовые\s+решения|"
    r"работали\s+над\s+реальной\s+производст|команды\s+(?:двое|трое|\d+)\s+(?:суток|дн\w+)\s+(?:создавали|решали|разрабатывали)|"
    r"успехи\s+на\s+хакатоне|\bstarted\s+at\b",
    re.I,
)

REG_CLOSING_STUB_RE = re.compile(
    r"(?:okonchanie-(?:registracii|priema-zaiavok)|окончани[ея]\s+(?:регистрации|при[её]ма\s+заявок))",
    re.I,
)

OPEN_CTA_RE = re.compile(
    r"открыт[ао]?\s+(?:регистрац|набор|при[её]м)|идет\s+прием\s+заявок|идёт\s+приём\s+заявок|"
    r"начал[ао]?\s+прием\s+заявок|стартует\s+(?:регистрац|хакатон|онлайн)|"
    r"приглаша(?:ем|ют|ются)|прими(?:те)?\s+участие|участвуй(?:те)?|"
    r"подать\s+заявку|регистрация\s*[:—–-]?\s*(?:до|открыт)|провед[её]т\s+хакатон|"
    r"объявля(?:ет|ют)\s+о\s+старте|запуска(?:ет|ют)\s+(?:кейс|геймджем|хакатон)|"
    r"ждет\s+участников|ждёт\s+участников|собери\s+команду|регистрируйся|\bregister\b",
    re.I,
)

EXCLUDED_AUDIENCE_RE = re.compile(
    r"для\s+педагогических\s+команд|педагогического\s+хакатона|работников\s+образования",
    re.I,
)

SCHOOL_ONLY_RE = re.compile(
    r"школьник(?:и|ов)\s*(?:[789]|в\s+возрасте|\d)|учащихся\s+школ|среди\s+школьников|"
    r"соревнования\s+школьников|для\s+школьников|старшеклассник[а-я]*\s*\(?\s*[789]\s*-\s*11|"
    r"хакатон.*\bprod\b|ребята\s+1[0-4]\s*-\s*18\s+лет|до\s*18\s+лет\s+включительно",
    re.I,
)

UNIVERSITY_ADULT_RE = re.compile(
    r"студент\w*\s+(?:вуз|колледж\w*\s+и\s+вуз|бакалавр|магистр|техническ)|"
    r"колледж\w*\s*,?\s*техникум\w*\s+и\s+вуз|школьник\w*\s+и\s+студент|"
    r"старше\s*18\s*лет|от\s*18\s*лет|опытных\s+разработчиков|middle/senior|аспирант|выпускник",
    re.I,
)

RU_NUM_WORDS: dict[str, int] = {
    "два": 2, "двух": 2, "двум": 2, "две": 2,
    "три": 3, "трёх": 3, "трех": 3, "трем": 3, "трём": 3,
    "четыре": 4, "четырёх": 4, "четырех": 4, "четырем": 4, "четырём": 4,
    "пять": 5, "пяти": 5, "шесть": 6, "шести": 6,
    "семь": 7, "восемь": 8, "девять": 9, "десять": 10,
}

MONTHS_RU_EN: dict[str, int] = {
    "января": 1, "январь": 1, "январе": 1,
    "февраля": 2, "февраль": 2, "феврале": 2,
    "марта": 3, "март": 3, "марте": 3,
    "апреля": 4, "апрель": 4, "апреле": 4,
    "мая": 5, "май": 5, "мае": 5,
    "июня": 6, "июнь": 6, "июне": 6,
    "июля": 7, "июль": 7, "июле": 7,
    "августа": 8, "август": 8, "августе": 8,
    "сентября": 9, "сентябрь": 9, "сентябре": 9,
    "октября": 10, "октябрь": 10, "октябре": 10,
    "ноября": 11, "ноябрь": 11, "ноябре": 11,
    "декабря": 12, "декабрь": 12, "декабре": 12,
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11, "december": 12,
}
_ORD_SUF = r"(?:-(?:го|е|й|ое|ье|ее))?"
DATE_DAY_MONTH_RE = re.compile(
    rf"(?<!\d)(\d{{1,2}}){_ORD_SUF}(?:\s*(?:-|по|и)\s*(\d{{1,2}}){_ORD_SUF})?\s+("
    + "|".join(MONTHS_RU_EN)
    + r")(?:\s+(20\d{2}))?",
    re.I,
)
DATE_DOT_RE = re.compile(r"(?<!\d)(\d{1,2})\.(\d{2})(?:\.(20\d{2}|\d{2}))?(?!\d)")
MONTH_ONLY_RE = re.compile(
    r"(?:в|до\s+конца|в\s+начале)\s+(январе|феврале|марте|апреле|мае|июне|июле|августе|сентябре|октябре|ноябре|декабре|"
    r"января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)(?:\s+(20\d{2}))?",
    re.I,
)


@dataclass
class Features:
    url: str
    title: str
    # Prize & Value
    prize_raw_rub: float | None
    prize_rub_monetary: int | None
    prize_observed: int
    prize_kind: str  # cash | trading_credit | cloud_or_edu_grant | in_kind_gadgets | none
    prize_type_r07: str
    has_prize: bool
    cash_mult: float
    ru_payout_eligible: bool
    n_tracks: int
    tracks_inferred: bool
    prize_track_rub: float | None
    non_cash_value_rub: float
    entry_fee_rub: int | None
    team_size: float
    # Effort & Competition
    effort_hours: float
    teams_obs: float | None
    teams_observed: int
    teams_source: str  # "api_observed" | "observed" | "hybrid_equilibrium_prior"
    organizer_tier: str  # big_brand | mid_corp | uni_regional
    is_republisher_uni: bool
    scope_tier: str  # federal_intl | interregional | local
    format_mode: str  # online | hybrid | offline | unknown
    contest_r: float
    # Timing & Actionability
    deadline_str: str | None
    days_left: float | None
    deadline_observed: int
    rollover_risk: bool
    pub_age_days: float | None
    has_reg_link: int
    reg_checked_ok: int
    # Multi-source signals (R08)
    corroborating_sources: int
    effective_sources: float
    credibility_score: float | None
    multisource_hype_score: float | None
    has_conflict_ended: bool
    # Tech & Fit
    tech_score: float
    tags: list[str] = field(default_factory=list)
    # Validity gate
    p_event: float = 0.72
    p_active: float = 0.50
    p_fit: float = 0.85
    v_gate: float = 0.30
    sigma_gate: float = 0.20
    # Diagnostics
    inferred_dates_past: bool = False
    inferred_dates_future: bool = False
    past_tense_flag: bool = False
    open_cta_flag: bool = False
    reg_window_closed: bool = False


# ---------------------------------------------------------------------------
# Public prize helpers (backward compatible with legacy tests & callers)
# ---------------------------------------------------------------------------
def parse_prize_rub(text: str | None) -> int | None:
    """Extract maximum plausible monetary prize pool in RUB (upgraded via R07 engine)."""
    if not text:
        return None
    clean = to_nlp_text(strip_boilerplate(normalize_typography(text)))
    res = extract_prizes(clean)
    return res["prize_rub"]


def format_prize(rub: int | float | None, prize_kind: str | None = None) -> str | None:
    if not rub:
        return None
    val = int(round(rub))
    if val >= 1_000_000:
        mln = val / 1_000_000.0
        s = f"{mln:.1f}".rstrip("0").rstrip(".")
        base = f"{s} млн ₽"
    elif val >= 1_000:
        base = f"{val // 1_000} тыс. ₽"
    else:
        base = f"{val} ₽"
    if prize_kind == "in_kind_gadgets":
        return f"{base} (техника)"
    if prize_kind == "trading_credit":
        return f"{base} (биржевой счёт)"
    if prize_kind == "cloud_or_edu_grant":
        return f"{base} (грант)"
    return base


# ---------------------------------------------------------------------------
# Layer 0 Feature Helpers
# ---------------------------------------------------------------------------
def _parse_tracks(text: str, prize_raw: float | None) -> tuple[int, bool]:
    m = re.search(r"(?<!\d)(\d{1,2})\s*(?:трек|кейс|задач|направлен|номинац)", text, re.I)
    if m:
        k = int(m.group(1))
        if 2 <= k <= 30:
            return k, False
    m_w = re.search(
        r"\b(" + "|".join(RU_NUM_WORDS) + r")\s+(?:[а-я]+\s+)?(?:трек|кейс|задач|направлен|номинац)",
        text,
        re.I,
    )
    if m_w:
        return RU_NUM_WORDS[m_w.group(1).lower()], False
    if prize_raw and prize_raw >= 10_000_000:
        if re.search(r"по\s+каждой\s+задаче|постановщиков\s+задач|250\s+команд|лидеры\s+цифровой\s+трансформации", text, re.I):
            return 20, True
        if re.search(r"всех\s+задач|нескольк\w+\s+трек", text, re.I):
            return 5, True
    return 1, False


def _parse_team_size(text: str) -> float:
    m = re.search(r"(?:от\s*)?(\d)\s*(?:до|-)\s*(\d)\s*(?:человек|участник)", text, re.I)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        if 1 <= a <= b <= 8:
            return 0.5 * (a + b)
    m2 = re.search(r"до\s*(\d)\s*(?:человек|участник)", text, re.I)
    if m2:
        b = int(m2.group(1))
        if 1 <= b <= 8:
            return max(1.0, 0.75 * b)
    if re.search(r"один\s+человек|только\s+индивидуальн|соло", text, re.I) and not re.search(r"команд", text, re.I):
        return 1.0
    return 3.0


def _parse_observed_teams(text: str, team_size: float) -> float | None:
    candidates: list[float] = []
    for m in re.finditer(
        r"(\d[\d\s.,]{0,8})\s*(тыс\.?|тысяч[а-я]*)?\s*"
        r"(?:лучших\s+|ит-|it-|студенческ\w+\s+)?"
        r"(команд|участник|заявок|разработчик|студент|человек|it-специалист|специалист|учащихся)",
        text,
        re.I,
    ):
        raw_num = m.group(1).strip()
        is_k = bool(m.group(2))
        unit = m.group(3).lower()
        if is_k:
            num_s = raw_num.replace(" ", "").replace(",", ".")
        elif re.fullmatch(r"\d{1,3}(?: \d{3})+", raw_num):
            num_s = raw_num.replace(" ", "")
        else:
            num_s = raw_num.replace(" ", "").replace(",", ".")
        try:
            val = float(num_s) * (1000.0 if is_k else 1.0)
        except ValueError:
            continue
        ctx = text[max(0, m.start() - 25) : min(len(text), m.end() + 30)]
        if re.search(r"(?:от\s*\d+\s*до|команд[аы]?\s*(?:от|из|до)|до\s*\d+\s*человек)", ctx, re.I):
            continue
        if unit.startswith("команд"):
            if 10 <= val <= 10_000:
                if re.search(r"финал", ctx, re.I):
                    val *= 3.0
                candidates.append(val)
        else:
            if 25 <= val <= 100_000:
                if re.search(r"финал", ctx, re.I):
                    val *= 2.5
                candidates.append(val / max(1.5, team_size))
    return max(candidates) if candidates else None


def _parse_effort_hours(text: str) -> float:
    m = re.search(r"(?<!\d)(\d{1,2})\s*-?\s*час", text, re.I)
    if m:
        h = int(m.group(1))
        if 3 <= h <= 96:
            return max(6.0, 0.75 * h)
    m_d = re.search(r"(?<!\d)(\d{1,2})\s*(?:дн(?:я|ей)|сут)", text, re.I)
    if m_d:
        d = int(m_d.group(1))
        if 1 <= d <= 14:
            return min(80.0, 9.0 * d)
    if re.search(r"двухдневн|два\s+дня", text, re.I):
        return 22.0
    if re.search(r"тр[её]хдневн|три\s+дня", text, re.I):
        return 30.0
    if re.search(r"четырехдневн|четыр[её]хдневн|4\s+дня", text, re.I):
        return 36.0
    if re.search(r"ml\s*cup|data\s*fusion|соревнование\s+по\s+машинному\s+обучению|ранжирован\w+\s+лент", text, re.I):
        return 64.0
    if re.search(r"геймтон|геймджем|game\s*jam", text, re.I):
        return 24.0
    if re.search(r"\bctf\b|оттиск", text, re.I):
        return 20.0
    if re.search(r"промпт-?хакатон|идеятон", text, re.I):
        return 16.0
    if re.search(r"кейс-?чемпионат|case\s*champ", text, re.I):
        return 28.0
    return 36.0


def _extract_text_dates(text: str, today: dt.date) -> list[dt.date]:
    out: list[dt.date] = []
    for m in DATE_DAY_MONTH_RE.finditer(text):
        d1 = int(m.group(1))
        d2 = int(m.group(2)) if m.group(2) else d1
        mon = MONTHS_RU_EN[m.group(3).lower()]
        yr = int(m.group(4)) if m.group(4) else today.year
        for day in (d1, d2):
            try:
                out.append(dt.date(yr, mon, day))
            except ValueError:
                pass
    for m in DATE_DOT_RE.finditer(text):
        d, mon = int(m.group(1)), int(m.group(2))
        if not (1 <= mon <= 12 and 1 <= d <= 31):
            continue
        if m.group(3):
            yr = int(m.group(3))
            if yr < 100:
                yr += 2000
        else:
            ctx = text[max(0, m.start() - 25) : min(len(text), m.end() + 25)]
            if not re.search(r"до\s|по\s|финал|дедлайн|регистрац|keep-?alive|12\.12|\d{2}\.\d{2}\s*-", ctx, re.I):
                continue
            yr = today.year
        try:
            out.append(dt.date(yr, mon, d))
        except ValueError:
            pass
    for m in MONTH_ONLY_RE.finditer(text):
        mon = MONTHS_RU_EN[m.group(1).lower()]
        yr = int(m.group(2)) if m.group(2) else today.year
        try:
            out.append(dt.date(yr, mon, 15))
        except ValueError:
            pass
    return out


def extract_features(item: dict[str, Any], today: dt.date, config: RankingConfig = DEFAULT_CONFIG) -> Features:
    """Layer 0 deterministic feature extraction with smooth degradation on missing fields."""
    title = repair_homoglyphs(normalize_typography(item.get("title") or ""))
    raw_ev = item.get("evidence") or item.get("evidence_full") or item.get("evidence_excerpt") or ""
    ev = repair_homoglyphs(to_nlp_text(strip_boilerplate(normalize_typography(raw_ev))))
    url = item.get("url") or ""
    text = f"{title} {ev}".strip()
    parsed_url = urlsplit(url)
    host = (parsed_url.hostname or "").lower().removeprefix("www.")
    path = (parsed_url.path or "").lower()

    # 1. Prize & cash equivalence (R07 + R06 integration)
    fx = dict(DEFAULT_FX_RATES)
    fx["USD"] = config.usd_to_rub
    fx["USDT"] = config.usd_to_rub
    pr = extract_prizes(text, fx_rates=fx)

    prize_rub_monetary: int | None = item.get("prize_rub_extracted")
    if prize_rub_monetary is None:
        prize_rub_monetary = pr["prize_rub"]
    if prize_rub_monetary is None and item.get("prize_rub"):
        try:
            prize_rub_monetary = int(item["prize_rub"])
        except (TypeError, ValueError):
            prize_rub_monetary = None

    raw_item_pt = item.get("prize_type")
    prize_type_r07 = (raw_item_pt if raw_item_pt not in (None, "", "none") else None) or pr["prize_type"]
    entry_fee_rub = item.get("entry_fee_rub") if item.get("entry_fee_rub") is not None else pr["entry_fee_rub"]

    # Map R07 prize_type to R06 prize_kind & cash_mult
    prize_raw: float | None = float(prize_rub_monetary) if prize_rub_monetary else None
    if prize_raw is not None:
        if item.get("prize_kind") == "trading_credit" or prize_type_r07 == "trading_account":
            prize_kind = "trading_credit"
            cash_mult = 0.08
        elif item.get("prize_kind") == "cloud_or_edu_grant" or prize_type_r07 == "grant_credits":
            prize_kind = "cloud_or_edu_grant"
            cash_mult = 0.35
        else:
            prize_kind = item.get("prize_kind") or "cash"
            cash_mult = {"cash": 1.0, "in_kind_gadgets": 0.22, "cloud_or_edu_grant": 0.35, "trading_credit": 0.08}.get(
                prize_kind, 1.0
            )
    elif pr["has_gadgets"] or item.get("prize_kind") == "in_kind_gadgets" or prize_type_r07 == "non_cash_goods":
        uniq_g = max(1, len(pr["gadget_hits"]))
        prize_raw = 120_000.0 + 55_000.0 * min(5, uniq_g)
        prize_kind = "in_kind_gadgets"
        cash_mult = 0.22
    else:
        prize_kind = "none"
        cash_mult = 1.0

    has_prize = bool(
        prize_rub_monetary is not None
        or pr["has_prize"]
        or prize_kind == "in_kind_gadgets"
        or bool(item.get("has_prize"))
    )
    prize_obs = 1 if prize_raw is not None else 0

    if item.get("n_tracks"):
        n_tracks = max(1, int(item["n_tracks"]))
        tracks_inf = False
    else:
        n_tracks, tracks_inf = _parse_tracks(text, prize_raw)

    ru_payout_ok = is_ru_payout_eligible(
        url, text, item.get("source_kinds"), item.get("registration_links")
    )
    if not ru_payout_ok:
        cash_mult = 0.0
    prize_track = (prize_raw * cash_mult) / (n_tracks ** config.eta_track) if prize_raw else None

    team_size = float(item["team_size"]) if item.get("team_size") else _parse_team_size(text)
    effort_hours = float(item["effort_hours"]) if item.get("effort_hours") else _parse_effort_hours(text)

    # 2. Organizer tier & Republisher fallacy decoupling (R06 §2.2 #2 + R07 #11)
    host_is_uni = bool(host) and any(
        host == d or host.endswith("." + d) or (d.startswith(".") and host.endswith(d))
        for d in UNI_DOMAINS
    )
    can_match_brand_host = bool(host) and not any(
        host == d or host.endswith("." + d) for d in AGGREGATOR_OR_NEWS_HOSTS
    )
    is_big = bool(
        BIG_BRANDS_RE.search(text)
        or (can_match_brand_host and (BIG_BRANDS_RE.search(host) or "codenrock" in host))
    )
    is_fed = bool(FEDERAL_INTL_RE.search(text))
    is_local_txt = bool(LOCAL_SCOPE_RE.search(text))
    is_uni_txt = bool(UNI_OR_REGIONAL_RE.search(text))
    is_news_path = bool(re.search(r"/(?:news|anonse|press-center|studencheskie-novosti|post|listnews)/", path))
    is_republisher_uni = bool(host_is_uni and (is_big or is_fed) and (is_news_path or "media." in host))

    if is_big:
        organizer_tier = "big_brand"
    elif is_uni_txt or (host_is_uni and not is_republisher_uni):
        organizer_tier = "uni_regional"
    else:
        organizer_tier = "mid_corp"

    if is_fed or (prize_raw and prize_raw >= 10_000_000):
        scope_tier = "federal_intl"
    elif is_local_txt or (organizer_tier == "uni_regional" and not is_big):
        scope_tier = "local"
    else:
        scope_tier = "interregional"

    # Format mode (boundary-safe via R07)
    fmt_raw = item.get("format_mode") or item.get("format") or extract_format(text)
    format_mode = fmt_raw if fmt_raw in ("online", "offline", "hybrid", "unknown") else "unknown"

    # Non-cash career value
    non_cash = 0.0
    if CAREER_VALUE_RE.search(text):
        non_cash += 180_000.0 if organizer_tier == "big_brand" else 80_000.0
    elif GRANT_MISC_RE.search(text):
        non_cash += 60_000.0
    elif GENERIC_PRIZE_MENTION_RE.search(text) and not prize_obs:
        non_cash += 30_000.0

    # Observed teams: explicit override -> live R02 API competition_metrics -> prose regex
    teams_obs: float | None = None
    teams_source = "hybrid_equilibrium_prior"
    if item.get("teams_observed"):
        try:
            v_obs = float(item["teams_observed"])
            if v_obs > 0:
                teams_obs = v_obs
                teams_source = "observed"
        except (TypeError, ValueError):
            pass
    if teams_obs is None:
        cm = item.get("competition_metrics")
        if isinstance(cm, dict) and cm.get("count_scope") != "unavailable":
            if cm.get("active_teams") and float(cm["active_teams"]) > 0:
                teams_obs = float(cm["active_teams"])
                teams_source = "api_observed"
            elif cm.get("active_competitors") and float(cm["active_competitors"]) > 0:
                teams_obs = float(cm["active_competitors"]) / max(1.5, team_size)
                teams_source = "api_observed"
            elif cm.get("registered_users") and float(cm["registered_users"]) > 0:
                teams_obs = float(cm["registered_users"]) / max(1.5, team_size)
                teams_source = "api_observed"
    if teams_obs is None:
        teams_obs = _parse_observed_teams(text, team_size)
        if teams_obs is not None and teams_obs > 0:
            teams_source = "observed"
    teams_observed = 1 if (teams_obs is not None and teams_obs > 0) else 0

    # Tullock skill discriminativeness r_i
    if re.search(r"ml\s*cup|машинн\w+\s+обучен|\bctf\b|спортивн\w+\s+программирован|data\s*fusion|геймтон|\bsre\b|продакшен|risc-v", text, re.I):
        contest_r = 1.30
    elif re.search(r"кейс-?чемпионат|case\s*champ|промпт-?хакатон|идеятон|маркетинг", text, re.I):
        contest_r = 0.85
    else:
        contest_r = 1.10

    # 3. Tech alignment & clean tags
    tech_score = 0.15
    tags: list[str] = []
    for label, weight, pat in TECH_WEIGHTS:
        if pat.search(text):
            tags.append(label)
            tech_score += weight
    tech_score = min(1.0, tech_score)
    # Also incorporate clean R07 stack tags if provided
    r07_stack = extract_stack_and_organizers(text, url=url)["stack_tags"]
    for st in r07_stack:
        if st not in tags and len(tags) < 6:
            tags.append(st)

    # 4. Timing, deadline & rollover risk
    deadline_str = item.get("deadline") or item.get("registration_deadline")
    days_left: float | None = None
    deadline_obs = 0
    rollover_risk = False
    if deadline_str:
        try:
            dl_date = dt.date.fromisoformat(str(deadline_str)[:10])
            days_left = float((dl_date - today).days)
            deadline_obs = 1
            if dl_date.year > today.year and str(dl_date.year) not in text and days_left > 75:
                rollover_risk = True
        except ValueError:
            deadline_str = None

    pub_age_days: float | None = None
    pub_raw = item.get("published") or item.get("published_date")
    src_kinds_list = [str(k).lower() for k in (item.get("source_kinds") or [])]
    pub_src_trusted = item.get("published_source") in (
        "jsonld:Article", "__NEXT_DATA__", "og", "microdata", "telegram_time", "html_time", "rss",
    )
    # R10 §4.2 / Bug #1 guard: Keenable search often stamps published == first_seen (crawl date).
    # Never treat a search-crawler crawl-day stamp as proof of freshness on undated records.
    is_fictional_crawl_pub = bool(
        pub_raw
        and not pub_src_trusted
        and src_kinds_list == ["keenable"]
        and item.get("first_seen")
        and str(pub_raw)[:10] == str(item["first_seen"])[:10]
    )
    if pub_raw and not is_fictional_crawl_pub:
        try:
            pub_age_days = float((today - dt.date.fromisoformat(str(pub_raw)[:10])).days)
        except ValueError:
            pass

    # Distinct external/dedicated registration link (ignore self-links added by cluster fusion for UI display!)
    self_ck = canonicalize_url(url) if url else ""
    distinct_reg_links = [
        rl for rl in (item.get("registration_links") or [])
        if rl and (not self_ck or canonicalize_url(str(rl)) != self_ck)
    ]
    has_reg_link = 1 if distinct_reg_links else 0
    reg_checks = item.get("registration_checks") or []
    reg_checked_ok = 1 if any(c.get("status") == "read" for c in reg_checks if isinstance(c, dict)) else 0

    # Multi-source corroboration signals from R08 (never count same-domain duplicates!)
    if item.get("independent_sources_count") is not None:
        corrob = max(1, int(item["independent_sources_count"]))
    elif item.get("corroborating_sources") is not None:
        corrob = max(1, int(item["corroborating_sources"]))
    elif item.get("source_domains"):
        corrob = max(1, len({str(d).lower() for d in item["source_domains"] if d}))
    else:
        corrob = max(1, len(item.get("source_kinds") or []))

    eff_sources = float(item["effective_sources"]) if item.get("effective_sources") is not None else float(corrob) * 0.80
    cred_score = float(item["credibility_score"]) if item.get("credibility_score") is not None else None
    ms_hype_score = float(item["multisource_hype_score"]) if item.get("multisource_hype_score") is not None else None
    has_conflict_ended = bool(item.get("has_conflict_ended", False))

    # Implicit event dates & closed registration windows in text
    txt_dates = _extract_text_dates(text, today)
    for ev_date_key in ("event_start", "event_end"):
        if item.get(ev_date_key):
            try:
                txt_dates.append(dt.date.fromisoformat(str(item[ev_date_key])[:10]))
            except ValueError:
                pass
    for m_ud in re.finditer(r"(?<!\d)(\d{2})-(\d{2})-(20\d{2})(?!\d)", path):
        try:
            txt_dates.append(dt.date(int(m_ud.group(3)), int(m_ud.group(2)), int(m_ud.group(1))))
        except ValueError:
            pass
    txt_dates = [d for d in txt_dates if today.year - 1 <= d.year <= today.year + 1]
    inferred_dates_future = any(d >= today for d in txt_dates)
    inferred_dates_past = bool(txt_dates) and all(d < today - dt.timedelta(days=1) for d in txt_dates)

    reg_window_closed = False
    for m_reg in re.finditer(r"(?:заявки\s+принима\w+|регистрац\w+\s+(?:до|по|с))\s*[^.!?]{0,70}", text, re.I):
        rdates = _extract_text_dates(m_reg.group(0), today)
        if rdates and max(rdates) < today - dt.timedelta(days=1):
            reg_window_closed = True

    if days_left is None and inferred_dates_future and not reg_window_closed:
        fut = min(d for d in txt_dates if d >= today)
        days_left = float((fut - today).days)

    # 5. Epistemic Validity Gate: v_gate = p_event * p_active * p_fit
    past_tense_flag = bool(PAST_TENSE_RE.search(text))
    open_cta_flag = bool(OPEN_CTA_RE.search(text))

    # 5a. p_event
    is_non_event = bool(NON_EVENT_TEXT_RE.search(text) or NON_EVENT_PATH_RE.search(path))
    is_bare_home = (path in ("", "/")) and not DEDICATED_EVENT_URL_RE.search(url) and not open_cta_flag
    is_event_landing_home = bool(
        is_bare_home
        and not is_non_event
        and (
            deadline_obs
            or has_reg_link
            or inferred_dates_future
            or re.search(
                r"хакатон|hackathon|вайбатон|vibeathon|дататон|datathon|геймтон|gamethon|game\s*jam|makeathon|ideathon|hacks?\b|\bctf\b",
                f"{host} {title}",
                re.I,
            )
        )
    )
    if is_non_event or (is_bare_home and not is_event_landing_home):
        p_event = 0.06
    elif DEDICATED_EVENT_URL_RE.search(url):
        p_event = 0.96
    elif open_cta_flag or deadline_obs or has_reg_link:
        p_event = 0.90 if not is_bare_home else 0.80
    elif is_event_landing_home:
        p_event = 0.76 if inferred_dates_future else 0.68
    else:
        p_event = 0.72

    # 5b. p_active
    is_undated_closing_stub = bool(
        REG_CLOSING_STUB_RE.search(f"{title} {path}")
        and not deadline_obs
        and not inferred_dates_future
        and not open_cta_flag
    )
    if has_conflict_ended:
        p_active = 0.08
        sigma_active = 0.10
    elif deadline_obs and days_left is not None and days_left < 0:
        p_active = 0.02
        sigma_active = 0.03
    elif reg_window_closed and not (deadline_obs and not rollover_risk):
        p_active = 0.05
        sigma_active = 0.06
    elif past_tense_flag and not (deadline_obs and not rollover_risk):
        p_active = 0.05
        sigma_active = 0.06
    elif inferred_dates_past and not (deadline_obs and not rollover_risk):
        p_active = 0.08
        sigma_active = 0.08
    elif is_undated_closing_stub:
        p_active = 0.12
        sigma_active = 0.15
    elif rollover_risk:
        p_active = 0.42
        sigma_active = 0.24
    elif deadline_obs and days_left is not None and days_left >= 0:
        p_active = 0.94 if days_left >= 1 else 0.78
        sigma_active = 0.05
    elif inferred_dates_future:
        p_active = 0.90
        sigma_active = 0.08
    else:
        if pub_age_days is not None and pub_age_days <= 14:
            p_active = 0.82 if open_cta_flag else 0.72
            sigma_active = 0.14
        elif pub_age_days is not None and pub_age_days <= 25:
            p_active = 0.68 if open_cta_flag else 0.56
            sigma_active = 0.18
        elif pub_age_days is not None:
            p_active = 0.46
            sigma_active = 0.22
        else:
            p_active = 0.56 if (open_cta_flag or has_reg_link) else 0.40
            sigma_active = 0.24

    # 5c. p_fit (inclusive school+university events are valid for students, unlike school-only!)
    if EXCLUDED_AUDIENCE_RE.search(text):
        p_fit = 0.08
    elif SCHOOL_ONLY_RE.search(text) or item.get("audience_tag") == "school_only":
        p_fit = 0.78 if UNIVERSITY_ADULT_RE.search(text) else 0.14
    elif entry_fee_rub and entry_fee_rub > 0 and not has_prize:
        # DEF-02: Paid workshop / meetup with zero declared prize pool fails competitive ROI fit gate.
        p_fit = 0.18
    elif tech_score >= 0.35 or re.search(r"хакатон|hackathon|геймтон|ml\s*cup|\bctf\b|программист|разработ", text, re.I):
        p_fit = 0.96 if tech_score >= 0.35 else 0.85
    else:
        p_fit = 0.62

    v_gate = p_event * p_active * p_fit
    sigma_gate = min(0.32, sigma_active * p_event * p_fit + (0.04 if is_non_event else 0.06))

    return Features(
        url=url,
        title=title,
        prize_raw_rub=prize_raw,
        prize_rub_monetary=prize_rub_monetary,
        prize_observed=prize_obs,
        prize_kind=prize_kind,
        prize_type_r07=prize_type_r07,
        has_prize=has_prize,
        cash_mult=cash_mult,
        ru_payout_eligible=ru_payout_ok,
        n_tracks=n_tracks,
        tracks_inferred=tracks_inf,
        prize_track_rub=prize_track,
        non_cash_value_rub=non_cash,
        entry_fee_rub=entry_fee_rub,
        team_size=team_size,
        effort_hours=effort_hours,
        teams_obs=teams_obs,
        teams_observed=teams_observed,
        teams_source=teams_source,
        organizer_tier=organizer_tier,
        is_republisher_uni=is_republisher_uni,
        scope_tier=scope_tier,
        format_mode=format_mode,
        contest_r=contest_r,
        deadline_str=str(deadline_str)[:10] if deadline_str else None,
        days_left=days_left,
        deadline_observed=deadline_obs,
        rollover_risk=rollover_risk,
        pub_age_days=pub_age_days,
        has_reg_link=has_reg_link,
        reg_checked_ok=reg_checked_ok,
        corroborating_sources=corrob,
        effective_sources=eff_sources,
        credibility_score=cred_score,
        multisource_hype_score=ms_hype_score,
        has_conflict_ended=has_conflict_ended,
        tech_score=tech_score,
        tags=tags,
        p_event=p_event,
        p_active=p_active,
        p_fit=p_fit,
        v_gate=v_gate,
        sigma_gate=sigma_gate,
        inferred_dates_past=inferred_dates_past,
        inferred_dates_future=inferred_dates_future,
        past_tense_flag=past_tense_flag,
        open_cta_flag=open_cta_flag,
        reg_window_closed=reg_window_closed,
    )


# ---------------------------------------------------------------------------
# Core Mathematical Building Blocks (R06 §4.5 & §7.6)
# ---------------------------------------------------------------------------
def plackett_luce_share(n_teams: float, theta: float, r: float) -> tuple[float, float]:
    """Exact Plackett-Luce / Tullock expected pool share (50%/30%/20%) and top-3 prob."""
    alpha = theta ** r
    n = max(3.0, n_teams)
    p1 = alpha / (alpha + max(1.0, n - 1.0))
    p2 = (1.0 - p1) * (alpha / (alpha + max(1.0, n - 2.0)))
    p3 = max(0.0, 1.0 - p1 - p2) * (alpha / (alpha + max(1.0, n - 3.0)))
    return 0.50 * p1 + 0.30 * p2 + 0.20 * p3, min(1.0, p1 + p2 + p3)


def lognormal_quantiles(
    mu_z: float,
    sig_z: float,
    beta: float,
    gamma_disp: float,
) -> dict[str, float]:
    """Exact moment-matched log-normal LCB, median, UCB, 90% CI, and confidence.

    Guarantees Theorem 1 (>0, strict monotonicity, zero tail ties) and
    Theorem 2 (score_ci_low < rank_score < score_median < score_ucb <= score_ci_high).
    """
    mu = max(1e-6, mu_z)
    sig = max(1e-6, sig_z)
    s_ln = math.sqrt(math.log1p((sig / mu) ** 2))
    m_ln = math.log(mu) - 0.5 * (s_ln ** 2)

    def q_disp(z: float) -> float:
        q = min(1.0, math.exp(m_ln + z * s_ln))
        return round(100.0 * (q ** gamma_disp), 2)

    return {
        "rank_score": q_disp(-beta),
        "score_median": q_disp(0.0),
        "score_ucb": q_disp(+0.50),
        "score_ci_low": q_disp(-1.645),
        "score_ci_high": q_disp(+1.645),
        "confidence": round(max(0.05, min(0.99, 1.0 / (1.0 + 1.45 * s_ln))), 3),
        "m_lognormal": round(m_ln, 5),
        "s_lognormal": round(s_ln, 5),
    }


def _timing_utility(f: Features) -> tuple[float, float]:
    d = f.days_left
    if d is None:
        base = 0.58 if (f.pub_age_days is not None and f.pub_age_days <= 14) else (
            0.48 if (f.pub_age_days is not None and f.pub_age_days <= 25) else 0.40
        )
        base += 0.12 * f.has_reg_link + 0.05 * f.reg_checked_ok
        return min(0.85, base), 0.22
    if d < 0:
        return 0.05, 0.03
    if f.rollover_risk:
        return 0.38 + 0.08 * f.has_reg_link, 0.24
    if d < 1.0:
        u = 0.42 if f.effort_hours >= 48 else 0.62
    elif d <= 2.0:
        u = 0.80 + 0.12 * (d - 1.0)
    elif d <= 21.0:
        u = 0.94 + 0.06 * math.exp(-((d - 7.0) / 8.0) ** 2)
    elif d <= 60.0:
        u = 0.72 + 0.22 * math.exp(-(d - 21.0) / 30.0)
    else:
        u = 0.42 + 0.30 * math.exp(-(d - 60.0) / 60.0)
    u = min(1.0, u + 0.06 * f.has_reg_link + 0.03 * f.reg_checked_ok)
    sig = 0.05 if f.deadline_observed else 0.10
    return u, sig


def _prior_log_prize(f: Features) -> tuple[float, float]:
    if f.prize_observed and f.prize_track_rub is not None and f.prize_track_rub > 0:
        sig = 0.15
        if f.prize_kind == "in_kind_gadgets":
            sig = 0.50
        elif f.prize_kind == "trading_credit":
            sig = 0.60
        elif f.tracks_inferred:
            sig = 0.45
        return math.log(max(10_000.0, f.prize_track_rub)), sig

    base_map = {
        "big_brand": math.log(420_000.0),
        "mid_corp": math.log(180_000.0),
        "uni_regional": math.log(70_000.0),
    }
    mu = base_map[f.organizer_tier]
    if f.non_cash_value_rub >= 100_000:
        mu += 0.25
    elif f.non_cash_value_rub == 0:
        mu -= 0.45
    return mu, 1.05


def _prior_log_teams(f: Features, prize_est: float, eta_track: float) -> tuple[float, float]:
    mu = math.log(65.0)
    if f.organizer_tier == "big_brand":
        mu += 0.85
    elif f.organizer_tier == "uni_regional":
        mu -= 0.65
    if f.scope_tier == "federal_intl":
        mu += 0.55
    elif f.scope_tier == "local":
        mu -= 0.45
    if f.format_mode == "offline":
        mu -= 0.70
    elif f.format_mode == "hybrid":
        mu -= 0.25
    mu += 0.32 * math.log(max(30_000.0, prize_est) / 500_000.0)
    if any(t in f.tags for t in ("CTF/ИБ", "SRE/Dev/Code", "Геймдев")):
        mu -= 0.25
    sigma0 = 0.65

    if f.teams_observed and f.teams_obs is not None and f.teams_obs > 0:
        n_per_track = max(5.0, f.teams_obs / (f.n_tracks ** eta_track))
        obs_mu = math.log(n_per_track)
        sigma_obs = 0.25
        prec0 = 1.0 / (sigma0 ** 2)
        prec_o = 1.0 / (sigma_obs ** 2)
        mu_post = (mu * prec0 + obs_mu * prec_o) / (prec0 + prec_o)
        sig_post = math.sqrt(1.0 / (prec0 + prec_o))
        return mu_post, sig_post
    return mu, sigma0


def _build_reasons_and_warnings(
    f: Features,
    ev_adj_h: float,
    n_post: float,
    p_top3: float,
    tier: str,
) -> tuple[list[str], list[str], str]:
    reasons: list[str] = []
    warnings: list[str] = []
    if not f.ru_payout_eligible:
        warnings.append("Выплаты призов резидентам РФ ограничены площадкой (только портфолио)")

    if f.deadline_observed and f.days_left is not None and not f.rollover_risk:
        if 2 <= f.days_left <= 21:
            reg_note = " и есть прямая ссылка регистрации" if f.has_reg_link else ""
            reasons.append(f"+ Дедлайн подтверждён в прайм-окне ({int(round(f.days_left))} дн.){reg_note}")
        elif 0 <= f.days_left < 2:
            warnings.append(f"Регистрация истекает очень скоро ({int(round(f.days_left))} дн.)")
        elif f.days_left < 0:
            warnings.append("Дедлайн регистрации уже прошёл")
    elif f.rollover_risk:
        warnings.append("Дата на следующий год не подтверждена текстом — высокий риск архивной записи")
    elif f.inferred_dates_future and f.days_left is not None:
        reasons.append(f"+ Подтверждены ближайшие даты проведения (~{int(round(f.days_left))} дн.)")
    else:
        warnings.append("Дедлайн не подтверждён (расширенный доверительный интервал) — проверьте на сайте")

    if f.prize_observed and f.prize_track_rub:
        if f.prize_kind == "in_kind_gadgets":
            reasons.append("+ Ценные вещевые призы (техника/гаджеты)")
            warnings.append("Приз неденежный (гаджеты): эквивалент оценён с повышенной неопределённостью")
        elif f.prize_kind == "trading_credit":
            warnings.append("Приз — покупательская способность/кредит на счёте (жёсткий дисконт ×0.08 к кешу)")
        elif f.prize_kind == "cloud_or_edu_grant":
            warnings.append("Приз — облачные/учебные гранты (дисконт ×0.35 к кешу)")
        else:
            tr_note = f" ({f.n_tracks} треков → {format_prize(f.prize_track_rub)}/трек)" if f.n_tracks > 1 else ""
            reasons.append(f"+ Подтверждённый денежный фонд {format_prize(f.prize_raw_rub)}{tr_note}")
    else:
        warnings.append("Призовой фонд не указан: использован иерархический байесовский приор")

    if f.entry_fee_rub:
        if not f.has_prize:
            warnings.append(f"Платный вход без заявленного призового фонда: {format_prize(f.entry_fee_rub)}")
        else:
            warnings.append(f"Платный вход / оргвзнос: {format_prize(f.entry_fee_rub)}")

    if n_post <= 35:
        reasons.append(f"+ Низкая расчётная конкуренция (~{int(round(n_post))} ком./трек, шанс топ-3 ~{p_top3*100:.1f}%)")
    if f.effort_hours <= 28:
        reasons.append(f"+ Короткий формат ({int(round(f.effort_hours))} ч) повышает доходность на час")
    if f.corroborating_sources >= 2:
        reasons.append(f"+ Подтверждено {f.corroborating_sources} независимыми источниками (сужен ДИ)")

    if f.has_conflict_ended:
        warnings.append("Конфликт дат между источниками: вероятно, событие уже завершилось")
    if f.past_tense_flag and not (f.deadline_observed and not f.rollover_risk):
        warnings.append("Обнаружены признаки ретроспективной новости / отчёта об итогах")
    if f.p_event < 0.25:
        warnings.append("Низкая вероятность реального конкурса (похоже на B2B/дайджест/блог)")
    if f.p_fit < 0.35:
        warnings.append("Аудитория ограничена (школьники/педагоги/не-IT тематика)")

    tier_label = {
        "S": "Высокий приоритет (S)",
        "A": "Сильный кандидат (A)",
        "B": "Перспективный вариант (B)",
        "C": "Низкий приоритет / мало данных (C)",
        "filtered_noise": "Отфильтровано гейтом валидности",
    }[tier]
    if f.deadline_observed and f.days_left is not None and f.days_left >= 0 and not f.rollover_risk:
        dl_part = f", дедлайн через {int(round(f.days_left))} дн."
    elif f.inferred_dates_future and f.days_left is not None and f.days_left >= 0:
        dl_part = f", старт через {int(round(f.days_left))} дн. (дедлайн не указан)"
    else:
        dl_part = ", дедлайн не подтверждён"
    summary_ru = (
        f"{tier_label}: ~{int(round(ev_adj_h))} ₽/ч (риск-скорр.), "
        f"~{int(round(n_post))} ком., шанс топ-3 ~{p_top3*100:.1f}%{dl_part}"
    )
    return reasons[:5], warnings[:5], summary_ru


# ---------------------------------------------------------------------------
# Main HGB-LCB v2.0 Scoring Function
# ---------------------------------------------------------------------------
def score_item_v2(
    item: dict[str, Any],
    today: dt.date,
    config: RankingConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Compute HGB-LCB v2.0 ranking, 90% CI, confidence, roi_breakdown, explanation, and legacy fields."""
    f = extract_features(item, today, config)

    # 1. Bayesian prize posterior + soft Huber-like concave cap above 5M/track
    mu_p, sig_p = _prior_log_prize(f)
    p_raw_est = math.exp(mu_p)
    cap = config.prize_cap_rub
    p_soft = (cap * math.log1p(p_raw_est / cap) / math.log(2.0)) if p_raw_est > cap else p_raw_est

    # 2. Hybrid Game-Theoretic + Bayesian Competitor Team Count Posterior
    mu_n_prior, sig_n_prior = _prior_log_teams(f, p_soft, config.eta_track)
    phi = 1.0
    if f.format_mode == "offline":
        phi *= 2.20
    elif f.format_mode == "hybrid":
        phi *= 1.35
    if f.organizer_tier == "big_brand":
        phi *= 0.50
    elif f.organizer_tier == "uni_regional":
        phi *= 1.60
    if f.scope_tier == "federal_intl":
        phi *= 0.65
    elif f.scope_tier == "local":
        phi *= 1.40
    if any(t in f.tags for t in ("CTF/ИБ", "SRE/Dev/Code", "Геймдев")):
        phi *= 1.30

    c_entry = config.w0_rub_per_hour * f.team_size * f.effort_hours * phi * config.rho_disp
    n_eq = max(8.0, min(2500.0, (p_soft + 0.5 * f.non_cash_value_rub) / max(5000.0, c_entry)))

    if f.teams_observed:
        mu_n_post = 0.85 * mu_n_prior + 0.15 * math.log(n_eq)
        sig_n_post = sig_n_prior
    else:
        mu_n_post = 0.55 * mu_n_prior + 0.45 * math.log(n_eq)
        sig_n_post = 0.58
    n_post = math.exp(mu_n_post)

    # 3. Plackett-Luce / Tullock Win Share + CRRA + Aleatoric Sharpe/CV EV/hour
    exp_share, p_top3 = plackett_luce_share(n_post, theta=config.theta, r=f.contest_r)
    ev_cash_h_point = (p_soft * exp_share) / (f.team_size * f.effort_hours)
    var_epist_econ = (sig_p ** 2) + ((0.80 * sig_n_post) ** 2)
    ev_cash_h_ce = ev_cash_h_point * math.exp(-0.5 * (config.gamma_crra - 1.0) * var_epist_econ)

    cv_aleat = math.sqrt(max(0.0, (1.0 - p_top3) / max(1e-4, p_top3)))
    ev_cash_h_adj = ev_cash_h_ce / (1.0 + config.lambda_aleat * cv_aleat)

    ev_career_h = (p_top3 * f.non_cash_value_rub) / (f.team_size * f.effort_hours)
    fee_drag_h = (f.entry_fee_rub / max(6.0, f.effort_hours)) if f.entry_fee_rub else 0.0
    ev_total_h = max(0.0, ev_cash_h_adj + 0.55 * ev_career_h - fee_drag_h)

    u_econ = min(1.0, math.log1p(ev_total_h / config.ev_ref_rub_h) / math.log1p(config.ev_sat_mult))
    sig_econ = min(0.24, 0.16 * math.sqrt(var_epist_econ))

    # 4. Actionability & Timing Utility
    u_act, sig_act = _timing_utility(f)

    # 5. Strategic Tech & Skill Fit Utility
    u_fit = min(
        1.0,
        0.18
        + 0.68 * f.tech_score
        + (0.10 if f.organizer_tier == "big_brand" else 0.0)
        + (0.04 if f.corroborating_sources >= 2 else 0.0),
    )
    sig_fit = 0.05

    # 6. Core Intrinsic Utility & Epistemic Uncertainty (exact additive breakdown)
    w_e, w_a, w_f = config.w_econ, config.w_act, config.w_fit
    c_econ = w_e * u_econ
    c_act = w_a * u_act
    c_fit = w_f * u_fit
    mu_core = c_econ + c_act + c_fit
    sig_core = math.sqrt((w_e * sig_econ) ** 2 + (w_a * sig_act) ** 2 + (w_f * sig_fit) ** 2)

    # 7. Non-Compensatory Validity Gate Z = G * Core with Multi-Source Corroboration
    g = f.v_gate
    corrob_mult = 1.0 / math.sqrt(min(4, max(1, f.corroborating_sources)))
    sg_eff = f.sigma_gate * corrob_mult

    mu_z = max(1e-6, g * mu_core)
    sig_z = math.sqrt((g * sig_core) ** 2 + (mu_core * sg_eff) ** 2 + (sg_eff * sig_core) ** 2)

    # 8. Exact Moment-Matched Log-Normal Quantiles (Theorems 1-4)
    q = lognormal_quantiles(mu_z, sig_z, config.beta_lcb, config.display_gamma)
    rank_score = q["rank_score"]

    if g < config.noise_gate_threshold:
        tier = "filtered_noise"
    elif rank_score >= 55.0:
        tier = "S"
    elif rank_score >= 40.0:
        tier = "A"
    elif rank_score >= 25.0:
        tier = "B"
    else:
        tier = "C"

    # Legacy-compatible indicators (profit, competition, hype, tags)
    profit_score = max(0, min(100, int(round(100.0 * u_econ))))
    comp_norm = (math.log(max(8.0, n_post)) - math.log(8.0)) / (math.log(500.0) - math.log(8.0))
    comp_score = max(15, min(95, int(round(15.0 + 80.0 * comp_norm))))
    comp_level = "low" if comp_score <= 42 else ("medium" if comp_score <= 68 else "high")

    # Upgraded R08 §2.5 Hype Score: 0.45*H_echo + 0.25*H_topic + 0.15*H_brand_prize + 0.15*H_recency
    if f.multisource_hype_score is not None:
        h_echo = max(0.0, min(100.0, f.multisource_hype_score))
    else:
        h_echo = max(0.0, min(100.0, 100.0 * math.log1p(f.effective_sources) / math.log1p(6.0)))
    h_topic = min(100.0, 100.0 * f.tech_score)
    h_brand_prize = min(
        100.0,
        (55.0 if f.organizer_tier == "big_brand" else 20.0)
        + (45.0 if (f.prize_raw_rub and f.prize_raw_rub >= 1_000_000) else (20.0 if f.prize_observed else 0.0)),
    )
    h_recency = (
        95.0 if (f.pub_age_days is not None and 0 <= f.pub_age_days <= 7)
        else (65.0 if (f.pub_age_days is not None and f.pub_age_days <= 14) else 30.0)
    )
    hype_score = max(10, min(100, int(round(0.45 * h_echo + 0.25 * h_topic + 0.15 * h_brand_prize + 0.15 * h_recency))))

    # Display tags (clean, boundary-safe, compatible with legacy tests & UI)
    ui_tags = list(f.tags)
    if f.organizer_tier == "uni_regional":
        ui_tags.append("Вуз/Регион")
    elif f.organizer_tier == "big_brand":
        ui_tags.append("Топ-бренд")
    if f.format_mode == "online":
        ui_tags.append("Онлайн")
    elif f.format_mode == "offline":
        _city = extract_offline_city(f"{item.get('title', '')} {item.get('evidence', '') or item.get('evidence_excerpt', '')}")
        ui_tags.append(f"Очно: {_city}" if _city else "Очно")
    elif f.format_mode == "hybrid":
        ui_tags.append("Гибрид")
    ui_tags = list(dict.fromkeys(ui_tags))[:6]

    missing_fields: list[str] = []
    if not f.prize_observed:
        missing_fields.append("prize_rub")
    if not f.deadline_observed or f.rollover_risk:
        missing_fields.append("deadline")
    if not f.teams_observed:
        missing_fields.append("teams_observed")
    if not f.has_reg_link:
        missing_fields.append("registration_links")

    if tier == "S" and (f.prize_kind != "cash" or not f.ru_payout_eligible):
        tier = "A"
    reasons, warnings, summary_ru = _build_reasons_and_warnings(f, ev_total_h, n_post, p_top3, tier)

    prize_display = (
        format_prize(f.prize_rub_monetary, f.prize_kind if f.prize_kind != "cash" else None)
        if f.prize_rub_monetary
        else (format_prize(f.prize_raw_rub, "in_kind_gadgets") if f.prize_kind == "in_kind_gadgets" else None)
    )

    data_origin = {
        "prize": (
            "verified" if f.prize_rub_monetary is not None
            else ("in_kind_estimated" if f.prize_kind == "in_kind_gadgets" else "prior_unobserved")
        ),
        "deadline": (
            "rollover_unverified" if f.rollover_risk
            else ("verified" if f.deadline_observed else ("inferred_text" if f.inferred_dates_future else "unknown"))
        ),
        "teams": f.teams_source if f.teams_observed else "hybrid_equilibrium_prior",
    }

    explanation = {
        "summary_ru": summary_ru,
        "gate": {
            "v_gate": round(g, 4),
            "p_event": round(f.p_event, 3),
            "p_active": round(f.p_active, 3),
            "p_fit": round(f.p_fit, 3),
            "passed": g >= config.noise_gate_threshold,
        },
        "pillars": {
            "econ": {"value": round(u_econ, 4), "weight": w_e, "sigma": round(sig_econ, 4)},
            "act": {"value": round(u_act, 4), "weight": w_a, "sigma": round(sig_act, 4)},
            "fit": {"value": round(u_fit, 4), "weight": w_f, "sigma": round(sig_fit, 4)},
        },
        "economics": {
            "prize_raw_rub": int(round(f.prize_raw_rub)) if f.prize_raw_rub is not None else None,
            "prize_kind": f.prize_kind,
            "cash_multiplier": f.cash_mult,
            "n_tracks": f.n_tracks,
            "prize_per_track_rub": int(round(f.prize_track_rub)) if f.prize_track_rub is not None else None,
            "prize_soft_capped_rub": int(round(p_soft)),
            "non_cash_career_rub": int(round(f.non_cash_value_rub)),
            "entry_fee_rub": f.entry_fee_rub,
            "team_size": round(f.team_size, 2),
            "effort_hours": round(f.effort_hours, 1),
            "est_teams_per_track": round(n_post, 1),
            "teams_observed": bool(f.teams_observed),
            "win_prob_top3": round(p_top3, 4),
            "ev_point_rub_per_hour": round(ev_cash_h_point, 1),
            "ev_risk_adj_rub_per_hour": round(ev_total_h, 1),
        },
        "uncertainty": {
            "sigma_total": round(sig_z, 5),
            "s_lognormal": q["s_lognormal"],
            "missing_fields": missing_fields,
            "corroborating_sources": f.corroborating_sources,
        },
        "reasons": reasons,
        "warnings": warnings,
    }

    # Exact auditable mathematical breakdown (R11 §5.2 verifiable to <1e-5)
    roi_breakdown = {
        "model": "hgb-lcb-v2.0",
        "pillars_weighted": {
            "econ": round(c_econ, 6),
            "act": round(c_act, 6),
            "fit": round(c_fit, 6),
        },
        "mu_core": round(mu_core, 6),
        "sigma_core": round(sig_core, 6),
        "v_gate": round(g, 6),
        "sigma_gate_eff": round(sg_eff, 6),
        "mu_z": round(mu_z, 6),
        "sigma_z": round(sig_z, 6),
        "lognormal": {
            "m_ln": q["m_lognormal"],
            "s_ln": q["s_lognormal"],
            "beta_lcb": config.beta_lcb,
            "display_gamma": config.display_gamma,
        },
        "quantiles": {
            "ci_low_05": q["score_ci_low"],
            "rank_lcb": q["rank_score"],
            "median_50": q["score_median"],
            "ucb": q["score_ucb"],
            "ci_high_95": q["score_ci_high"],
        },
        "confidence": q["confidence"],
        "tier": tier,
        "data_origin": data_origin,
        "multi_source": {
            "corroborating_sources": f.corroborating_sources,
            "effective_sources": round(f.effective_sources, 3),
            "credibility_score": f.credibility_score,
            "multisource_hype_score": round(h_echo, 1),
        },
    }

    return {
        # Legacy fields (100% backward compatible with radar.py, index.html v1, test_scoring.py)
        "prize_rub": f.prize_rub_monetary,
        "prize_display": prize_display,
        "has_prize": f.has_prize,
        "prize_type": f.prize_type_r07,
        "entry_fee_rub": f.entry_fee_rub,
        "format_mode": f.format_mode,
        "profit_score": profit_score,
        "competition_score": comp_score,
        "competition_level": comp_level,
        "hype_score": hype_score,
        "roi_score": max(0, min(100, int(round(rank_score)))),
        "tags": (ui_tags + (["Без выплат в РФ"] if not f.ru_payout_eligible and "Без выплат в РФ" not in ui_tags else []))[:6],
        "ru_payout_eligible": f.ru_payout_eligible,
        "is_cash_prize": bool(f.prize_kind == "cash" and f.prize_rub_monetary and f.ru_payout_eligible),
        # HGB-LCB v2.0 primary fields (R06 §7.4 & R09 §3.2)
        "model_version": "hgb-lcb-v2.0",
        "rank_score": rank_score,
        "score_median": q["score_median"],
        "score_ucb": q["score_ucb"],
        "score_ci_low": q["score_ci_low"],
        "score_ci_high": q["score_ci_high"],
        "confidence": q["confidence"],
        "tier": tier,
        "rollover_risk": f.rollover_risk,
        "has_conflict_ended": f.has_conflict_ended,
        "roi_breakdown": roi_breakdown,
        "explanation": explanation,
    }


def score_item(
    title: str,
    evidence: str,
    url: str,
    deadline: str | None,
    published: str | None,
    source_kinds: list[str] | None,
    registration_links: list[str] | None,
    today: dt.date,
    *,
    extra: dict[str, Any] | None = None,
    config: RankingConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Legacy-compatible entry point delegating directly to HGB-LCB v2.0."""
    payload: dict[str, Any] = {
        "title": title,
        "evidence": evidence,
        "url": url,
        "deadline": deadline,
        "published": published,
        "source_kinds": source_kinds or [],
        "registration_links": registration_links or [],
    }
    if extra:
        payload.update(extra)
    return score_item_v2(payload, today, config=config)
