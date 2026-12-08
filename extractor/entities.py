"""Stage 3C: Format, cities gazetteer, team/duration, audience eligibility, stack & organizers (R07)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from url_canon import AGGREGATOR_DOMAINS, TOP_MEDIA_DOMAINS, UNI_DOMAINS

# ---------------------------------------------------------------------------
# Compiled RU/CIS/Global City Gazetteer (stem -> Canonical Name)
# ---------------------------------------------------------------------------
CITY_GAZETTEER: tuple[tuple[str, str], ...] = (
    ("москв", "Москва"),
    ("moscow", "Москва"),
    ("санкт-петербург", "Санкт-Петербург"),
    ("петербург", "Санкт-Петербург"),
    ("спб", "Санкт-Петербург"),
    ("saint petersburg", "Санкт-Петербург"),
    ("екатеринбург", "Екатеринбург"),
    ("новосибирск", "Новосибирск"),
    ("казан", "Казань"),
    ("иннополис", "Иннополис"),
    ("нижн[а-я]+ новгород", "Нижний Новгород"),
    ("самар", "Самара"),
    ("уф[аеуыо]", "Уфа"),
    ("томск", "Томск"),
    ("перм", "Пермь"),
    ("ростов[а-я-]*-на-дону", "Ростов-на-Дону"),
    ("таганрог", "Таганрог"),
    ("красноярск", "Красноярск"),
    ("краснодар", "Краснодар"),
    ("воронеж", "Воронеж"),
    ("челябинск", "Челябинск"),
    ("омск", "Омск"),
    ("тюмен", "Тюмень"),
    ("владивосток", "Владивосток"),
    ("иркутск", "Иркутск"),
    ("кемеров", "Кемерово"),
    ("новокузнецк", "Новокузнецк"),
    ("барнаул", "Барнаул"),
    ("калининград", "Калининград"),
    ("саратов", "Саратов"),
    ("волгоград", "Волгоград"),
    ("вологд", "Вологда"),
    ("ярославл", "Ярославль"),
    ("рязан", "Рязань"),
    ("тул[аеуыо]", "Тула"),
    ("сочи", "Сочи"),
    ("сириус", "Сириус"),
    ("благовещенск", "Благовещенск"),
    ("петрозаводск", "Петрозаводск"),
    ("хабаровск", "Хабаровск"),
    ("ульяновск", "Ульяновск"),
    ("ижевск", "Ижевск"),
    ("киров", "Киров"),
    ("пенз", "Пенза"),
    ("оренбург", "Оренбург"),
    ("белгород", "Белгород"),
    ("ставропол", "Ставрополь"),
    ("твер", "Тверь"),
    ("владимир", "Владимир"),
    ("калуг", "Калуга"),
    ("чебоксар", "Чебоксары"),
    ("йошкар-ол", "Йошкар-Ола"),
    ("архангельск", "Архангельск"),
    ("мурманск", "Мурманск"),
    ("сургут", "Сургут"),
    ("астрахан", "Астрахань"),
    ("алмат", "Алматы"),
    ("астан", "Астана"),
    ("минск", "Минск"),
    ("ташкент", "Ташкент"),
    ("баку", "Баку"),
    ("ереван", "Ереван"),
    ("тбилис", "Тбилиси"),
)

_CITY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rf"(?:^|[\s(,.:;-])(?:г\.?\s*)?{stem}[а-яё]*(?=$|[\s),.:;!?-])", re.I), canon)
    for stem, canon in CITY_GAZETTEER
)

_CITY_EVENT_STEMS = "|".join(stem for stem, _ in CITY_GAZETTEER)
CITY_IN_EVENT_RE = re.compile(
    rf"(?:пройд[её]т|проходит|состоится|встречаемся|проведут|провед[её]т|стартует|стартовал|финал)"
    rf".{{0,55}}\bв\s+(?:г\.?\s*)?(?:{_CITY_EVENT_STEMS})[а-яё]*\b",
    re.I,
)

# ---------------------------------------------------------------------------
# Format extraction (R07 §5.3-3C: fixes `одиночные`, `отборочный`, `очной формы обучения`, `SuperJob`)
# ---------------------------------------------------------------------------
FORMAT_STRIP_RE = re.compile(
    r"очной\s+формы\s+обучения|очно-?заочн[а-я]*|заочн[а-я]*|"
    r"онлайн-?платформ[а-я]*\s+(?:superjob|для\s+поиска)|"
    r"онлайн-?встреч[а-я]*\s+для\s+ответ|онлайн-?кинотеатр|"
    r"сертификат\w*\s+на\s+онлайн-?обучен",
    re.I,
)

HYBRID_RE = re.compile(
    r"гибридн[а-я]*|смешанн[а-я]*\s+формат|\bhybrid\b|mixed\s+format|"
    r"офлайн\s+и\s+онлайн|онлайн\s+и\s+офлайн|очно-?онлайн|"
    r"онлайн.{0,45}(?:очн\w+|офлайн\w*)\s+(?:финал|защит)|"
    r"отборочн\w+\s+онлайн.{0,45}финал\s+(?:очн|офлайн)",
    re.I,
)

ONLINE_RE = re.compile(
    r"(?:^|[\s(,.:;-])(?:онлайн[а-я-]*|online|дистанционн[а-я]*|удаленн[а-я]*|удалённ[а-я]*|\bremote\b)(?=$|[\s),.:;!?-])",
    re.I,
)

OFFLINE_RE = re.compile(
    r"(?:^|[\s(,.:;-])(?:очн(?:о|ый|ая|ое|ые|ом|ой|ым|ых|ую)|офлайн[а-я]*|оффлайн[а-я]*|offline|in[- ]person|onsite|on[- ]site)\b",
    re.I,
)

VENUE_ADDR_RE = re.compile(
    r"(?:^|[\s(,.:;-])ул\.?\s+[А-ЯЁA-Z]|проспект\s+[А-ЯЁ]|на\s+площадк|технохаб|"
    r"школа\s+21|в\s+\d+\s+город|в\s+хабе|на\s+заводе|завод\s+им\.|it\s+floor|кампус\w*\s+[А-ЯЁ]",
    re.I,
)

# ---------------------------------------------------------------------------
# Audience & Restrictions (R07 §5.3-3C: distinguishes inclusive vs exclusive schoolkids)
# ---------------------------------------------------------------------------
TEACHERS_ONLY_RE = re.compile(
    r"для\s+педагогических\s+команд|педагогического\s+хакатона|"
    r"для\s+учителей(?:\s+общеобразовательных)?|для\s+педагогов|"
    r"работников\s+образования|педагогические\s+команды",
    re.I,
)

SCHOOL_EXCLUSIVE_FORCE_RE = re.compile(
    r"(?:только|исключительно)\s+(?:для\s+)?школьник[а-я]*|"
    r"(?:только|исключительно)\s+учащих?ся\s+школ",
    re.I,
)

SCHOOL_OR_MINOR_RE = re.compile(
    r"для\s+школьник[а-я]*|среди\s+школьник[а-я]*|учащих?ся\s+школ|"
    r"старшеклассник[а-я]*\s*\(?\s*[789]\s*-\s*11|ученик[а-я]*\s+[789]\s*-\s*11\s*(?:-?х\s*)?класс|"
    r"школьник[а-я]*\s+[789]\s*-\s*11\s*(?:-?х\s*)?класс|соревновани[яей]\s+школьник|"
    r"(?:ребят[а]?|участник[а-я]*|возраст[а-я]*)\s+(?:от\s+)?1[0-4]\s*-\s*18\s+лет(?:\s+включительно)?|"
    r"\b1[0-4]\s*-\s*18\s+лет\s+включительно|\bдо\s+18\s+лет\s+включительно|"
    r"хакатон\s+«?prod»?|олимпиад\w+\s+школьник",
    re.I,
)

UNI_INCLUSIVE_RE = re.compile(
    r"студент[а-я]*\s+(?:вуз|высш|бакалавр|магистр|колледж\w*\s+и\s+вуз|и\s+аспирант)|"
    r"колледж[а-я]*\s*,?\s*техникум[а-я]*\s+и\s+вуз|школьник[а-я]*\s+и\s+студент|"
    r"школьник[а-я]*\s+от\s+1[4-6]\s+лет\s*,?\s*студент|студент[а-я]*\s+и\s+школьник|"
    r"разработчик[а-я]*\s+и\s+студент|от\s+18\s+до\s+35|18\+|старше\s+18\s+лет|"
    r"опытных\s+разработчик|middle/senior",
    re.I,
)

UNI_SCOPED_RE = re.compile(
    r"(?:студент[а-я]*\s+и\s+)?аспирант[а-я]*\s+\d+\s+вуз|обучаться\s+в\s+одном\s+вуз|"
    r"студент[а-я]*\s+8\s+вузов|студент[а-я]*\s+опорных\s+вузов\s+росатома|"
    r"только\s+для\s+студентов\s+(?:[А-ЯЁA-Z]{2,}|мгу|вшэ|итмо|мифи|мфти|юфу|тгу)",
    re.I,
)

REGIONAL_ONLY_RE = re.compile(
    r"(?:для\s+)?(?:жителей|студентов|школьников|ученых|команд)\s+(?:из\s+)?"
    r"(?:калининградской|томской|новосибирской|кемеровской|самарской|свердловской|"
    r"нижегородской|ростовской|вологодской|челябинской|омской|тюменской)\s+области|"
    r"участники\s+из\s+[А-ЯЁ][а-яё-]+\s+(?:области|края)",
    re.I,
)

# ---------------------------------------------------------------------------
# Tech stack (16 boundary-safe clusters) & Programming Languages
# ---------------------------------------------------------------------------
STACK_CLUSTERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "AI/LLM",
        re.compile(
            r"(?:^|[\s(,.:;/-])(?:ai|llm|rag|gpt|gigachat|yandexgpt|ии|нейросет[а-я]*|"
            r"искусственн\w+\s+интеллект|промпт[а-я-]*|генеративн\w+\s+(?:ии|ai))(?=$|[\s),.:;!?/-])",
            re.I,
        ),
    ),
    (
        "Агенты/MCP",
        re.compile(
            r"\b(?:mcp|agentic|мультиагент[а-я]*|агентн[а-я]*)\b|"
            r"(?:^|[\s(,.:;-])(?:ai|ии)-?агент[а-я]*\b|"
            r"\bагент(?:а|ам|ами|е|ов|ом|у|ы)?\b(?!\s*(?:ств|а\s+недвижимост))",
            re.I,
        ),
    ),
    (
        "ML/DS",
        re.compile(
            r"\b(?:ml|data\s*science|deep\s*learning|машинн\w+\s+обучен|"
            r"компьютерн\w+\s+зрен|cv|nlp|анализ\w*\s+данн|ранжирован[а-я]*|"
            r"data-?хакатон|дата-?хакатон|kaggle|рекомендательн\w+\s+систем)\b",
            re.I,
        ),
    ),
    (
        "CTF/ИБ",
        re.compile(
            r"\b(?:ctf|информационн\w+\s+безопасн|кибербезопасн|кибериммун[а-я]*|"
            r"иб|pentest|пентест|appsec|secops)\b",
            re.I,
        ),
    ),
    (
        "Геймдев",
        re.compile(
            r"геймтон|геймджем|game\s*jam|мини-?игр|веб-?игр|\bgamedev\b|разработк\w+\s+игр",
            re.I,
        ),
    ),
    (
        "DevOps/SRE",
        re.compile(
            r"\b(?:devops|sre|kubernetes|k8s|docker|highload|облачн\w+\s+инфраструктур|нагрузочн\w+\s+тест)\b",
            re.I,
        ),
    ),
    (
        "Робототехника/IoT",
        re.compile(
            r"робототехн|робозон|\biot\b|беспроводн\w+\s+связ|микроконтроллер|"
            r"бпла|дрон[а-я]*|\bhardware\b|\brisc-v\b|микропроцессор|система\s+на\s+кристалле",
            re.I,
        ),
    ),
    (
        "Web/Frontend",
        re.compile(
            r"\b(?:frontend|backend|fullstack|веб-?разработ|веб-?приложен|"
            r"react|vue|next\.?js|node\.?js|fastapi|django|веб-?сервис)\b",
            re.I,
        ),
    ),
    (
        "FinTech",
        re.compile(r"\bfintech\b|финтех|биржев|трейдинг|банкинг|финансов\w+\s+технолог", re.I),
    ),
    (
        "LegalTech",
        re.compile(r"\blegaltech\b|лигалтех|правово\w*\s+хакатон|юридическ\w+\s+технолог", re.I),
    ),
    (
        "BioTech",
        re.compile(r"\bbiotech\b|биотех|биоинформатик|медицинск\w+\s+ии|геномик", re.I),
    ),
    (
        "VR/AR",
        re.compile(r"\b(?:vr|ar|xr)\b|виртуальн\w+\s+реальност|дополненн\w+\s+реальност", re.I),
    ),
    (
        "Mobile",
        re.compile(r"\b(?:ios|android|flutter)\b|мобильн\w+\s+приложен", re.I),
    ),
    (
        "Data/BI",
        re.compile(r"\bbi\b|визуальн\w+\s+аналитик|luxms|дашборд", re.I),
    ),
    (
        "SRE/Dev/Code",
        re.compile(
            r"\b(?:backend|frontend|fullstack|sre|devops|продакшен|разработк\w+\s+по|"
            r"программист|risc-v|микропроцессор|open\s*api|инженер\w*\s+задач)\b",
            re.I,
        ),
    ),
    (
        "Algorithms/CP",
        re.compile(r"спортивн\w+\s+программирован|олимпиадн\w+\s+программирован", re.I),
    ),
)

LANGUAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python", re.compile(r"\bpython\b", re.I)),
    ("C++", re.compile(r"(?:^|[\s(,.:;/])c\+\+(?=$|[\s),.:;!?/])", re.I)),
    ("Java", re.compile(r"\bjava\b(?!script)", re.I)),
    ("JavaScript", re.compile(r"\bjavascript\b|\bjs\b", re.I)),
    ("TypeScript", re.compile(r"\btypescript\b", re.I)),
    ("Go", re.compile(r"\bgolang\b|\bgo\s+(?:разработ|backend|сервис)", re.I)),
    ("Rust", re.compile(r"\brust\b", re.I)),
    ("C#", re.compile(r"(?:^|[\s(,.:;/])c#(?=$|[\s),.:;!?/])", re.I)),
    ("Kotlin", re.compile(r"\bkotlin\b", re.I)),
    ("SQL", re.compile(r"\bsql\b", re.I)),
)

# ---------------------------------------------------------------------------
# Organizer brands (NEVER match news/aggregator host like news.google.com!)
# ---------------------------------------------------------------------------
AGGREGATOR_OR_NEWS_HOSTS: frozenset[str] = (
    AGGREGATOR_DOMAINS
    | TOP_MEDIA_DOMAINS
    | frozenset({"news.google.com", "t.me", "xn--80aa3anexr8c.xn--p1acf", "vk.com", "dzen.ru", "yandex.ru"})
)

BRAND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Яндекс", re.compile(r"\b(?:yandex|яндекс)\b", re.I)),
    ("Сбер", re.compile(r"\b(?:sber|сбер|sbercode|gigachat)\b", re.I)),
    ("VK", re.compile(r"\b(?:vk|вк|вконтакте)\b", re.I)),
    ("Т-Банк", re.compile(r"\b(?:tbank|т-банк|t-bank|т-инвестиц|тинькофф)\b", re.I)),
    ("ВТБ", re.compile(r"\b(?:vtb|втб)\b", re.I)),
    ("МТС", re.compile(r"\b(?:mts|мтс|мгтс)\b", re.I)),
    ("Авито", re.compile(r"\b(?:avito|авито|avitotech|авитотех)\b", re.I)),
    ("Ozon", re.compile(r"\b(?:ozon|озон|робозон)\b", re.I)),
    ("Т1", re.compile(r"\b(?:t1|т1)\b", re.I)),
    ("Росатом", re.compile(r"\b(?:rosatom|росатом)\b", re.I)),
    ("Касперский", re.compile(r"\b(?:kaspersky|касперск[а-я]*)\b", re.I)),
    ("МегаФон", re.compile(r"\b(?:megafon|мегафон)\b", re.I)),
    ("YADRO", re.compile(r"\b(?:yadro|ядро)\b", re.I)),
    ("ЮKassa", re.compile(r"\b(?:yookassa|юkassa|юкасс[а-я]*)\b", re.I)),
    ("Google", re.compile(r"\bgoogle\b", re.I)),
    ("Иннополис", re.compile(r"\bиннополис[а-я]*\b", re.I)),
    ("Сколково", re.compile(r"\b(?:сколково|sk\s+fintech)\b", re.I)),
    ("Альфа-Банк", re.compile(r"\b(?:альфа-?банк|альфа-?лаб|alfabank)\b", re.I)),
    ("Почтатех", re.compile(r"\bпочтатех[а-я]*\b", re.I)),
    ("Норникель", re.compile(r"\bнорникел[а-я]*\b", re.I)),
    ("Контур", re.compile(r"\bконтур[а-я]*\b", re.I)),
    ("Lenta Tech", re.compile(r"\blenta\s*tech\b", re.I)),
    ("Газпром", re.compile(r"\bгазпром[а-я]*\b", re.I)),
    ("Ростелеком", re.compile(r"\bростелеком[а-я]*\b", re.I)),
    ("Россети", re.compile(r"\bроссет[а-я]*\b", re.I)),
    ("Softline", re.compile(r"\bsoftline\b", re.I)),
    ("IT_ONE", re.compile(r"\bit_one\b", re.I)),
    ("DatsTeam", re.compile(r"\bdatsteam\b", re.I)),
    ("ПСБ", re.compile(r"\bпсб\b", re.I)),
    ("Codenrock", re.compile(r"\bcodenrock\b", re.I)),
)


def extract_cities(text: str) -> list[str]:
    if not text:
        return []
    found: list[str] = []
    for pat, canon in _CITY_PATTERNS:
        if pat.search(text):
            found.append(canon)
    return list(dict.fromkeys(found))


def extract_format(text: str, format_hint: str | None = None) -> str:
    """Extract competition format (online/offline/hybrid/unknown) without substring traps."""
    cleaned = FORMAT_STRIP_RE.sub(" ", text or "")
    has_hybrid = bool(HYBRID_RE.search(cleaned))
    has_online = bool(ONLINE_RE.search(cleaned))
    has_offline = bool(OFFLINE_RE.search(cleaned) or VENUE_ADDR_RE.search(cleaned) or CITY_IN_EVENT_RE.search(cleaned))

    if format_hint == "hybrid":
        return "hybrid"
    if has_hybrid or (has_online and has_offline):
        return "hybrid"
    if format_hint in ("online", "offline"):
        if format_hint == "online" and has_offline and not has_online:
            return "hybrid"
        if format_hint == "offline" and has_online and not has_offline:
            return "hybrid"
        return format_hint
    if has_online:
        return "online"
    if has_offline:
        return "offline"
    return "unknown"


def extract_eligibility(text: str) -> dict[str, Any]:
    """Classify audience eligibility & restrictions for university students / adult devs."""
    t = text or ""
    reasons: list[str] = []
    is_inclusive = bool(UNI_INCLUSIVE_RE.search(t))

    if TEACHERS_ONLY_RE.search(t):
        reasons.append("teachers_only")

    if SCHOOL_EXCLUSIVE_FORCE_RE.search(t):
        reasons.append("school_or_minor_only")
    elif SCHOOL_OR_MINOR_RE.search(t) and not is_inclusive:
        reasons.append("school_or_minor_only")

    if UNI_SCOPED_RE.search(t):
        reasons.append("uni_scoped")

    if REGIONAL_ONLY_RE.search(t):
        # Verify admission context (avoid false positive on general geographic mentions)
        m = REGIONAL_ONLY_RE.search(t)
        if m:
            win = t[max(0, m.start() - 50) : min(len(t), m.end() + 50)]
            if re.search(r"приглаш|участ|только|для\s+|отбор|допуска|регистрац|соревнован", win, re.I):
                reasons.append("regional_only")

    # Age extraction
    age_min = None
    age_max = None
    m_age = re.search(r"(?:от\s+)?(1\d|2\d)\s*(?:до|-)\s*(\d{2})\s*лет", t, re.I)
    if m_age:
        a, b = int(m_age.group(1)), int(m_age.group(2))
        if 6 <= a <= b <= 65:
            age_min, age_max = a, b
    else:
        m_plus = re.search(r"(?:от|старше)\s*(1[4-9]|2\d)\s*лет|\b(1[4-9]|2\d)\+", t, re.I)
        if m_plus:
            age_min = int(m_plus.group(1) or m_plus.group(2))

    # Determine primary audience label
    if "teachers_only" in reasons:
        audience = "teachers_only"
    elif "school_or_minor_only" in reasons:
        audience = "school_only"
    elif "uni_scoped" in reasons:
        audience = "uni_scoped"
    elif "regional_only" in reasons:
        audience = "regional_only"
    elif is_inclusive and SCHOOL_OR_MINOR_RE.search(t):
        audience = "school_and_students"
    elif re.search(r"опытных\s+разработчик|middle/senior", t, re.I):
        audience = "professionals"
    elif re.search(r"студент", t, re.I):
        audience = "students"
    else:
        audience = "open"

    return {
        "audience": audience,
        "age_min": age_min,
        "age_max": age_max,
        "restricted_for_uni_students": bool(reasons),
        "restriction_reasons": reasons,
    }


def extract_team_and_duration(text: str) -> dict[str, Any]:
    t = text or ""
    team_min = None
    team_max = None
    solo_allowed = None

    m = re.search(r"(?:от\s*)?(\d)\s*(?:до|-)\s*(\d)\s*(?:человек|участник)", t, re.I)
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        if 1 <= a <= b <= 10:
            team_min, team_max = a, b
            if a == 1:
                solo_allowed = True
    else:
        m2 = re.search(r"до\s*(\d)\s*(?:человек|участник)", t, re.I)
        if m2:
            b = int(m2.group(1))
            if 1 <= b <= 10:
                team_max = b

    if re.search(r"индивидуальн\w*\s+участи|соло|одиночн\w+\s+участ|или\s+соло", t, re.I):
        solo_allowed = True
        if team_min is None:
            team_min = 1

    duration_hours = None
    m_h = re.search(r"(?<!\d)(\d{1,2})\s*-?\s*час", t, re.I)
    if m_h:
        h = int(m_h.group(1))
        if 3 <= h <= 168:
            duration_hours = h
    else:
        m_d = re.search(r"(?<!\d)(\d{1,2})\s*(?:дн(?:я|ей)|сут)", t, re.I)
        if m_d:
            d = int(m_d.group(1))
            if 1 <= d <= 14:
                duration_hours = d * 24

    return {
        "team_min": team_min,
        "team_max": team_max,
        "solo_allowed": solo_allowed,
        "duration_hours": duration_hours,
    }


def extract_stack_and_organizers(text: str, url: str = "") -> dict[str, Any]:
    t = text or ""
    host = (urlsplit(url).hostname or "").lower().removeprefix("www.")

    stack_tags: list[str] = []
    for label, pat in STACK_CLUSTERS:
        if pat.search(t):
            stack_tags.append(label)

    languages: list[str] = []
    for lang, pat in LANGUAGE_PATTERNS:
        if pat.search(t):
            languages.append(lang)

    # Match organizer brands on text ALWAYS, and on host ONLY if host is NOT an aggregator/news site!
    can_match_host = bool(host) and not any(
        host == d or host.endswith("." + d) for d in AGGREGATOR_OR_NEWS_HOSTS
    )
    organizer_brands: list[str] = []
    for brand, pat in BRAND_PATTERNS:
        if pat.search(t) or (can_match_host and pat.search(host)):
            organizer_brands.append(brand)

    is_uni_host = bool(host) and any(
        host == d or host.endswith("." + d) or (d.startswith(".") and host.endswith(d))
        for d in UNI_DOMAINS
    )
    is_uni_text = bool(
        re.search(
            r"студенческ|межвузовск|университет|институт|мисис|мфти|физтех|вшэ|итмо|бауман|"
            r"мгту|мифи|мирэа|миэт|тусур|тгу|тпу|юфу|кфу|урфу|нгу|двфу|лэти|спбгу|спбпу|мгу|маи",
            t,
            re.I,
        )
    )
    is_university_event = bool(is_uni_host or is_uni_text)

    return {
        "stack_tags": list(dict.fromkeys(stack_tags)),
        "languages": list(dict.fromkeys(languages)),
        "organizer_brands": list(dict.fromkeys(organizer_brands)),
        "is_university_event": is_university_event,
    }
