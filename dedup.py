"""Canonical Entity Resolution Graph, Deduplication, and Multi-Source Hype Engine (R08 EventCluster v2).

Implements the 4-layer production specification from R08:
  - Layer 0: URL canonicalization, homoglyph/publisher cleanup, Gate 0 container guard,
             corpus boilerplate link filtering, syntactic quote & structural proper-brand extraction,
             cross-lingual phonetic slug skeleton, and anti-inflation publisher family folding.
  - Layer 1: Multi-Key Blocking (~98.5% pair pruning), 6 orthogonal similarity signals
             (S_url, S_graph, S_title, S_entity, S_slug, S_meta), and 4 hard vetoes.
  - Layer 2: Constraint-Consistent Two-Tier Clustering (Tier-A Must-Link + Tier-B >=50% Cohesion
             with All-Pairs Veto Consistency — zero giant-component collapse).
  - Layer 3: EventCluster.fuse() with canonical URL/title/deadline/prize/links selection,
             has_conflict_ended detection, and cross-status zombie reconciliation.
  - Layer 4: Independent sources (N_indep), effective weight (N_eff), channel diversity (D),
             credibility_score (0..100), and multisource_hype_score (0..100).
"""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import unquote, urlsplit

from extractor.normalize import (
    norm_whitespace,
    normalize_typography,
    repair_homoglyphs,
    strip_boilerplate,
    to_nlp_text,
)
from url_canon import (
    AGGREGATOR_DOMAINS,
    canonicalize_url,
    classify_source,
    clean_display_url,
    etld_plus_one,
    extract_gnews_publisher,
    is_container_item,
    unwrap_redirect,
)

try:
    from rapidfuzz import fuzz as _rf_fuzz
    HAS_RAPIDFUZZ = True
except ImportError:
    _rf_fuzz = None
    HAS_RAPIDFUZZ = False

try:
    import snowballstemmer as _sb
    _RU_STEM = _sb.stemmer("russian")
    _EN_STEM = _sb.stemmer("english")
    HAS_SNOWBALL = True
except Exception:
    _RU_STEM = None
    _EN_STEM = None
    HAS_SNOWBALL = False

# ---------------------------------------------------------------------------
# Normalization, Stopwords, Aliases, and Guards (R08 §2.1 & §2.2)
# ---------------------------------------------------------------------------
STOPWORDS: frozenset[str] = frozenset({
    # Russian function & generic event words
    "и", "в", "во", "на", "с", "со", "по", "к", "ко", "от", "до", "из", "у", "о", "об", "за", "для",
    "при", "про", "над", "под", "без", "через", "как", "что", "это", "все", "всё", "или", "но", "а",
    "не", "ни", "же", "ли", "бы", "их", "его", "ее", "её", "мы", "вы", "они", "наш", "ваш", "свой",
    "хакатон", "хакатона", "хакатоне", "хакатонов", "хакатоны", "хакатону", "хакатоном",
    "конкурс", "конкурса", "конкурсе", "соревнование", "соревнования", "соревнований", "соревнованиях",
    "чемпионат", "чемпионата", "чемпионате", "турнир", "марафон", "идеятон", "геймтон", "геймджем",
    "кейс", "кейсов", "участник", "участников", "участники", "студент", "студентов", "студенты",
    "студенческий", "студенческого", "команда", "команды", "команд", "регистрация", "регистрации",
    "заявки", "заявок", "прием", "приём", "призовой", "призовым", "призового", "фонд", "фондом",
    "приз", "призы", "призов", "руб", "рублей", "рубля", "млн", "тыс", "тысяч", "россия", "россии",
    "всероссийский", "всероссийского", "международный", "международного", "межрегиональный",
    "межвузовский", "региональный", "открытый", "открыта", "открыли", "открывает", "открыл",
    "онлайн", "офлайн", "оффлайн", "очный", "гибридный", "формат", "формате", "приглашаем",
    "приглашают", "приглашаются", "принять", "участие", "прими", "участвуйте", "стартовал",
    "стартует", "пройдет", "пройдёт", "прошел", "прошёл", "состоялся", "состоится", "завершился",
    "завершено", "финал", "финале", "место", "года", "год", "году", "победители", "победителей",
    "призеры", "призёры", "итоги", "новости", "новость", "анонс", "мероприятие", "мероприятия",
    "запускает", "запускают", "проведет", "проведёт", "организатор", "окончание", "информация",
    "января", "февраля", "марта", "апреля", "мая", "июня", "июля", "августа", "сентября",
    "октября", "ноября", "декабря", "день", "дней", "часов", "решений", "решения", "проектов",
    "задач", "задачи", "разработка", "разработке", "разработчиков", "созданию", "создание",
    "технологий", "технологический", "цифровой", "цифровых", "области", "сфере", "базе",
    "первый", "второй", "третий", "новый", "главный", "лучший", "лучших", "крупнейший",
    "институт", "университет", "университета", "факультет", "центр", "пресс", "служба",
    # English generic words
    "the", "and", "for", "with", "from", "that", "this", "into", "your", "our", "all", "are", "was",
    "hackathon", "challenge", "competition", "contest", "cup", "event", "events", "online", "offline",
    "register", "registration", "students", "team", "teams", "prize", "prizes", "open", "starts",
    "started", "ended", "news", "blog", "post", "page", "index", "html", "php", "http", "https", "www",
})

# Organizer/university tokens that alone must NOT trigger pure lexical merges
ORG_ONLY_TOKENS: frozenset[str] = frozenset({
    "сбер", "sber", "vk", "вк", "яндекс", "yandex", "втб", "vtb", "мтс", "mts", "мгтс", "mgts",
    "тбанк", "tbank", "авито", "avito", "озон", "ozon", "т1", "t1", "росатом", "rosatom",
    "газпром", "gazprom", "ростелеком", "россети", "софтлайн", "softline", "альфа", "alfa",
    "иннополис", "innopolis", "сколково", "skolkovo", "почтатех", "pochtatech", "норникель", "nornickel",
    "юкасса", "yookassa", "лента", "lenta", "мгимо", "mgimo", "вшэ", "hse", "спбгу", "spbu",
    "спбпу", "spbstu", "политех", "мгу", "msu", "вмк", "мифи", "mephi", "мфти", "mipt", "физтех",
    "итмо", "itmo", "юфу", "sfedu", "кфу", "kpfu", "тгу", "tsu", "тпу", "tpu", "тусур", "tusur",
    "нгу", "nsu", "двфу", "dvfu", "мирэа", "mirea", "лэти", "etu", "маи", "mai", "маёвцы",
    "университет", "вуз", "education", "tech", "ai", "ml", "it", "ии", "data", "science",
})

# Cross-lingual RU <-> EN canonical token aliases
TOKEN_ALIASES: dict[str, str] = {
    "ии": "ai", "искусственного": "ai", "искусственный": "ai", "интеллекта": "ai", "интеллекту": "ai",
    "нейросети": "ai", "нейросетями": "ai", "нейросеть": "ai",
    "агентов": "agent", "агенты": "agent", "агента": "agent", "агент": "agent", "agents": "agent",
    "почтатех": "pochtatech", "почтатеха": "pochtatech",
    "иннополис": "innopolis", "иннополиса": "innopolis", "иннополисе": "innopolis",
    "авито": "avito", "авитотех": "avito", "avitotech": "avito",
    "сбер": "sber", "сбера": "sber", "сбербанк": "sber",
    "вк": "vk", "вконтакте": "vk",
    "яндекс": "yandex", "яндекса": "yandex",
    "т-банк": "tbank", "т-банка": "tbank", "t-bank": "tbank",
    "втб": "vtb", "озон": "ozon", "мгтс": "mgts", "мгимо": "mgimo",
    "норникель": "nornickel", "норникеля": "nornickel",
    "юkassa": "yookassa", "юкасса": "yookassa", "юкассы": "yookassa",
    "лента": "lenta", "газпром": "gazprom", "софтлайн": "softline",
    "сколково": "skolkovo", "росатом": "rosatom", "росатома": "rosatom",
    "вшэ": "hse", "спбгу": "spbu", "спбпу": "spbstu", "политех": "spbstu", "политеха": "spbstu",
    "мгу": "msu", "мифи": "mephi", "мфти": "mipt", "физтех": "mipt", "итмо": "itmo",
    "юфу": "sfedu", "кфу": "kpfu", "тгу": "tsu", "тпу": "tpu", "тусур": "tusur", "тусура": "tusur",
    "нгу": "nsu", "двфу": "dvfu", "мирэа": "mirea", "лэти": "etu", "лэтишники": "etu", "маи": "mai",
    "уфе": "ufa", "уфа": "ufa", "новосибирске": "novosibirsk", "новосибирск": "novosibirsk",
    "екатеринбурге": "ekaterinburg", "екатеринбург": "ekaterinburg",
    "самаре": "samara", "самара": "samara", "москве": "moscow", "москва": "moscow",
    "кибер": "cyber", "моспром": "mosprom", "кузбасса": "kuzbass", "кузбасс": "kuzbass",
    "полимерный": "polymer", "полимеров": "polymer",
}

# Common English words that must NEVER trigger proper-brand matches (even capitalized)
COMMON_EN_WORDS: frozenset[str] = frozenset({
    "business", "assets", "garden", "spring", "summer", "winter", "autumn", "future", "world",
    "global", "market", "change", "master", "leader", "energy", "health", "school", "campus",
    "studio", "agency", "design", "visual", "modern", "public", "social", "people", "person",
    "format", "coding", "python", "server", "client", "search", "engine", "neural", "models",
    "agents", "prompt", "create", "build", "launch", "winner", "result", "report", "detail",
    "member", "second", "third", "first", "fourth", "final", "round", "stage", "track", "award",
    "prize", "grant", "event", "forum", "meetup", "summit", "arena", "arena", "league", "quest",
    "smart", "green", "space", "cloud", "cyber", "super", "hyper", "ultra", "multi", "micro",
    "macro", "inter", "trans", "cross", "open", "free", "live", "real", "true", "best", "next",
    "russian", "moscow", "kazan", "samara", "tomsk", "siberia", "ural", "volga", "baltic",
    "arctic", "pacific", "central", "north", "south", "east", "west", "state", "national",
    "federal", "regional", "student", "science", "research", "mining", "evidence", "engineering",
    "programming", "development", "artificial", "intelligence", "technology", "innovation",
    "solution", "solutions", "analytics", "security", "management", "education", "university",
    "institute", "academy", "department", "faculty", "laboratory", "foundation", "company",
    "corporation", "enterprise", "industrial", "commercial", "financial", "banking", "retail",
    "telecom", "logistics", "medicine", "healthcare", "culture", "creative", "generation",
    "life", "work", "time", "year", "month", "week", "today", "tomorrow", "friday", "saturday",
    "sunday", "monday", "tuesday", "wednesday", "thursday", "register", "registration", "deadline",
    "submit", "apply", "participate", "participants", "organizers", "partners", "sponsors",
    "english", "welcome", "about", "contact", "privacy", "terms", "policy", "copyright", "login",
    "share", "video", "photo", "image", "files", "download", "upload", "print", "email", "index",
    "tender", "hackers", "coders", "makers", "builders", "creators",
    "sberdevices", "tilda", "static", "storage", "yandexcloud", "googleusercontent", "wpcontent",
    "organizer", "location", "dates", "status", "moment", "attention", "required",
    "performing", "verification", "malicious", "website", "cloudflare",
    "devpost", "kaggle", "ctftime", "zindi", "codenrock", "hacklist", "leaderid",
    "timepad", "dorahacks", "unstop", "taikai", "allcups", "networkly",
    "application", "applications", "applicant", "applicants", "submission", "submissions",
    "eligibility", "details", "duration", "benefits", "credit", "credits", "finalist", "finalists",
    "judge", "judges", "judging", "developer", "developers", "engineer", "engineers",
    "organiser", "organisers", "ticket", "tickets", "highlights", "introduction", "overview",
    "important", "conduct", "access", "existing", "announcement", "announcements",
    "beginner", "beginners", "connect", "building", "inspired", "history", "schedule",
    "mentor", "mentors", "prizes", "rules", "timeline", "criteria", "challenge", "challenges",
    "speaker", "speakers", "workshops", "networking", "community", "resources", "support",
    "discord", "facebook", "instagram", "linkedin", "twitter", "telegram",
    "canada", "london", "ontario", "india", "bengaluru", "bangalore", "europe", "america",
})

# Generic tech/brand words that must NEVER act as solo Proper-Brand event anchors
GENERIC_BRAND_STOP: frozenset[str] = (
    STOPWORDS
    | ORG_ONLY_TOKENS
    | COMMON_EN_WORDS
    | frozenset({
        "python", "java", "javascript", "typescript", "golang", "rust", "docker", "kubernetes",
        "linux", "github", "gitlab", "telegram", "youtube", "google", "openai", "chatgpt",
        "gigachat", "yandexgpt", "fintech", "legaltech", "biotech", "edtech", "gamedev",
        "frontend", "backend", "fullstack", "devops", "cloud", "digital", "smart", "future",
        "global", "russia", "russian", "moscow", "online", "offline", "hybrid", "mobile",
        "platform", "system", "analytics", "science", "machine", "learning", "deep", "neural",
        "vision", "security", "cyber", "agent", "agents", "agentic", "prompt", "coding",
        "vibe", "code", "hack", "case", "champ", "track", "tracks", "final", "grand",
        "summer", "winter", "spring", "autumn", "open", "start", "junior", "senior", "middle",
        "hardware", "software", "solution", "solutions", "project", "projects", "startup",
        "university", "school", "academy", "center", "centre", "media", "press", "portal",
        "report", "review", "content", "daily", "times", "world", "group", "studio", "team",
        "teams", "skill", "skills", "career", "award", "awards", "prize", "grant", "grants",
        "forum", "meetup", "webinar", "summit", "festival", "conference", "session", "workshop",
        "november", "december", "october", "september", "august", "january", "february", "march",
        "april", "june", "july", "monday", "tuesday", "wednesday", "thursday", "friday",
        "saturday", "sunday", "mailto", "print", "share", "search", "login", "admin", "about",
        "пао", "ооо", "зао", "оао", "ано", "фгбоу", "фгаоу", "гк", "фсп", "ноц", "сби", "егэ",
        "спо", "вуз", "мск", "рф", "снг", "ран", "со", "иб", "ит", "би", "бви", "аси", "ринх",
        "сгугит", "тоипкро", "юургу", "петргу", "ннгу", "сфу", "вгувт", "имит",
        "нияу", "ифтис", "итиабд", "иктиб", "фкн", "скиб", "итмо", "мифи", "мфти", "вшэ",
        "спбгу", "спбпу", "мгу", "маи", "тусур", "двфу", "юфу", "кфу", "тгу", "тпу", "нгу",
        "мирэа", "мгту", "мтуси", "мисис", "урфу", "рггу", "рут", "ранхигс", "финунивер",
    })
)

# Institutional prefixes & publisher suffixes to strip from titles (R08 §2.1B)
TITLE_PREFIX_RE = re.compile(
    r"^(?:"
    r"южный\s+федеральный\s+университет\s*\|\s*пресс-?центр\s*:?\s*|"
    r"имит\s*:\s*|"
    r"новости\s*[-–—|:]\s*(?:факультет[а-я\s]*[-–—|:]\s*)?|"
    r"служба\s+новостей\s*\|\s*|"
    r"пресс-?центр\s*[:|-]\s*"
    r")",
    re.I,
)

TITLE_SUFFIX_RE = re.compile(
    r"(?:"
    r"\s*\|\s*медиа\s+портал\s*-.*$|"
    r"\s*-\s*hse\s+daily$|"
    r"\s*-\s*высшая\s+школа\s+экономики$|"
    r"\s*-\s*лента\s+новостей.*$|"
    r"\s*-\s*content-review\.com$|"
    r"\s*-\s*мероприятия\s+спбгу$|"
    r"\.\s*окончание\s+регистрации$|"
    r"\s*[-–—]\s*макет\s+страницы,\s*версия\s*\d+$"
    r")",
    re.I,
)

GENERIC_TITLE_RE = re.compile(
    r"^(?:"
    r"о\s+хакатоне\s*:?|"
    r"служба\s+новостей.*|"
    r"send\s+by\s+email|"
    r"чановские\s+вести|"
    r"новости\s*-.*|"
    r"it\s+events|"
    r"telegram\s+widget|"
    r"just\s+a\s+moment\.{0,3}|"
    r"attention\s+required!?.*|"
    r"checking\s+your\s+browser.*|"
    r"performing\s+security\s+verification.*|"
    r"access\s+denied|"
    r"ddos-guard|"
    r"403\s+forbidden|"
    r"\|?\s*connect\s+with\s+us|"
    r"пост|"
    r"мероприятия|"
    r".*\.pdf"
    r")$",
    re.I,
)

WAF_BOILERPLATE_RE = re.compile(
    r"(?:#\s*\S+\s+)?(?:##\s*)?performing\s+security\s+verification[\s\S]{0,400}?"
    r"(?:malicious\s+bots\.?|ray\s+id[:\s]+[a-f0-9]+|cloudflare)",
    re.I,
)

# Syntactic quoted-event guards (R08 §2.2 S_entity)
ORG_QUOTE_PREFIX_RE = re.compile(
    r"(?:пао|ооо|ао|зао|оао|гк|фонд[аеу]?|компан\w+|центр(?:а|ов|е)?|программ[аые]|"
    r"команд[аые]|национальн\w+\s+проект\w*|проект[ае]?|в\s+пермской|банк[ае]?|"
    r"университет[ае]?|кафедр[аые]|институт[ае]?|платформ[аые]|акселератор[ае]?|"
    r"агентств[аое]|федерац\w+|ассоциац\w+|холдинг[ае]?|корпорац\w+|виду\s+спорта|дисциплин[ае])\s*$",
    re.I,
)

QUOTE_STOP_NAMES: frozenset[str] = frozenset({
    "сколково", "газпром", "газпром нефть", "it-куб", "ит-куб", "школа 21", "лайт-инвест",
    "вб тех", "россети", "сириус", "росатом", "сбер", "вк", "яндекс", "приоритет-2030",
    "приоритет 2030", "спортивное программирование", "информационная безопасность",
    "искусственный интеллект", "машинное обучение", "цифровая экономика", "kaggle",
    "программирование систем информационной безопасности",
})

EVENT_ANCHOR_RE = re.compile(
    r"хакатон|чемпионат|конкурс|геймтон|геймджем|марафон|challenge|\bcup\b|идеятон|кейс|соревнован|турнир|олимпиад|арен[аы]",
    re.I,
)

# Edition / Sub-brand / Year extraction for Hard Veto #1
NEWS_PATH_SEGS: frozenset[str] = frozenset({
    "rss", "press-center", "kak-v-sbere", "news", "blog", "events", "tpost",
    "node", "society", "other", "anonse", "post", "media", "articles", "doc",
    "itevents", "contests", "s", "en", "ru", "print", "archives", "listnews",
})

SUB_BRAND_RE = re.compile(
    r"\b(hardware|drone|school|школьн\w+|junior|kids|summer|winter|spring|autumn|осенн\w+|весенн\w+|зимн\w+|летн\w+)\b",
    re.I,
)
SUB_BRAND_CANON: dict[str, str] = {
    "hardware": "hardware", "drone": "drone", "school": "school", "junior": "junior", "kids": "school",
    "summer": "summer", "winter": "winter", "spring": "spring", "autumn": "autumn",
}

ROMAN_VAL: dict[str, int] = {
    "ii": 2, "iii": 3, "iv": 4, "v": 5, "vi": 6, "vii": 7, "viii": 8, "ix": 9, "x": 10, "xi": 11, "xii": 12,
}
RU_ORD_EDITION: dict[str, int] = {
    "первый": 1, "первого": 1, "второй": 2, "второго": 2, "третий": 3, "третьего": 3,
    "четвертый": 4, "четвёртый": 4, "пятый": 5, "шестой": 6, "седьмой": 7, "восьмой": 8,
    "девятый": 9, "десятый": 10,
}

# Phonetic Cyrillic -> Latin map for cross-lingual URL slug / title matching
_TRANSLIT_MAP: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "z",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
    "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "h", "ц": "c",
    "ч": "ch", "ш": "sh", "щ": "sh", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "u", "я": "a",
}

POST_EVENT_TITLE_RE = re.compile(
    r"завершил(?:ся|ась|ись)|стал[аио]?\s+(?:приз[её]р|победител)|объединил|подвели\s+итоги|"
    r"итоги\s+|названы\s+победители|принял[аи]?\s+участие|выступили\s+на",
    re.I,
)

ASSET_EXT_RE = re.compile(
    r"\.(?:jpg|jpeg|png|gif|webp|svg|ico|css|js|mp4|mp3|avi|woff2?|ttf)(?:\?|$)", re.I
)

RAW_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>()\[\]\"']+")
HACKLIST_SCHOOL_TAG_RE = re.compile(
    r"\[(?:для\s+школьников|школьникам)\]\(https?://(?:www\.)?hacklist(?:\.ru/events/tags/shkolniki[^)]*\)|(?:\.ru)?[^\s)]*)",
    re.I,
)


# ---------------------------------------------------------------------------
# String Similarity & Tokenization Utilities
# ---------------------------------------------------------------------------
@functools.lru_cache(maxsize=16384)
def _stem_token(tok: str) -> str:
    t = TOKEN_ALIASES.get(tok, tok)
    if len(t) <= 3:
        return t
    if HAS_SNOWBALL:
        if "а" <= t[0] <= "я" or t[0] == "ё":
            st = _RU_STEM.stemWord(t)
            return st if len(st) >= 3 else t
        if "a" <= t[0] <= "z":
            st = _EN_STEM.stemWord(t)
            return st if len(st) >= 3 else t
    return t


def _phonetic_skeleton(s: str) -> str:
    low = (s or "").lower()
    out = "".join(_TRANSLIT_MAP.get(ch, ch) for ch in low)
    out = out.replace("kh", "h").replace("ts", "c").replace("zh", "z").replace("shch", "sh")
    out = re.sub(r"(?:iy|ij|yy|yi)", "y", out)
    out = re.sub(r"ye|yo", "e", out)
    out = re.sub(r"[^a-z0-9]+", " ", out).strip()
    return out


def _token_set_ratio(tokens_a: set[str], tokens_b: set[str]) -> float:
    """RapidFuzz token_set_ratio normalized to [0, 1] with exact stdlib SequenceMatcher fallback."""
    if not tokens_a or not tokens_b:
        return 0.0
    sa = " ".join(sorted(tokens_a))
    sb = " ".join(sorted(tokens_b))
    if HAS_RAPIDFUZZ:
        return float(_rf_fuzz.token_set_ratio(sa, sb)) / 100.0
    inter = sorted(tokens_a & tokens_b)
    diff_a = sorted(tokens_a - tokens_b)
    diff_b = sorted(tokens_b - tokens_a)
    t0 = " ".join(inter)
    t1 = (t0 + " " + " ".join(diff_a)).strip()
    t2 = (t0 + " " + " ".join(diff_b)).strip()
    scores = [
        SequenceMatcher(None, t0, t1).ratio() if t0 else 0.0,
        SequenceMatcher(None, t0, t2).ratio() if t0 else 0.0,
        SequenceMatcher(None, t1, t2).ratio(),
    ]
    return max(scores)


def _char3_shingles(text: str) -> set[str]:
    clean = re.sub(r"[^a-zа-яё0-9]+", "", (text or "").lower())
    if len(clean) < 3:
        return {clean} if clean else set()
    return {clean[i : i + 3] for i in range(len(clean) - 2)}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _weighted_jaccard(a: set[str], b: set[str], idf: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    inter = a & b
    if not inter:
        return 0.0
    num = sum(idf.get(t, 1.0) for t in inter)
    den = sum(idf.get(t, 1.0) for t in (a | b))
    return num / max(1e-9, den)


def _weighted_overlap(a: set[str], b: set[str], idf: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    inter = a & b
    if not inter:
        return 0.0
    num = sum(idf.get(t, 1.0) for t in inter)
    den = min(sum(idf.get(t, 1.0) for t in a), sum(idf.get(t, 1.0) for t in b))
    return num / max(1e-9, den)


def _brand_match(b1: str, b2: str) -> bool:
    if b1 == b2:
        return True
    if len(b1) >= 7 and len(b2) >= 7 and abs(len(b1) - len(b2)) <= 2:
        if SequenceMatcher(None, b1, b2).ratio() >= 0.85:
            return True
    return False


# ---------------------------------------------------------------------------
# Layer 0 Node Extraction
# ---------------------------------------------------------------------------
@dataclass
class _Node:
    idx: int
    raw: dict[str, Any]
    url: str
    canon_key: str
    display_url: str
    host: str
    etld1: str
    path: str
    leaf_slug: str
    path1_key: str | None
    is_pdf: bool
    is_gnews: bool
    is_container: bool
    source_family: str
    channel_type: str
    trust_tier: int
    source_weight: float
    inferred_publisher: str | None
    clean_title: str
    clean_excerpt: str
    is_generic_title: bool
    title_tokens: set[str]
    title_non_org: set[str]
    full_tokens: set[str]
    org_tokens: set[str]
    char3: set[str]
    quoted_events: set[str]
    title_quoted_events: set[str]
    proper_brands: set[str]
    title_proper_brands: set[str]
    slug_tokens: set[str]
    reg_keys: set[str]
    outbound_keys: set[str]
    years: set[int]
    editions: set[str]
    sub_brands: set[str]
    deadline_date: dt.date | None
    deadline_is_rollover: bool
    published_date: dt.date | None
    prize_rub: int | None
    state: str
    has_poisoned_school_tag: bool


def _clean_title_for_matching(title: str, is_gnews: bool) -> tuple[str, str | None]:
    t = repair_homoglyphs(normalize_typography(title or "")).strip()
    pub = None
    if is_gnews:
        t, pub = extract_gnews_publisher(t)
    t = TITLE_PREFIX_RE.sub("", t).strip()
    t = TITLE_SUFFIX_RE.sub("", t).strip()
    t = norm_whitespace(t)
    return t, pub


def _extract_tokens(text: str) -> tuple[set[str], set[str], set[str]]:
    """Return (sig_tokens, non_org_tokens, org_tokens)."""
    sig: set[str] = set()
    non_org: set[str] = set()
    orgs: set[str] = set()
    for raw_w in re.findall(r"[A-Za-zА-Яа-яЁё0-9]+", (text or "").lower()):
        if raw_w.isdigit() or len(raw_w) <= 1:
            continue
        aliased = TOKEN_ALIASES.get(raw_w, raw_w)
        if aliased in STOPWORDS or raw_w in STOPWORDS:
            continue
        st = _stem_token(aliased)
        if st in STOPWORDS:
            continue
        sig.add(st)
        if raw_w in ORG_ONLY_TOKENS or aliased in ORG_ONLY_TOKENS or st in ORG_ONLY_TOKENS:
            orgs.add(aliased if aliased in ORG_ONLY_TOKENS else st)
        else:
            non_org.add(st)
    return sig, non_org, orgs


def _extract_quoted_events(title: str, excerpt: str) -> set[str]:
    """Syntactically validated quoted event names (blocks org/partner quotes like Фонд «Сколково»)."""
    out: set[str] = set()
    for is_title, txt in ((True, title), (False, excerpt)):
        if not txt:
            continue
        for m in re.finditer(r"[«\"“]([^»\"”]{3,55})[»\"”]", txt):
            inner = norm_whitespace(m.group(1)).strip(".,:;!?")
            low = inner.lower()
            if not inner or low in QUOTE_STOP_NAMES or len(low) < 3:
                continue
            pre = txt[max(0, m.start() - 32) : m.start()]
            if ORG_QUOTE_PREFIX_RE.search(pre):
                continue
            ctx = txt[max(0, m.start() - 65) : min(len(txt), m.end() + 65)]
            if is_title or EVENT_ANCHOR_RE.search(ctx):
                # Canonicalize quoted event name (drop year & trailing punctuation)
                norm_q = re.sub(r"\b20\d{2}\b", "", low)
                norm_q = re.sub(r"[^a-zа-яё0-9#]+", " ", norm_q).strip()
                if len(norm_q) >= 3 and norm_q not in QUOTE_STOP_NAMES and norm_q not in GENERIC_BRAND_STOP:
                    out.add(norm_q)
    return out


def _extract_proper_brands(title: str, excerpt: str, path: str) -> set[str]:
    """Structural proper-brand detector strictly from natural text (+ high-signal slug compounds)."""
    brands: set[str] = set()
    # Strip any raw URLs before scanning natural text so CDN/path tokens never leak into brands
    nat = RAW_URL_IN_TEXT_RE.sub(" ", f"{title} {excerpt}").strip()

    # 1. CamelCase compounds (DatsEscape, PostCode, SpbTechRun, SberCode, CyberGarden, NeuroArt)
    for m in re.finditer(r"\b([A-ZА-ЯЁ][a-zа-яё]{1,12}[A-ZА-ЯЁ][A-Za-zА-Яа-яЁё0-9]{1,14})\b", nat):
        tok = m.group(1).lower()
        if len(tok) >= 5 and tok not in GENERIC_BRAND_STOP:
            brands.add(tok)

    # 2. Latin ALLCAPS event codes (GORKYCODE, TASKILLS, PROD, ETICON, RUPLASTICA — never Russian uni acronyms!)
    for m in re.finditer(r"\b([A-Z]{4,16}(?:[-_][A-Z0-9]{2,8})?)\b", nat):
        tok = m.group(1).lower()
        if tok not in GENERIC_BRAND_STOP and not tok.isdigit():
            brands.add(tok)

    # 3. Alphanumeric / special event codes (Кибер-102, Keep-Alive, Открой#Моспром, ИИкузница)
    for m in re.finditer(r"\b([A-Za-zА-Яа-яЁё]{3,14}[#-][A-Za-zА-Яа-яЁё0-9]{2,12})\b", nat):
        tok = m.group(1).lower()
        base_parts = re.split(r"[#-]", tok)
        if any(p.isdigit() for p in base_parts) or "#" in tok or tok in ("keep-alive",):
            if not re.fullmatch(r"\d+-\d+", tok) and not re.search(
                r"^(?:ai|ии|ml|it|веб|мини|кейс|онлайн|оффлайн|промпт|приоритет|скиб|топ)-", tok
            ):
                if tok not in GENERIC_BRAND_STOP:
                    brands.add(tok)
    if re.search(r"иикузниц", nat, re.I):
        brands.add("иикузница")
    if re.search(r"открой\s*#?\s*моспром", nat, re.I):
        brands.add("открой#моспром")
    if re.search(r"уральский[- ]код", nat, re.I):
        brands.add("уральский-код")
    if re.search(r"hack\s+lab", nat, re.I):
        brands.add("hacklab")
    if re.search(r"luxms\s+bi", nat, re.I):
        brands.add("luxms")
    if re.search(r"solution\s+cup", nat, re.I):
        brands.add("solutioncup")
    if re.search(r"it_one\s+cup", nat, re.I):
        brands.add("itonecup")
    if re.search(r"avito(?:tech)?\s+ml\s+cup", nat, re.I):
        brands.add("avitomlcup")
    if re.search(r"cyber\s+garden", nat, re.I):
        brands.add("cybergarden")
    if re.search(r"postcode(?:\s+challenge)?", nat, re.I):
        brands.add("postcode")
    if re.search(r"mgimo[\s×x]+ai\s+challenge", nat, re.I):
        brands.add("mgimoaichallenge")

    # 4. Capitalized rare Latin proper nouns >= 6 chars (e.g. DatsEscape, Datsecape, Gensyn, Arcadium, Robozon)
    # Require leading uppercase letter so ordinary lowercase English prose words never become brands
    for m in re.finditer(r"(?<!\w)([A-Z][a-zA-Z0-9_]{5,22})\b", nat):
        tok = m.group(1).lower()
        if tok not in GENERIC_BRAND_STOP and not tok.isdigit():
            brands.add(tok)

    # 5. Slug-embedded known event compounds (catches spbstu news about postcode-challenge / datsescape)
    for seg in re.split(r"[^a-z0-9]+", (path or "").lower()):
        if len(seg) >= 6 and seg not in GENERIC_BRAND_STOP and not seg.isdigit():
            if seg in ("postcode", "datsescape", "datsecape", "gorkycode", "taskills", "luxms", "ruplastica", "solutioncup", "nornickel", "cybergarden", "sbercode", "robozon", "gensyn", "arcadium"):
                brands.add(seg)

    # 6. Cross-lingual Cyrillic proper event names in high-precision event/headline contexts
    # (e.g., "хакатоне Робозон", "Робозон: как Ozon Tech...", "Робозон. Итоги:")
    _cyr_stop = frozenset({
        "россия", "россии", "москва", "москвы", "москве", "петербург", "петербурга", "петербурге",
        "казань", "казани", "самара", "самары", "самаре", "томск", "томске", "пермь", "перми",
        "екатеринбург", "екатеринбурге", "новосибирск", "новосибирске", "иркутск", "иркутске",
        "вологда", "вологде", "сибирь", "сибири", "урал", "урала", "татарстан", "татарстана",
        "кузбасс", "кузбасса", "внимание", "важно", "подробнее", "регистрация", "участники",
        "программа", "формат", "условия", "результаты", "победители", "финалисты", "призы",
        "треки", "задачи", "этапы", "сроки", "даты", "место", "время", "ссылка", "контакты",
        "итоги", "новости", "анонс", "старт", "финал", "открытие", "закрытие", "награждение",
        "студенты", "студентов", "школьники", "школьников", "команды", "команд", "эксперты",
        "партнёры", "партнеры", "организаторы", "институт", "факультет", "кафедра", "университет",
        "академия", "школа", "центр", "лаборатория", "министерство", "правительство", "департамент",
        "российский", "всероссийский", "международный", "межрегиональный", "региональный",
        "студенческий", "молодёжный", "молодежный", "инженерный", "цифровой", "открытый",
        "первый", "второй", "третий", "четвёртый", "четвертый", "пятый", "новый", "главный",
        "весенний", "летний", "осенний", "зимний", "новогодний", "ежегодный", "крупнейший",
    })
    _cyr_pats = (
        r"(?:хакатон[аеу]?|геймтон[аеу]?|марафон[аеу]?|чемпионат[аеу]?|конкурс[аеу]?)\s+([А-ЯЁ][а-яё]{4,18})\b",
        r"(?:^|[.!?\n]\s*)([А-ЯЁ][а-яё]{4,18})(?=\s*(?::|\.\s*[Ии]тоги\b))",
    )
    for pat in _cyr_pats:
        for m in re.finditer(pat, nat):
            raw_tok = m.group(1).lower()
            if raw_tok in GENERIC_BRAND_STOP or raw_tok in _cyr_stop:
                continue
            aliased = TOKEN_ALIASES.get(raw_tok, raw_tok)
            if aliased in GENERIC_BRAND_STOP or aliased in _cyr_stop:
                continue
            skel = _phonetic_skeleton(raw_tok)
            if len(skel) >= 5 and skel not in GENERIC_BRAND_STOP:
                brands.add(skel)

    return brands


def _extract_editions(title: str, excerpt: str, path: str, today: dt.date) -> tuple[set[int], set[str], set[str]]:
    """Extract explicit event years, edition numbers, and sub-brand tags for Hard Veto #1."""
    years: set[int] = set()
    for y_s in re.findall(r"(?<!\d)(20(?:1[5-9]|2[0-8]))(?!\d)", f"{title} {path}"):
        years.add(int(y_s))

    editions: set[str] = set()
    # Check title + opening 240 chars of excerpt (catches edition numbers in lead sentence like Cyber Garden 19/18/Hardware/Drone)
    head = f"{title or ''} {(excerpt or '')[:240]}"
    head_low = head.lower()
    # Numeric ordinals near event words: "19-й", "18-м", "2-й"
    for m in re.finditer(r"(?<!\d)(\d{1,2})-(?:й|го|м|е|я|ый|ой)\s+(?:[а-яёa-z-]+\s+){0,3}(?:хакатон|марафон|сезон|чемпионат|конкурс|форум|cyber|garden|турнир)", head_low):
        num = int(m.group(1))
        if 1 <= num <= 30:
            editions.add(f"ord:{num}")
    # Roman numerals near event word or at start of title
    for m in re.finditer(r"(?:^|[\s«\"(])(II|III|IV|V|VI|VII|VIII|IX|X|XI|XII)(?=\s+(?:[а-яёa-z-]+\s+){0,2}(?:хакатон|сезон|чемпионат|конкурс|форум|межрегион|всеросс|междунар))", head):
        editions.add(f"ord:{ROMAN_VAL[m.group(1).lower()]}")
    # Version numbers like 2.0 / 3.0 in title (exclude calendar dates DD.MM like 12.12!)
    for m in re.finditer(r"(?<!\d)([1-9])\.([0-9])(?!\d)", (title or "").lower()):
        v = f"{m.group(1)}.{m.group(2)}"
        if v != "12.12":
            editions.add(f"ver:{v}")
    # Russian ordinal words before event noun
    for m in re.finditer(r"\b(" + "|".join(RU_ORD_EDITION) + r")\s+(?:[а-я]+\s+)?(?:хакатон|сезон|чемпионат|конкурс|форум|марафон)", head_low):
        editions.add(f"ord:{RU_ORD_EDITION[m.group(1)]}")

    sub_brands: set[str] = set()
    for m in SUB_BRAND_RE.finditer(head_low):
        w = m.group(1).lower()
        if w.startswith("школьн"):
            sub_brands.add("school")
        elif w.startswith("осенн"):
            sub_brands.add("autumn")
        elif w.startswith("весенн"):
            sub_brands.add("spring")
        elif w.startswith("зимн"):
            sub_brands.add("winter")
        elif w.startswith("летн"):
            sub_brands.add("summer")
        elif w in SUB_BRAND_CANON:
            sub_brands.add(SUB_BRAND_CANON[w])

    return years, editions, sub_brands


def _extract_slug_tokens(path: str, title: str) -> set[str]:
    out: set[str] = set()
    p_skel = _phonetic_skeleton(unquote(path or ""))
    t_skel = _phonetic_skeleton(title or "")
    for src in (p_skel, t_skel):
        for w in src.split():
            if len(w) >= 4 and not w.isdigit() and w not in ("events", "event", "itevents", "contests", "news", "meetings", "tpost", "html", "articles", "press", "center", "society", "other", "blog"):
                out.add(w)
    return out


def _extract_outbound_keys(item: dict[str, Any], self_canon: str) -> tuple[set[str], set[str]]:
    reg_keys: set[str] = set()
    out_keys: set[str] = set()

    def _clean_link(u: str) -> str | None:
        if not u or ASSET_EXT_RE.search(u):
            return None
        unwrapped = unwrap_redirect(u)
        ck = canonicalize_url(unwrapped)
        p = urlsplit(clean_display_url(unwrapped))
        host = (p.hostname or "").lower().removeprefix("www.")
        path = (p.path or "/").rstrip("/") or "/"
        # Ignore bare aggregator roots
        if path == "/" and (host in AGGREGATOR_DOMAINS or host in ("xn--80aa3anexr8c.xn--p1acf", "t.me", "vk.com")):
            return None
        if ck == self_canon:
            return None
        return ck

    for u in (item.get("registration_links") or []):
        ck = _clean_link(u)
        if ck:
            reg_keys.add(ck)
            out_keys.add(ck)

    raw_ev = item.get("evidence_full") or item.get("evidence_excerpt") or ""
    for m in RAW_URL_IN_TEXT_RE.finditer(raw_ev):
        link = m.group(0).rstrip(".,;:!?)")
        if "hacklist.ru/events/tags/" in link:
            continue
        ck = _clean_link(link)
        if ck:
            out_keys.add(ck)
    return reg_keys, out_keys


def _parse_iso_opt(s: Any) -> dt.date | None:
    if isinstance(s, dt.date):
        return s
    if not s or not isinstance(s, str):
        return None
    try:
        return dt.date.fromisoformat(s.strip()[:10])
    except ValueError:
        return None


def _build_nodes(records: list[dict[str, Any]], today: dt.date) -> tuple[list[_Node], set[str], dict[str, float]]:
    """Build Layer 0 _Node objects, corpus boilerplate_links, and token IDF weights."""
    nodes: list[_Node] = []
    # Track host -> outbound_key -> set(page_canon_keys) for boilerplate link detection
    host_out_pages: dict[tuple[str, str], set[str]] = defaultdict(set)

    for idx, rec in enumerate(records):
        url = rec.get("url") or ""
        raw_unwrapped = unwrap_redirect(url) or url
        raw_path = urlsplit(raw_unwrapped).path or ""
        canon_key = canonicalize_url(url)
        disp_url = clean_display_url(url)
        p = urlsplit(disp_url)
        host = (p.hostname or "").lower().removeprefix("www.")
        etld1 = etld_plus_one(host)
        path = p.path or "/"
        raw_and_canon_path = f"{raw_path} {path}".strip()
        segs = [s for s in path.strip("/").split("/") if s]
        leaf = segs[-1].lower() if segs else ""
        is_pdf = path.lower().endswith(".pdf")
        _platform_catalog_segs = {
            "contests", "competitions", "event", "events", "itevents",
            "hackathons", "hackathon", "challenges", "opportunity", "ru", "en",
        }
        path1_key = (
            f"{host}/{segs[0].lower()}"
            if (
                len(segs) >= 1
                and segs[0].lower() not in NEWS_PATH_SEGS
                and segs[0].lower() not in _platform_catalog_segs
                and not is_pdf
            )
            else None
        )

        kinds = rec.get("source_kinds") or []
        primary_kind = kinds[0] if kinds else ""
        is_gnews = (host == "news.google.com") or (primary_kind == "google_news")
        src_info = classify_source(url, rec.get("title") or "", primary_kind)

        raw_excerpt = rec.get("evidence_full") or rec.get("evidence_excerpt") or ""
        has_poisoned_school = bool(HACKLIST_SCHOOL_TAG_RE.search(raw_excerpt))
        clean_title, gnews_pub = _clean_title_for_matching(rec.get("title") or "", is_gnews)
        clean_ex = repair_homoglyphs(to_nlp_text(strip_boilerplate(normalize_typography(raw_excerpt))))
        clean_ex = WAF_BOILERPLATE_RE.sub(" ", clean_ex)
        if gnews_pub and gnews_pub in clean_ex:
            clean_ex = clean_ex.replace(gnews_pub, " ")

        container = is_container_item(url, rec.get("title") or "", raw_excerpt)
        title_toks, title_non_org, title_orgs = _extract_tokens(clean_title)
        ex_toks, _, ex_orgs = _extract_tokens(clean_ex)
        full_toks = title_toks | ex_toks
        org_toks = title_orgs | ex_orgs
        is_generic = bool(GENERIC_TITLE_RE.match(clean_title) or len(title_toks) < 2)

        quoted = _extract_quoted_events(clean_title, clean_ex)
        title_quoted = _extract_quoted_events(clean_title, "")
        brands = _extract_proper_brands(clean_title, clean_ex, raw_and_canon_path)
        title_brands = _extract_proper_brands(clean_title, "", raw_and_canon_path)
        slug_toks = _extract_slug_tokens(raw_and_canon_path, clean_title)
        reg_keys, out_keys = _extract_outbound_keys(rec, canon_key)
        for ok in out_keys:
            host_out_pages[(host, ok)].add(canon_key)

        years, editions, sub_brands = _extract_editions(clean_title, clean_ex, raw_and_canon_path, today)

        dl_date = _parse_iso_opt(rec.get("deadline"))
        dl_rollover = bool(
            dl_date is not None
            and dl_date.year > today.year
            and str(dl_date.year) not in f"{clean_title} {clean_ex}"
            and (dl_date - today).days > 75
        )
        pub_date = _parse_iso_opt(rec.get("published"))
        prize_raw = rec.get("prize_rub")
        prize_rub = int(prize_raw) if isinstance(prize_raw, (int, float)) and prize_raw > 0 else None

        nodes.append(
            _Node(
                idx=idx,
                raw=rec,
                url=url,
                canon_key=canon_key,
                display_url=disp_url,
                host=host,
                etld1=etld1,
                path=path,
                leaf_slug=leaf,
                path1_key=path1_key,
                is_pdf=is_pdf,
                is_gnews=is_gnews,
                is_container=container,
                source_family=str(src_info["source_family"]),
                channel_type=str(src_info["channel_type"]),
                trust_tier=int(src_info["trust_tier"]),
                source_weight=float(src_info["source_weight"]),
                inferred_publisher=src_info["inferred_publisher"],  # type: ignore[arg-type]
                clean_title=clean_title,
                clean_excerpt=clean_ex,
                is_generic_title=is_generic,
                title_tokens=title_toks,
                title_non_org=title_non_org,
                full_tokens=full_toks,
                org_tokens=org_toks,
                char3=_char3_shingles(clean_title),
                quoted_events=quoted,
                title_quoted_events=title_quoted,
                proper_brands=brands,
                title_proper_brands=title_brands,
                slug_tokens=slug_toks,
                reg_keys=reg_keys,
                outbound_keys=out_keys,
                years=years,
                editions=editions,
                sub_brands=sub_brands,
                deadline_date=dl_date,
                deadline_is_rollover=dl_rollover,
                published_date=pub_date,
                prize_rub=prize_rub,
                state=str(rec.get("state") or "review"),
                has_poisoned_school_tag=has_poisoned_school,
            )
        )

    # Identify same-host boilerplate links (>=2 distinct pages on the same host linking to same target)
    boilerplate_links: set[str] = set()
    for (_host, ok), pages in host_out_pages.items():
        if len(pages) >= 2:
            # Exclude genuine multitrack links on official Tier-4 sites
            if not any(ok.startswith(pref) for pref in ("codenrock.com/contests/", "tbank.ru/solutioncup")):
                boilerplate_links.add(ok)

    for n in nodes:
        n.reg_keys -= boilerplate_links
        n.outbound_keys -= boilerplate_links

    # Compute corpus IDF weights
    n_docs = max(1, len(nodes))
    df: Counter[str] = Counter()
    for n in nodes:
        for t in n.full_tokens:
            df[t] += 1
    idf = {t: math.log((n_docs + 1.0) / (c + 1.0)) + 1.0 for t, c in df.items()}
    return nodes, boilerplate_links, idf


# ---------------------------------------------------------------------------
# Layer 1a & 1b: Multi-Key Blocking, 4 Hard Vetoes, and 6-Signal Pair Scorer
# ---------------------------------------------------------------------------
def _generate_candidate_pairs(nodes: list[_Node], idf: dict[str, float]) -> set[tuple[int, int]]:
    """Multi-Key Blocking (R08 §2.2): prunes ~98.5% of O(N^2) pairs while preserving recall."""
    buckets: dict[str, list[int]] = defaultdict(list)
    n_total = len(nodes)
    max_df_tok = max(35, int(0.08 * n_total))

    # Build document frequency for title tokens
    title_df: Counter[str] = Counter()
    for n in nodes:
        for t in n.title_tokens:
            title_df[t] += 1

    for n in nodes:
        i = n.idx
        # 1. Exact canonical URL (always active, even for containers)
        buckets[f"url:{n.canon_key}"].append(i)
        if n.is_container:
            continue

        # 2. Same eTLD+1 + long leaf slug (CMS mirrors like abit.etu.ru <-> etu.ru)
        if len(n.leaf_slug) >= 16 and not n.is_pdf:
            buckets[f"leaf:{n.etld1}:{n.leaf_slug}"].append(i)

        # 3. Same host multitrack landing
        if n.path1_key:
            buckets[f"path1:{n.path1_key}"].append(i)

        # 4. Outbound links & directed links (index self canon_key under out: too!)
        buckets[f"out:{n.canon_key}"].append(i)
        for ok in n.outbound_keys:
            buckets[f"out:{ok}"].append(i)

        # 5. Top-6 rarest IDF significant title tokens
        rare_toks = sorted(
            (t for t in n.title_tokens if title_df[t] <= max_df_tok),
            key=lambda t: -idf.get(t, 1.0),
        )[:6]
        for t in rare_toks:
            buckets[f"tok:{t}"].append(i)

        # 6. Proper brands (+ 4-char prefix for typo tolerance like datsecape/datsescape)
        for b in n.proper_brands:
            buckets[f"brand:{b}"].append(i)
            if len(b) >= 7:
                buckets[f"bpref:{b[:4]}"].append(i)

        # 7. Quoted events
        for q in n.quoted_events:
            buckets[f"ent:{q}"].append(i)

        # 8. Phonetic slug tokens (len >= 5)
        for st in n.slug_tokens:
            if len(st) >= 5:
                buckets[f"slug:{st}"].append(i)

        # 9. Large prize bucket (>= 250k)
        if n.prize_rub and n.prize_rub >= 250_000:
            # Round to 50k bucket
            pb = int(round(n.prize_rub / 50_000.0)) * 50_000
            buckets[f"prize:{pb}"].append(i)

    pairs: set[tuple[int, int]] = set()
    for key, idxs in buckets.items():
        if len(idxs) < 2:
            continue
        if len(idxs) > 85 and not key.startswith("url:"):
            continue
        uniq = sorted(set(idxs))
        for a_i in range(len(uniq)):
            u = uniq[a_i]
            for b_i in range(a_i + 1, len(uniq)):
                pairs.add((u, uniq[b_i]))
    return pairs


_STRUCTURED_PLATFORM_EVENT_RES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("codenrock", "codenrock.com", re.compile(r"^/contests/([^/]+)/?$", re.I)),
    ("kaggle", "kaggle.com", re.compile(r"^/competitions/([^/]+)/?$", re.I)),
    ("ctftime", "ctftime.org", re.compile(r"^/event/(\d+)/?$", re.I)),
    ("leaderid", "leader-id.ru", re.compile(r"^/events/(\d+)/?$", re.I)),
    ("ods", "ods.ai", re.compile(r"^/competitions/([^/]+)/?$", re.I)),
    ("cups", "cups.online", re.compile(r"^/(?:ru/|en/)?contests/([^/]+)/?$", re.I)),
    ("zindi", "zindi.africa", re.compile(r"^/competitions/([^/]+)/?$", re.I)),
    ("hacklist", "hacklist.ru", re.compile(r"^/itevents/([^/]+)/?$", re.I)),
    ("networkly", "networkly.app", re.compile(r"^/event/(\d+)/?$", re.I)),
    ("practicuma", "practicuma.online", re.compile(r"^/events/(\d+)/?$", re.I)),
)


def _structured_platform_event_id(host: str, path: str) -> tuple[str, str] | None:
    """Return (platform, event_slug_or_id) for canonical contest-directory URLs."""
    h = (host or "").lower().removeprefix("www.")
    if h.endswith(".devpost.com") and h != "devpost.com":
        sub = h[: -len(".devpost.com")]
        if sub and sub not in ("www", "info", "help", "api"):
            return ("devpost", sub)
    for plat, dom, pat in _STRUCTURED_PLATFORM_EVENT_RES:
        if h == dom:
            m = pat.match(path or "")
            if m:
                return (plat, m.group(1).lower())
    return None


def _check_hard_vetoes(a: _Node, b: _Node, allow_exact_url_bypass: bool = True) -> str | None:
    """Enforce the 4 mandatory hard vetoes from R08 §2.2."""
    if allow_exact_url_bypass and a.canon_key == b.canon_key:
        return None

    # Veto 1: Edition / Year / Sub-brand conflict
    if a.years and b.years and a.years.isdisjoint(b.years):
        return "veto_year_conflict"
    if a.editions and b.editions and a.editions.isdisjoint(b.editions):
        # Only compare compatible edition kinds (ord vs ord, ver vs ver)
        a_ord = {e for e in a.editions if e.startswith("ord:")}
        b_ord = {e for e in b.editions if e.startswith("ord:")}
        a_ver = {e for e in a.editions if e.startswith("ver:")}
        b_ver = {e for e in b.editions if e.startswith("ver:")}
        if (a_ord and b_ord and a_ord.isdisjoint(b_ord)) or (a_ver and b_ver and a_ver.isdisjoint(b_ver)):
            return "veto_edition_conflict"
    if a.sub_brands and b.sub_brands and a.sub_brands.isdisjoint(b.sub_brands):
        # Seasonal or track-type conflicts (hardware vs drone vs school, summer vs winter)
        return "veto_subbrand_conflict"

    # Veto 2: Confirmed Deadline Divergence (> 60 days)
    if (
        a.deadline_date is not None
        and b.deadline_date is not None
        and not a.deadline_is_rollover
        and not b.deadline_is_rollover
        and abs((a.deadline_date - b.deadline_date).days) > 60
    ):
        return "veto_deadline_divergence"

    # Veto 3: Major Prize Mismatch (both >= 100k, ratio < 0.82)
    if a.prize_rub and b.prize_rub and a.prize_rub >= 100_000 and b.prize_rub >= 100_000:
        ratio = min(a.prize_rub, b.prize_rub) / max(a.prize_rub, b.prize_rub)
        if ratio < 0.82:
            return "veto_prize_mismatch"

    # Veto 4: Same-Host Boilerplate Guard
    if a.host == b.host and not a.is_generic_title and not b.is_generic_title:
        is_mirror = (len(a.leaf_slug) >= 16 and a.leaf_slug == b.leaf_slug and not a.is_pdf and not b.is_pdf)
        is_multitrack = bool(a.path1_key and a.path1_key == b.path1_key)
        if not is_mirror and not is_multitrack:
            shared_non_org = a.title_non_org & b.title_non_org
            shared_q = a.quoted_events & b.quoted_events
            shared_b = any(_brand_match(x, y) for x in a.proper_brands for y in b.proper_brands)
            if not shared_non_org and not shared_q and not shared_b:
                return "veto_same_host_boilerplate"

    # Veto 5: Distinct Structured Platform Event IDs (never merge two separate contests on the same platform)
    _pa = _structured_platform_event_id(a.host, a.path)
    _pb = _structured_platform_event_id(b.host, b.path)
    if _pa is not None and _pb is not None and _pa[0] == _pb[0] and _pa[1] != _pb[1]:
        return "veto_distinct_platform_event"

    return None


def _score_pair(
    a: _Node,
    b: _Node,
    idf: dict[str, float],
) -> tuple[str | None, float, float, str]:
    """Return (tier: 'A'|'B'|None, edge_weight, affinity, reason)."""
    # Exact canonical URL (Tier A, bypasses container & vetoes)
    if a.canon_key == b.canon_key:
        return "A", 1.00, 1.00, "exact_canonical_url"

    # Containers NEVER merge via anything other than exact URL
    if a.is_container or b.is_container:
        return None, 0.0, 0.0, "container_blocked"

    veto = _check_hard_vetoes(a, b, allow_exact_url_bypass=False)
    if veto is not None:
        return None, 0.0, 0.0, veto

    # Precompute shared structural & lexical signals.
    # Never let generic or WAF-interstitial titles ("Just a moment...", "Telegram Widget")
    # create spurious title_sim=1.0 merges between unrelated events.
    if a.is_generic_title or b.is_generic_title:
        wo_title = 0.0
        wj_title = 0.0
        c3_title = 0.0
        tsr_title = 0.0
        s_title = 0.0
        shared_non_org: set[str] = set()
    else:
        wo_title = _weighted_overlap(a.title_tokens, b.title_tokens, idf)
        wj_title = _weighted_jaccard(a.title_tokens, b.title_tokens, idf)
        c3_title = _jaccard(a.char3, b.char3)
        if (a.title_tokens & b.title_tokens) or c3_title >= 0.25:
            tsr_title = _token_set_ratio(a.title_tokens, b.title_tokens)
        else:
            tsr_title = 0.0
        s_title = 0.40 * wj_title + 0.30 * tsr_title + 0.30 * c3_title
        shared_non_org = a.title_non_org & b.title_non_org
    wo_full = _weighted_overlap(a.full_tokens, b.full_tokens, idf)

    shared_quotes = a.quoted_events & b.quoted_events
    if not shared_quotes and a.quoted_events and b.quoted_events:
        for qa in a.quoted_events:
            for qb in b.quoted_events:
                if len(qa) >= 6 and len(qb) >= 6 and SequenceMatcher(None, qa, qb).ratio() >= 0.88:
                    shared_quotes = {qa}
                    break
            if shared_quotes:
                break

    matched_brand_pairs = [
        (ba, bb) for ba in a.proper_brands for bb in b.proper_brands if _brand_match(ba, bb)
    ]
    # DEF-01 guard: reject body-only proper_brand matches when a node already carries its own
    # disjoint explicit title identity (e.g., CU@Hack body mentioning past Tender Hack wins).
    filtered_brand_pairs: list[tuple[str, str]] = []
    disjoint_title_quotes = bool(
        a.title_quoted_events
        and b.title_quoted_events
        and a.title_quoted_events.isdisjoint(b.title_quoted_events)
        and not any(
            len(qa) >= 6 and len(qb) >= 6 and SequenceMatcher(None, qa, qb).ratio() >= 0.85
            for qa in a.title_quoted_events
            for qb in b.title_quoted_events
        )
    )
    a_title_ids = a.title_quoted_events | a.title_proper_brands
    b_title_ids = b.title_quoted_events | b.title_proper_brands
    a_all_ids = a.quoted_events | a.proper_brands
    b_all_ids = b.quoted_events | b.proper_brands
    for ba, bb in matched_brand_pairs:
        a_body_only = ba not in a.title_proper_brands
        b_body_only = bb not in b.title_proper_brands
        if a_body_only or b_body_only:
            if disjoint_title_quotes:
                continue
            if a_body_only and a_title_ids and a_title_ids.isdisjoint(b_all_ids) and s_title < 0.30 and not shared_non_org:
                continue
            if b_body_only and b_title_ids and b_title_ids.isdisjoint(a_all_ids) and s_title < 0.30 and not shared_non_org:
                continue
        filtered_brand_pairs.append((ba, bb))
    matched_brands = [ba for ba, _bb in filtered_brand_pairs]

    # Meta consistency bonus
    meta_bonus = 0.0
    if a.deadline_date and b.deadline_date and not a.deadline_is_rollover and not b.deadline_is_rollover:
        dd = abs((a.deadline_date - b.deadline_date).days)
        if dd == 0:
            meta_bonus += 0.14
        elif dd <= 21:
            meta_bonus += 0.08
    prize_match = False
    if a.prize_rub and b.prize_rub:
        if min(a.prize_rub, b.prize_rub) / max(a.prize_rub, b.prize_rub) >= 0.95:
            meta_bonus += 0.12
            prize_match = True

    # Affinity score used for Layer 2b cross-cluster cohesion check
    affinity = max(
        s_title,
        0.55 * wo_full,
        0.85 if shared_quotes else 0.0,
        0.80 if matched_brands else 0.0,
    )

    # ---------------- TIER A: Deterministic Must-Link Signals ----------------
    # A1. Same eTLD+1 CMS mirror with long leaf slug (abit.etu.ru <-> etu.ru)
    if a.etld1 == b.etld1 and len(a.leaf_slug) >= 16 and a.leaf_slug == b.leaf_slug and not a.is_pdf and not b.is_pdf:
        return "A", 0.96, 1.0, "same_root_mirror_slug"

    # A2. Shared non-boilerplate registration link
    if a.reg_keys & b.reg_keys:
        return "A", 0.95, 1.0, "shared_reg_link"

    # A3. Directed link i -> canonical_key(j) with lexical/entity confirmation
    if (b.canon_key in a.outbound_keys or a.canon_key in b.outbound_keys):
        if wo_full >= 0.30 or shared_quotes or matched_brands:
            return "A", 0.94, 0.95, "directed_link"

    # A4. Same-host multitrack parent/child (tbank.ru/solutioncup <-> /solutioncup/backend)
    if a.path1_key and a.path1_key == b.path1_key and a.path != b.path:
        p_short, p_long = (a.path, b.path) if len(a.path) <= len(b.path) else (b.path, a.path)
        same_branch = p_long.startswith(p_short + "/") or (
            a.path.count("/") == b.path.count("/") == 2
        )
        if same_branch and (wo_title >= 0.45 or matched_brands or shared_quotes):
            return "A", 0.92, 0.95, "same_host_multitrack"

    # A5. Shared non-boilerplate outbound link in text
    if a.outbound_keys & b.outbound_keys:
        if wo_full >= 0.25 or shared_quotes or matched_brands:
            return "A", 0.91, 0.92, "shared_outbound_link"

    # ---------------- TIER B: Semantic / Entity / Slug Soft Signals ----------------
    best_w = 0.0
    best_reason = ""

    # B1. Syntactically validated shared quoted event name
    if shared_quotes:
        w = min(0.95, 0.86 + 0.5 * meta_bonus)
        if w > best_w:
            best_w, best_reason = w, f"quoted_event:{next(iter(shared_quotes))}"

    # B2. Structural proper-brand anchor (exact or typo-tolerant >= 0.85)
    if matched_brands:
        ctx_support = (
            wo_full >= 0.18
            or len(shared_non_org) >= 1
            or prize_match
            or bool(a.slug_tokens & b.slug_tokens)
            or bool(a.org_tokens & b.org_tokens)
        )
        if ctx_support:
            w = min(0.94, 0.82 + 0.5 * meta_bonus + (0.04 if wo_title >= 0.35 else 0.0))
            if w > best_w:
                best_w, best_reason = w, f"proper_brand:{matched_brands[0]}"

    # B3. Rare organizer pair + exact prize (catches PostCode 2.0 GNews without "PostCode" in title!)
    if prize_match and a.prize_rub and a.prize_rub >= 250_000:
        generic_org_noise = {"ai", "ml", "it", "ии", "data", "science", "tech", "education", "университет", "вуз"}
        shared_orgs = (a.org_tokens & b.org_tokens) - generic_org_noise
        org_idf_sum = sum(idf.get(t, 2.0) for t in shared_orgs)
        max_idf = max(idf.values()) if idf else 2.0
        min_idf_req = min(6.5, max(2.0, 0.9 * max_idf))
        if len(shared_orgs) >= 2 and org_idf_sum >= min_idf_req and wo_full >= 0.30:
            w = 0.91
            if w > best_w:
                best_w, best_reason = w, f"organizer+prize:{'+'.join(sorted(shared_orgs)[:2])}"

    # B4. Cross-lingual phonetic URL slug + context overlap (all-conf EN <-> spbit RU)
    slug_inter = a.slug_tokens & b.slug_tokens
    non_generic_slug = {
        t for t in slug_inter
        if t not in ("hakaton", "khakaton", "konkurs", "chempionat", "sorevnovanie", "studencheskiy", "vserossiyskiy", "agents", "agent", "hackathon", "challenge")
    }
    slug_ov = len(slug_inter) / max(1, min(len(a.slug_tokens), len(b.slug_tokens)))
    # Require strong path-level alignment or 2+ specific slug tokens + substantive text overlap
    a_path_slug = set(_phonetic_skeleton(unquote(a.path)).split())
    b_path_slug = set(_phonetic_skeleton(unquote(b.path)).split())
    path_slug_inter = {
        t for t in (a_path_slug & b_path_slug)
        if len(t) >= 5 and t not in ("events", "event", "itevents", "contests", "meetings", "articles", "news", "society", "press", "center", "index", "tpost")
    }
    if len(path_slug_inter) >= 2 and (wo_full >= 0.30 or meta_bonus > 0):
        w = min(0.89, 0.78 + 0.08 * min(1.0, wo_full) + 0.5 * meta_bonus)
        if w > best_w:
            best_w, best_reason = w, "cross_lingual_slug+ctx"
    elif len(slug_inter) >= 3 and len(non_generic_slug) >= 2 and slug_ov >= 0.65 and wo_full >= 0.35:
        w = min(0.88, 0.75 + 0.10 * slug_ov + 0.5 * meta_bonus)
        if w > best_w:
            best_w, best_reason = w, "cross_lingual_slug+ctx"

    # B5. Pure lexical title match (strict guard against generic titles & org-only overlap)
    if not (a.is_generic_title and b.is_generic_title):
        if s_title >= 0.72 and wo_title >= 0.65 and len(shared_non_org) >= 2:
            w = min(0.92, s_title + 0.5 * meta_bonus)
            if w > best_w:
                best_w, best_reason = w, "lexical_title"
        elif (a.is_generic_title or b.is_generic_title) and (a.is_pdf or b.is_pdf):
            # PDF with filename-only title matching full news title via excerpt
            if wo_full >= 0.60 and len((a.full_tokens & b.full_tokens) - ORG_ONLY_TOKENS) >= 3:
                w = min(0.85, 0.72 + 0.15 * wo_full)
                if w > best_w:
                    best_w, best_reason = w, "pdf_excerpt_match"

    if best_w >= 0.70:
        return "B", round(best_w, 4), max(affinity, best_w), best_reason
    return None, 0.0, affinity, "below_threshold"


# ---------------------------------------------------------------------------
# Layer 2: Constraint-Consistent Two-Tier Clustering
# ---------------------------------------------------------------------------
def _cluster_nodes(
    nodes: list[_Node],
    idf: dict[str, float],
) -> list[list[_Node]]:
    n = len(nodes)
    if n == 0:
        return []

    cand_pairs = _generate_candidate_pairs(nodes, idf)
    tier_a_edges: list[tuple[float, int, int, str]] = []
    tier_b_edges: list[tuple[float, int, int, str]] = []
    affinity_cache: dict[tuple[int, int], float] = {}

    for i, j in cand_pairs:
        tier, weight, aff, reason = _score_pair(nodes[i], nodes[j], idf)
        if aff > 0:
            affinity_cache[(i, j)] = aff
        if tier == "A":
            tier_a_edges.append((weight, i, j, reason))
        elif tier == "B":
            tier_b_edges.append((weight, i, j, reason))

    # Disjoint-set forest tracking cluster members explicitly for all-pairs veto & cohesion
    parent = list(range(n))
    members: dict[int, list[int]] = {i: [i] for i in range(n)}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(ra: int, rb: int) -> None:
        if ra == rb:
            return
        if len(members[ra]) < len(members[rb]):
            ra, rb = rb, ra
        parent[rb] = ra
        members[ra].extend(members[rb])
        del members[rb]

    # Phase A: Deterministic Must-Link merges
    tier_a_edges.sort(key=lambda e: (-e[0], e[1], e[2]))
    for _w, i, j, reason in tier_a_edges:
        ri, rj = find(i), find(j)
        if ri == rj:
            continue
        if reason != "exact_canonical_url":
            if any(
                _check_hard_vetoes(nodes[a], nodes[b], allow_exact_url_bypass=False) is not None
                for a in members[ri]
                for b in members[rj]
            ):
                continue
        union(ri, rj)

    # Phase B: Cohesion-Constrained Soft Merges (All-Pairs Veto + >=50% Cross-Cluster Cohesion)
    tier_b_edges.sort(key=lambda e: (-e[0], e[1], e[2]))
    for _w, i, j, _reason in tier_b_edges:
        ri, rj = find(i), find(j)
        if ri == rj:
            continue
        c1, c2 = members[ri], members[rj]

        # Invariant 1: All-Pairs Veto Consistency
        vetoed = False
        for a in c1:
            for b in c2:
                if _check_hard_vetoes(nodes[a], nodes[b], allow_exact_url_bypass=False) is not None:
                    vetoed = True
                    break
            if vetoed:
                break
        if vetoed:
            continue

        # Invariant 2: Cross-Cluster Cohesion >= 50% when |C1| + |C2| >= 3
        if len(c1) + len(c2) >= 3:
            total_cross = len(c1) * len(c2)
            supported = 0
            for a in c1:
                for b in c2:
                    key = (a, b) if a < b else (b, a)
                    aff = affinity_cache.get(key)
                    if aff is None:
                        _, _, aff, _ = _score_pair(nodes[a], nodes[b], idf)
                        affinity_cache[key] = aff
                    has_anchor = bool(
                        (nodes[a].quoted_events & nodes[b].quoted_events)
                        or any(_brand_match(x, y) for x in nodes[a].proper_brands for y in nodes[b].proper_brands)
                        or (nodes[a].reg_keys & nodes[b].reg_keys)
                    )
                    if aff >= 0.45 or has_anchor:
                        supported += 1
            if (supported / total_cross) < 0.50:
                continue

        union(ri, rj)

    return [[nodes[idx] for idx in sorted(idxs)] for idxs in members.values()]


# ---------------------------------------------------------------------------
# Layer 3 & 4: EventCluster.fuse() + Credibility & Multi-Source Hype
# ---------------------------------------------------------------------------
def _title_quality_score(n: _Node, has_announcement: bool, is_multitrack_parent: bool) -> float:
    t = n.clean_title
    score = 6.0 * n.trust_tier
    if n.is_generic_title:
        score -= 100.0
    if n.state == "not_competition":
        score -= 40.0
    if n.is_pdf or t.lower().endswith(".pdf"):
        score -= 80.0
    if "макет страницы" in (n.raw.get("title") or "").lower():
        score -= 40.0
    if 15 <= len(t) <= 85:
        score += 30.0
    elif len(t) > 130:
        score -= 35.0
    if has_announcement and POST_EVENT_TITLE_RE.search(t):
        score -= 25.0
    if is_multitrack_parent:
        score += 10.0
    if n.is_gnews:
        score -= 8.0
    return score


def compute_credibility_and_hype(
    members: list[_Node],
    has_deadline: bool,
    has_official_or_reg: bool,
) -> dict[str, Any]:
    """Layer 4: Anti-inflation independent sources, credibility_score, and multisource_hype_score (R08 §2.5)."""
    family_weights: dict[str, float] = {}
    channel_types: set[str] = set()
    for m in members:
        fam = m.source_family
        if fam not in family_weights or m.source_weight > family_weights[fam]:
            family_weights[fam] = m.source_weight
        channel_types.add(m.channel_type)

    n_indep = len(family_weights)
    n_eff = sum(family_weights.values())
    diversity = len(channel_types)

    cred = (
        55.0 * (1.0 - math.exp(-0.65 * n_eff))
        + (20.0 if has_official_or_reg else 0.0)
        + (15.0 if has_deadline else 0.0)
        + 10.0 * min(1.0, max(0.0, (diversity - 1.0) / 2.0))
    )
    cred_score = int(round(max(0.0, min(100.0, cred))))

    hype = 100.0 * math.log1p(n_eff + 0.35 * max(0, diversity - 1)) / math.log1p(6.0)
    ms_hype_score = int(round(max(0.0, min(100.0, hype))))

    return {
        "mention_count": len(members),
        "independent_sources_count": n_indep,
        "effective_sources": round(n_eff, 3),
        "source_diversity": diversity,
        "channel_types": sorted(channel_types),
        "source_families": sorted(family_weights.keys()),
        "credibility_score": cred_score,
        "multisource_hype_score": ms_hype_score,
    }


def fuse_cluster(members: list[_Node], today: dt.date) -> dict[str, Any]:
    """Fuse cluster members into one canonical EventCluster dict (R08 §2.4 & §4.1)."""
    # 1. Canonical URL selection (Tier 4 official always wins; otherwise prefer richer direct evidence over sparse mirrors)
    def _url_rank(m: _Node) -> tuple:
        depth = len([s for s in m.path.strip("/").split("/") if s])
        has_valid_dl = m.deadline_date is not None and not m.deadline_is_rollover
        has_any_date = has_valid_dl or bool(m.raw.get("event_end"))
        has_reg = bool(m.reg_keys)
        has_prize = bool(m.prize_rub is not None or m.raw.get("has_prize"))
        is_official = int(m.trust_tier == 4)
        richness = int(has_valid_dl) * 2 + int(has_reg) * 2 + int(has_any_date) + int(has_prize)
        return (
            is_official,
            int(not m.is_gnews),
            int(not bool(m.raw.get("detail_error"))),
            int(not m.is_pdf),
            m.trust_tier + (1 if richness >= 3 and m.trust_tier >= 2 else 0),
            richness,
            -depth,
            -len(m.display_url),
        )

    best_url_node = max(members, key=_url_rank)
    canon_key = best_url_node.canon_key
    canon_url = best_url_node.display_url
    cluster_id = "evt_" + hashlib.sha256(canon_key.encode("utf-8")).hexdigest()[:12]

    # 2. Canonical title selection
    has_announcement = any(not POST_EVENT_TITLE_RE.search(m.clean_title) and not m.is_generic_title for m in members)
    min_path_len = min(len(m.path) for m in members)
    best_title_node = max(
        members,
        key=lambda m: _title_quality_score(
            m,
            has_announcement=has_announcement,
            is_multitrack_parent=(len(members) > 1 and len(m.path) == min_path_len and m.trust_tier == 4),
        ),
    )
    canon_title = best_title_node.clean_title or (best_url_node.raw.get("title") or "")

    # 3. Best deadline + conflict-ended detection (R08 §2.4 + R06 §7.5 #2)
    # Never treat a cached future deadline on an already-old/closed/not_competition record as active!
    valid_dls = [m for m in members if m.deadline_date is not None and not m.deadline_is_rollover]
    future_dls = [m for m in valid_dls if m.deadline_date >= today and m.state == "review"]
    past_dls = [m for m in valid_dls if m.deadline_date < today]

    best_dl_node: _Node | None = None
    best_deadline: str | None = None
    if future_dls:
        max_dl_tier = max(m.trust_tier for m in future_dls)
        top_tier_future = [m for m in future_dls if m.trust_tier == max_dl_tier]
        best_dl_node = max(top_tier_future, key=lambda m: m.deadline_date)  # type: ignore[arg-type]
        best_deadline = best_dl_node.deadline_date.isoformat()  # type: ignore[union-attr]
    elif past_dls:
        max_dl_tier = max(m.trust_tier for m in past_dls)
        top_tier_past = [m for m in past_dls if m.trust_tier == max_dl_tier]
        best_dl_node = max(top_tier_past, key=lambda m: m.deadline_date)  # type: ignore[arg-type]
        best_deadline = best_dl_node.deadline_date.isoformat()  # type: ignore[union-attr]

    # Detect conflict_ended: undated/older future deadline contradicted by newer/multiple post-event reports
    ended_reports = [
        m for m in members
        if (
            m.state == "closed"
            or bool(POST_EVENT_TITLE_RE.search(f"{m.clean_title} {m.clean_excerpt}"))
            or bool(re.search(r"мероприятие\s+завершено|при[её]м\s+заявок\s+(?:закрыт|подош[её]л\s+к\s+концу)|итоги\s+20\d{2}|финал\s+состоялся", m.clean_excerpt, re.I))
        )
    ]
    has_conflict_ended = False
    if best_dl_node is not None and future_dls:
        undated_dl = best_dl_node.published_date is None
        dated_ended = [m for m in ended_reports if m.published_date is not None and m.idx != best_dl_node.idx]
        if undated_dl and len(dated_ended) >= 2:
            has_conflict_ended = True
        elif best_dl_node.published_date is not None:
            newer_ended = [
                m for m in dated_ended
                if (m.published_date - best_dl_node.published_date).days >= 7  # type: ignore[operator]
            ]
            if newer_ended:
                has_conflict_ended = True
        # Also if a past confirmed deadline exists from equal/higher trust tier than an undated future deadline
        if undated_dl and any(m.trust_tier >= best_dl_node.trust_tier for m in past_dls):
            has_conflict_ended = True

    # 4. Best prize_rub (from highest trust_tier or max_tier - 1)
    prized = [m for m in members if m.prize_rub is not None]
    best_prize_node: _Node | None = None
    best_prize_rub: int | None = None
    if prized:
        max_p_tier = max(m.trust_tier for m in prized)
        eligible_p = [m for m in prized if m.trust_tier >= max_p_tier - 1]
        best_prize_node = max(eligible_p, key=lambda m: (m.trust_tier, m.prize_rub or 0))
        best_prize_rub = best_prize_node.prize_rub

    # 5. Registration links union (cleaned + Tier-4 official URLs, max 6)
    reg_map: dict[str, str] = {}
    for m in sorted(members, key=lambda x: -x.trust_tier):
        if m.trust_tier == 4 and not m.is_pdf and not m.is_container:
            reg_map.setdefault(m.canon_key, m.display_url)
        for rk in sorted(m.reg_keys):
            reg_map.setdefault(rk, clean_display_url(rk))
    reg_links = list(reg_map.values())[:6]

    # 6. Published date & first_seen/last_seen/source_kinds/evidence union
    pub_dates = [m.published_date for m in members if m.published_date is not None]
    best_pub_node = max((m for m in members if m.published_date is not None), key=lambda m: m.published_date) if pub_dates else None
    best_published = best_pub_node.published_date.isoformat() if best_pub_node and best_pub_node.published_date else None

    all_kinds = sorted({k for m in members for k in (m.raw.get("source_kinds") or []) if k})
    first_seen_vals = [str(m.raw["first_seen"]) for m in members if m.raw.get("first_seen")]
    last_seen_vals = [str(m.raw["last_seen"]) for m in members if m.raw.get("last_seen")]

    # 7. Cross-status reconciliation (R08 §2.4 + Q02 DEF-01)
    states = [m.state for m in members]
    n_mem = len(members)
    n_non_comp = sum(1 for s in states if s == "not_competition")
    n_closed = sum(1 for s in states if s == "closed")
    n_old = sum(1 for s in states if s == "old")
    has_explicit_ended_text = any(
        bool(re.search(r"мероприятие\s+завершено|при[её]м\s+заявок\s+(?:закрыт|подош[её]л\s+к\s+концу)|регистрация\s+(?:уже\s+)?закрыта", m.clean_excerpt, re.I))
        for m in members
    )
    # Valid non-poisoned restricted members: require explicit restriction evidence when a higher-tier open future deadline exists
    def _has_explicit_restriction_text(m: _Node) -> bool:
        txt = f"{m.clean_title} {m.clean_excerpt}"
        return bool(
            re.search(
                r"для\s+школьник|только\s+(?:для\s+)?школьник|старшеклассник|ученик\w*\s+[789]-11|"
                r"1[0-4]-18\s+лет|педагогических\s+команд|для\s+учителей|для\s+педагогов|"
                r"жителей\s+калининградской|томской\s+области|8\s+вузов|опорных\s+вузов",
                txt,
                re.I,
            )
        )

    valid_restricted = [
        m for m in members
        if m.state == "restricted"
        and not m.has_poisoned_school_tag
        and (_has_explicit_restriction_text(m) or not (best_dl_node and best_dl_node.trust_tier > m.trust_tier))
    ]

    has_strong_future_dl = bool(
        best_dl_node is not None
        and best_dl_node.deadline_date is not None
        and best_dl_node.deadline_date >= today
        and not has_conflict_ended
        and not has_explicit_ended_text
    )
    has_future_event_end = any(
        bool(
            (m.raw.get("event_end") and str(m.raw.get("event_end"))[:10] >= today.isoformat())
            or (m.raw.get("event_start") and str(m.raw.get("event_start"))[:10] >= today.isoformat())
        )
        for m in members
        if m.state == "review"
    )
    max_future_review_tier = max(
        (
            m.trust_tier
            for m in members
            if m.state == "review"
            and (
                (m.raw.get("event_end") and str(m.raw.get("event_end"))[:10] >= today.isoformat())
                or (m.raw.get("event_start") and str(m.raw.get("event_start"))[:10] >= today.isoformat())
            )
        ),
        default=0,
    )
    max_closed_tier = max((m.trust_tier for m in members if m.state == "closed"), default=0)
    has_higher_tier_future_event = bool(
        has_future_event_end
        and max_future_review_tier > max_closed_tier
        and not has_conflict_ended
        and not has_explicit_ended_text
        and not valid_restricted
    )
    closed_higher_or_equal_tier = any(
        m.state == "closed" and (best_dl_node is None or m.trust_tier >= best_dl_node.trust_tier)
        for m in members
    )
    old_overrides_undated_review = bool(
        n_old > 0
        and not has_strong_future_dl
        and not has_future_event_end
        and any(
            m.state == "old"
            and (
                (m.years and max(m.years) < today.year)
                or m.trust_tier >= max((r.trust_tier for r in members if r.state == "review"), default=0)
            )
            for m in members
        )
    )

    if all(m.is_container for m in members):
        reconciled_state = "not_competition"
    elif (n_non_comp / n_mem) >= 0.50 and not has_strong_future_dl and n_closed == 0:
        reconciled_state = "not_competition"
    elif has_strong_future_dl and not closed_higher_or_equal_tier and not valid_restricted:
        reconciled_state = "review"
    elif has_higher_tier_future_event:
        reconciled_state = "review"
        if best_deadline is not None and best_deadline < today.isoformat():
            best_deadline = None
    elif n_closed > 0 or has_explicit_ended_text or has_conflict_ended or (best_deadline is not None and best_deadline < today.isoformat()):
        reconciled_state = "closed"
    elif valid_restricted:
        reconciled_state = "restricted"
    elif n_old == n_mem or old_overrides_undated_review:
        reconciled_state = "old"
    elif any(s == "review" for s in states):
        reconciled_state = "review"
    else:
        reconciled_state = Counter(states).most_common(1)[0][0]

    # Combine best non-empty excerpts for scoring (when reconciled as review, prefer review members over old/closed)
    ev_pool = (
        [m for m in members if m.state == "review" and m.clean_excerpt]
        if reconciled_state == "review"
        else []
    ) or members
    best_ev_node = max(ev_pool, key=lambda m: (m.trust_tier, len(m.clean_excerpt)))
    merged_excerpts = list(
        dict.fromkeys(
            m.clean_excerpt
            for m in sorted(ev_pool, key=lambda x: (-x.trust_tier, -len(x.clean_excerpt)))
            if m.clean_excerpt
        )
    )
    evidence_full = " | ".join(merged_excerpts)[:16000]
    evidence_excerpt = best_ev_node.clean_excerpt[:450]

    # 8. Layer 4: Multi-source Credibility & Hype
    has_official_or_reg = any(m.trust_tier == 4 for m in members) or bool(reg_links)
    ms_metrics = compute_credibility_and_hype(
        members,
        has_deadline=bool(best_deadline),
        has_official_or_reg=has_official_or_reg,
    )

    # 9. Provenance `sources[]` with `contributed[]`
    sources_out: list[dict[str, Any]] = []
    for m in sorted(members, key=lambda x: (-x.trust_tier, x.canon_key)):
        contributed: list[str] = []
        if m.idx == best_url_node.idx:
            contributed.append("canonical_url")
        if m.idx == best_title_node.idx:
            contributed.append("title")
        if best_dl_node is not None and m.idx == best_dl_node.idx:
            contributed.append("deadline")
        if best_prize_node is not None and m.idx == best_prize_node.idx:
            contributed.append("prize")
        if m.idx == best_ev_node.idx:
            contributed.append("evidence_excerpt")
        if best_pub_node is not None and m.idx == best_pub_node.idx:
            contributed.append("published")
        if m.reg_keys or m.trust_tier == 4:
            contributed.append("registration_links")
        sources_out.append({
            "url": m.url,
            "canonical_url": m.display_url,
            "kind": (m.raw.get("source_kinds") or ["web"])[0],
            "domain": m.host,
            "source_family": m.source_family,
            "channel_type": m.channel_type,
            "trust_tier": m.trust_tier,
            "published": m.published_date.isoformat() if m.published_date else None,
            "deadline": m.deadline_date.isoformat() if (m.deadline_date and not m.deadline_is_rollover) else None,
            "title": (m.raw.get("title") or "")[:220],
            "state": m.state,
            "contributed": contributed,
        })

    # Carry forward registration_checks and optional R07 fields from best member
    reg_checks = []
    for m in members:
        for rc in (m.raw.get("registration_checks") or []):
            if rc not in reg_checks:
                reg_checks.append(rc)

    # Preserve non-null R07 & I01 structured fields across cluster
    best_event_start = min((m.raw.get("event_start") for m in members if m.raw.get("event_start")), default=None)
    best_event_end = max((m.raw.get("event_end") for m in members if m.raw.get("event_end")), default=None)
    best_format = next((m.raw.get("format_mode") or m.raw.get("format") for m in sorted(members, key=lambda x: -x.trust_tier) if (m.raw.get("format_mode") or m.raw.get("format")) in ("online", "offline", "hybrid")), None)
    has_prize_any = any(bool(m.raw.get("has_prize")) for m in members) or (best_prize_rub is not None)
    best_prize_type = next((m.raw.get("prize_type") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("prize_type") and m.raw.get("prize_type") != "none"), None)
    entry_fees = [m.raw["entry_fee_rub"] for m in members if m.raw.get("entry_fee_rub")]

    # I01 live competition_metrics fusion (prefer exact_teams > exact_users > joined_only, never coerce unavailable to 0)
    _scope_rank = {"exact_teams": 3, "exact_users": 2, "joined_only": 1, "unavailable": 0}
    cm_candidates = [
        (
            _scope_rank.get(str(m.raw["competition_metrics"].get("count_scope", "")), 0),
            m.trust_tier,
            int(m.raw["competition_metrics"].get("active_teams") or 0),
            int(m.raw["competition_metrics"].get("active_competitors") or 0),
            int(m.raw["competition_metrics"].get("registered_users") or 0),
            m.raw["competition_metrics"],
        )
        for m in members
        if isinstance(m.raw.get("competition_metrics"), dict)
    ]
    best_cm = max(cm_candidates, key=lambda t: t[:5])[5] if cm_candidates else None

    # Preserve transport telemetry (tier_used / error_class / waf_vendor) from best successful member
    ok_members = [m for m in members if not m.raw.get("detail_error")]
    tel_node = max(ok_members, key=_url_rank) if ok_members else best_url_node
    best_tier_used = tel_node.raw.get("tier_used") or next((m.raw.get("tier_used") for m in members if m.raw.get("tier_used")), None)
    best_error_class = tel_node.raw.get("error_class") or next((m.raw.get("error_class") for m in members if m.raw.get("error_class")), None)
    best_waf_vendor = tel_node.raw.get("waf_vendor") or next((m.raw.get("waf_vendor") for m in members if m.raw.get("waf_vendor")), None)

    reg_bots = list(
        dict.fromkeys(
            b
            for m in sorted(members, key=lambda x: -x.trust_tier)
            for b in (m.raw.get("registration_bots") or [])
            if b
        )
    )[:3]
    best_ics = next((m.raw.get("ics_metadata") for m in sorted(members, key=lambda x: -x.trust_tier) if isinstance(m.raw.get("ics_metadata"), dict)), None)
    best_audience_tag = next((m.raw.get("audience_tag") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("audience_tag")), None)
    best_forwarded = next((m.raw.get("forwarded_from") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("forwarded_from")), None)
    best_organizer = next((m.raw.get("organizer") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("organizer")), None)
    best_location = next((m.raw.get("location") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("location")), None)
    best_jsonld = next((m.raw.get("json_ld_events") for m in sorted(members, key=lambda x: -x.trust_tier) if m.raw.get("json_ld_events")), None)

    base_out: dict[str, Any] = {
        "cluster_id": cluster_id,
        "url": canon_url,
        "canonical_key": canon_key,
        "title": canon_title[:220],
        "published": best_published,
        "deadline": best_deadline,
        "event_end": best_event_end,
        "state": reconciled_state,
        "reconciled_state": reconciled_state,
        "has_conflict_ended": has_conflict_ended,
        "prize_rub": best_prize_rub,
        "has_prize": has_prize_any,
        "prize_type": best_prize_type,
        "entry_fee_rub": min(entry_fees) if entry_fees else None,
        "format_mode": best_format,
        "source_kinds": all_kinds or ["web"],
        "registration_links": reg_links,
        "registration_checks": reg_checks[:3],
        "evidence_excerpt": evidence_excerpt,
        "evidence_full": evidence_full,
        "detail_error": None if any(not m.raw.get("detail_error") for m in members) else best_url_node.raw.get("detail_error"),
        "first_seen": min(first_seen_vals) if first_seen_vals else today.isoformat(),
        "last_seen": max(last_seen_vals) if last_seen_vals else today.isoformat(),
        "source_domains": sorted({m.host for m in members if m.host}),
        "member_urls": [m.url for m in members],
        **ms_metrics,
        "sources": sources_out,
    }
    if best_event_start:
        base_out["event_start"] = best_event_start
    if best_cm:
        base_out["competition_metrics"] = best_cm
    if best_tier_used:
        base_out["tier_used"] = best_tier_used
    if best_error_class:
        base_out["error_class"] = best_error_class
    if best_waf_vendor:
        base_out["waf_vendor"] = best_waf_vendor
    if reg_bots:
        base_out["registration_bots"] = reg_bots
    if best_ics:
        base_out["ics_metadata"] = best_ics
    if best_audience_tag:
        base_out["audience_tag"] = best_audience_tag
    if best_forwarded:
        base_out["forwarded_from"] = best_forwarded
    if best_organizer:
        base_out["organizer"] = best_organizer
    if best_location:
        base_out["location"] = best_location
    if best_jsonld:
        base_out["json_ld_events"] = best_jsonld

    # Deterministic fingerprint over cluster structural fields
    fp_payload = [
        base_out["cluster_id"],
        base_out["title"],
        base_out["deadline"],
        base_out["state"],
        base_out["registration_links"],
        base_out["prize_rub"],
    ]
    base_out["fingerprint"] = hashlib.sha256(
        str(fp_payload).encode("utf-8")
    ).hexdigest()
    return base_out


def cluster_events(
    records: list[dict[str, Any]],
    today: dt.date | None = None,
) -> list[dict[str, Any]]:
    """Run full EventCluster v2 deduplication & reconciliation on a list of event records."""
    ref_today = today or dt.date.today()
    if not records:
        return []
    nodes, _bp_links, idf = _build_nodes(records, ref_today)
    groups = _cluster_nodes(nodes, idf)
    clusters = [fuse_cluster(g, ref_today) for g in groups]
    return clusters
