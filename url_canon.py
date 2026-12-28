"""Deterministic URL canonicalization, redirect unwrapping, and source taxonomy (R08).

Shared across extraction (R07), entity resolution (R08), scoring (R06), and radar.py.
Pure Python standard library implementation with SSRF-safe scheme validation.
"""
from __future__ import annotations

import html
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit, urlunsplit

# Tracking query parameters (exact lowercase keys)
TRACKING_EXACT: frozenset[str] = frozenset({
    "fbclid", "gclid", "dclid", "gbraid", "wbraid",
    "yclid", "ysclid", "etext", "erid", "ybaip", "clid",
    "rb_clickid", "srsltid", "mc_cid", "mc_eid",
    "ref", "referrer", "from", "partner", "vk_ref", "tg",
    "share", "amp", "embed", "single", "comment", "oc", "utf",
    "roistat_visit", "roistat_pos", "roistat_param1",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
})

TRACKING_PREFIXES: tuple[str, ...] = (
    "utm_", "roistat", "_openstat", "yclid", "ysclid", "ym_",
)

# Multi-part public suffixes common in RU/CIS/global domains
MULTI_PART_TLDS: frozenset[str] = frozenset({
    "msk.ru", "spb.ru", "com.ru", "org.ru", "net.ru", "ac.ru", "edu.ru", "gov.ru",
    "pp.ru", "gov.kz", "edu.kz", "com.kz", "co.uk", "ac.uk", "org.uk",
    "com.ua", "org.ua", "edu.ua", "com.by", "gov.by", "com.tr", "co.jp", "com.cn",
})

# Host aliases normalized before path rules
HOST_ALIASES: dict[str, str] = {
    "m.vk.com": "vk.com",
    "mobile.vk.com": "vk.com",
    "telegram.me": "t.me",
    "telegram.dog": "t.me",
}

# Telegram channel aliases (lowercased)
TG_CHANNEL_ALIASES: dict[str, str] = {
    "hackathonlist": "hackathons",
}

# Redirect wrappers: (host_suffix, path_regex, target_param_names)
REDIRECT_WRAPPERS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    ("vk.com", re.compile(r"^/away\.php$", re.I), ("to",)),
    ("api.vc.ru", re.compile(r"^/v[\d.]+/redirect$", re.I), ("to", "url")),
    ("google.com", re.compile(r"^/url$", re.I), ("q", "url")),
    ("l.facebook.com", re.compile(r"^/l\.php$", re.I), ("u",)),
    ("away.vk.com", re.compile(r"^/away\.php$", re.I), ("to",)),
)

# University domains (aligned with R06/R07/R08)
UNI_DOMAINS: tuple[str, ...] = (
    ".edu", "misis.ru", "mipt.ru", "hse.ru", "itmo.ru", "bmstu.ru", "mephi.ru",
    "mirea.ru", "tusur.ru", "tsu.ru", "tpu.ru", "sfedu.ru", "kpfu.ru", "urfu.ru",
    "nsu.ru", "dvfu.ru", "ssau.ru", "etu.ru", "spbstu.ru", "spbu.ru", "msu.ru",
    "mtuci.ru", "mai.ru", "fa.ru", "unn.ru", "volgatech.net", "toipkro.ru",
    "susu.ru", "petrsu.ru", "sfu-kras.ru", "rea.ru", "cu.ru", "omgtu.ru",
    "usue.ru", "mininuniver.ru", "istu.edu", "satbayev.university", "innopolis.ru",
    "innopolis.university", "mgimo.ru", "mgimo.ai", "rinh.ru", "rsue.ru",
    "kai.ru", "kstu.ru", "knitu.ru", "ugatu.su", "uust.ru", "ugntu.ru",
    "vguvt.ru", "sgu.ru", "vsu.ru", "ncfu.ru", "kantiana.ru", "sibsutis.ru",
    "bsu.ru", "tyuiu.ru", "utmn.ru", "nstu.ru", "altstu.ru", "kubsu.ru",
    "donstu.ru", "bstu.ru", "ystu.ru", "vlsu.ru", "psu.ru", "pstu.ru",
)

AGGREGATOR_DOMAINS: frozenset[str] = frozenset({
    "hacklist.ru", "ict.moscow", "networkly.app", "leader-id.ru", "all-conf.com",
    "timepad.ru", "devpost.com", "mlh.io", "ods.ai", "unstop.com", "ctftime.org",
    "ict2go.ru", "hackathon.com", "hackathons.com", "dorahacks.io",
})

TOP_MEDIA_DOMAINS: frozenset[str] = frozenset({
    "habr.com", "kommersant.ru", "vedomosti.ru", "rbc.ru", "ria.ru", "tass.ru",
    "comnews.ru", "computerra.ru", "cnews.ru", "vc.ru", "rb.ru", "forbes.ru",
    "interfax.ru", "iz.ru", "lenta.ru", "gazeta.ru", "rg.ru", "tproger.ru",
    "skillbox.ru", "content-review.com",
})

OFFICIAL_EVENT_DOMAINS: frozenset[str] = frozenset({
    "challenge.mgimo.ai", "dfahackeconomics.hse.ru", "gamethon.datsteam.dev",
    "caplag.ru", "vk-case-champ.ru", "academrosta.ru", "inc.mipt.ru",
    "hackathon-max.vk.company", "nuclearhack.mephi.ru", "tech.mts.ru",
    "itmo.events", "dorahacks.io", "kaggle.com", "creative-generation.ru",
    "finopolis365.fintechhub.ru", "promo.yookassa.ru", "techno-cup.ru",
    "vtb.ru", "alfahackathon.ru", "datsteam.dev",
})

# PR-syndication farm patterns (R08 §1.3 Trap A & §2.1C)
ICT_SYNDICATE_RE = re.compile(r"^(?:ict-[a-z0-9-]+\.ru|spbit\.ru)$", re.I)
REGIONAL_LENTA_RE = re.compile(
    r"^(?:[a-z0-9-]+-news\.(?:ru|net|org)|news-[a-z0-9-]+\.(?:ru|net|org))$", re.I
)
BEZFORMATA_RE = re.compile(r"(?:^|\.)bezformata\.com$", re.I)

# Google News publisher suffix normalization -> canonical domain family
GNEWS_PUBLISHER_MAP: tuple[tuple[re.Pattern[str], str, str, int], ...] = (
    (re.compile(r"высшая школа экономики|вшэ|hse\.ru|hse daily", re.I), "hse.ru", "university", 3),
    (re.compile(r"мероприятия спбгу|спбгу|spbu\.ru", re.I), "spbu.ru", "university", 3),
    (re.compile(r"\bмаи\b|московский авиационный|mai\.ru", re.I), "mai.ru", "university", 3),
    (re.compile(r"мирэа|mirea\.ru", re.I), "mirea.ru", "university", 3),
    (re.compile(r"мифи|mephi\.ru", re.I), "mephi.ru", "university", 3),
    (re.compile(r"вмк мгу|мгу|msu\.ru", re.I), "msu.ru", "university", 3),
    (re.compile(r"тусур|tusur\.ru", re.I), "tusur.ru", "university", 3),
    (re.compile(r"двфу|dvfu\.ru", re.I), "dvfu.ru", "university", 3),
    (re.compile(r"юфу|sfedu\.ru", re.I), "sfedu.ru", "university", 3),
    (re.compile(r"итмо|itmo\.ru", re.I), "itmo.ru", "university", 3),
    (re.compile(r"кфу|kpfu\.ru", re.I), "kpfu.ru", "university", 3),
    (re.compile(r"тгу|tsu\.ru", re.I), "tsu.ru", "university", 3),
    (re.compile(r"тпу|tpu\.ru", re.I), "tpu.ru", "university", 3),
    (re.compile(r"нгу|nsu\.ru", re.I), "nsu.ru", "university", 3),
    (re.compile(r"спбпу|политех|spbstu\.ru", re.I), "spbstu.ru", "university", 3),
    (re.compile(r"лэти|etu\.ru", re.I), "etu.ru", "university", 3),
    (re.compile(r"content-review\.com", re.I), "content-review.com", "media", 3),
    (re.compile(r"хабр|habr\.com", re.I), "habr.com", "media", 3),
    (re.compile(r"коммерсант|kommersant", re.I), "kommersant.ru", "media", 3),
    (re.compile(r"comnews", re.I), "comnews.ru", "media", 3),
    (re.compile(r"computerra|компьютерра", re.I), "computerra.ru", "media", 3),
    (re.compile(r"cnews", re.I), "cnews.ru", "media", 3),
    (re.compile(r"plastinfo", re.I), "plastinfo.ru", "media", 2),
)

# Container / hub / non-event index URL patterns (R08 §2.1B Gate 0 + R10 Bug #6)
TG_MIRROR_HOSTS: frozenset[str] = frozenset({
    "xn--r1a.website", "tgstat.ru", "telemetr.me", "tttttt.me", "tchannels.org",
})

CONTAINER_PATH_RE = re.compile(
    r"/printmail/|/persons(?:/all)?(?:/|$)|/events/(?:tags|offline|moscow|city|calendar)(?:/|$)|"
    r"/blog/tag/|/media/foto-video/|/marketplace/|/applicants/notifications|"
    r"/(?:теги|tags?)/|/(?:novosti|news)/?$|"
    r"/photo(?:/|$)|/blogi-kompanij/|/publications(?:/|$)|/article/download/|"
    r"/(?:bachelors|masters|specialists)/?$|/solutions/[^/]*hackathon|"
    r"otchet.*\.pdf$|programma_razvitiya.*\.pdf$|rpv\.\d.*\.pdf$|"
    r"/(?:hackathon|hakatony-dlya-sotrudnikov|online-platform-for-hackathons)/?$",
    re.I,
)

CONTAINER_TITLE_RE = re.compile(
    r"календарь хакатонов|календарь\s+[^.!?\n]{0,40}мероприят\w*|актуальный список.*хакатон|подборка.*хакатон|"
    r"^\d{1,2}\s+(?:free|best|top|upcoming)\s+hackathons?\b|open\s+ai\s+hackathons\s+and\s+build\s+jams|"
    r"^хакатоны\s*\|\||бакалаврам\s+и\s+специалистам|"
    r"набор\s+на\s+(?:магистерскую\s+|образовательную\s+)?программу\b|"
    r"send by email|организация хакатонов под ключ|"
    r"идеатоны и хакатоны для сотрудников|платформа для (?:проведения )?хакатонов|"
    r"как поступить в (?:вуз|магистратуру)|подготовка к «?kaggle»?|сотрудники\s*\|\s*вмк|"
    r"^[-–—•*]\s*анонсы\s+хакатонов\b|у\s+нас\s+появилс\w*\s+ии[- ]?помощник|"
    r"на\s+вопрос\s+о\s+будущем\s+(?:ctf|хакатон)|прогнозы\s+проверим\s+через\s+год",
    re.I,
)

# Composite publisher names with internal hyphens for Google News suffix parsing
COMPOUND_GNEWS_PUBLISHERS: tuple[str, ...] = (
    "МИРЭА - Российский технологический университет",
    "Медиа портал - Казанский (Приволжский) Федеральный Университет",
)


def _is_public_http_url(url: str) -> bool:
    """Verify URL uses public http/https scheme and non-private host."""
    try:
        p = urlsplit(url.strip())
    except (ValueError, TypeError):
        return False
    if p.scheme.lower() not in ("http", "https"):
        return False
    host = (p.hostname or "").strip().lower()
    if not host or p.username or p.password:
        return False
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1") or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            return False
    except ValueError:
        if "." not in host:
            return False
    return True


def _unescape_twice(raw: str) -> str:
    s = html.unescape((raw or "").strip())
    return html.unescape(s)


def _normalize_host(raw_host: str) -> str:
    h = unquote((raw_host or "").strip()).lower().rstrip(".")
    if not h:
        return ""
    try:
        h = h.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    if h.startswith("www."):
        h = h[4:]
    return HOST_ALIASES.get(h, h)


def unwrap_redirect(raw_url: str, max_hops: int = 3) -> str:
    """Unwrap known redirect wrappers (vk.com/away.php, api.vc.ru, google.com/url) safely."""
    cur = _unescape_twice(raw_url)
    for _ in range(max_hops):
        if not cur:
            break
        try:
            p = urlsplit(cur)
        except ValueError:
            break
        host = _normalize_host(p.hostname or "")
        path = p.path or "/"
        unwrapped = None
        for w_host, path_re, params in REDIRECT_WRAPPERS:
            if (host == w_host or host.endswith("." + w_host)) and path_re.match(path):
                q = dict((k.lower().removeprefix("amp;"), v) for k, v in parse_qsl(p.query, keep_blank_values=False))
                for pk in params:
                    cand = q.get(pk)
                    if cand:
                        cand = _unescape_twice(unquote(cand))
                        if _is_public_http_url(cand):
                            unwrapped = cand
                            break
                if unwrapped:
                    break
        if not unwrapped or unwrapped == cur:
            break
        cur = unwrapped
    return cur


def _sanitize_query(raw_query: str, keep_tg_cursor: bool = False) -> list[tuple[str, str]]:
    if not raw_query:
        return []
    out: list[tuple[str, str]] = []
    for k, v in parse_qsl(raw_query, keep_blank_values=False):
        kl = k.strip().lower()
        while kl.startswith("amp;"):
            kl = kl[4:]
        if not kl:
            continue
        if kl in TRACKING_EXACT or any(kl.startswith(pref) for pref in TRACKING_PREFIXES):
            continue
        if not keep_tg_cursor and kl in ("before", "after"):
            continue
        out.append((kl, v))
    out.sort(key=lambda kv: (kv[0], kv[1]))
    return out


def _normalize_parts(raw_url: str) -> tuple[str, str, str, str]:
    """Return (scheme, host, path, sorted_query) after full canonicalization."""
    u = unwrap_redirect(raw_url)
    if not u:
        return "https", "", "/", ""
    # Handle protocol-less input gracefully
    if "://" not in u and not u.startswith(("mailto:", "javascript:", "tel:", "file:")):
        u = "https://" + u.lstrip("/")
    p = urlsplit(u)
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        return scheme, (p.netloc or "").lower(), p.path or "/", p.query or ""

    host = _normalize_host(p.hostname or "")
    port = p.port
    if port and port not in (80, 443):
        netloc = f"{host}:{port}"
    else:
        netloc = host

    # Path normalization
    raw_path = unquote(p.path or "/")
    path = re.sub(r"/{2,}", "/", raw_path)
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/index\.(?:html|htm|php)$", "/", path, flags=re.I)
    path = re.sub(r"/amp/?$", "", path, flags=re.I) or "/"
    if len(path) > 1:
        path = path.rstrip("/")

    keep_tg_cursor = False

    # Platform-specific canonicalization rules (R08 §2.1A)
    if host == "t.me":
        m_post = re.fullmatch(r"/(?:s/)?([^/]+)/(\d+)", path)
        if m_post:
            chan = TG_CHANNEL_ALIASES.get(m_post.group(1).lower(), m_post.group(1).lower())
            path = f"/{chan}/{m_post.group(2)}"
        else:
            m_chan = re.fullmatch(r"/s/([^/]+)", path)
            if m_chan:
                chan = TG_CHANNEL_ALIASES.get(m_chan.group(1).lower(), m_chan.group(1).lower())
                path = f"/s/{chan}"
                keep_tg_cursor = True
            elif re.fullmatch(r"/([^/]+)", path):
                chan = TG_CHANNEL_ALIASES.get(path[1:].lower(), path[1:].lower())
                path = f"/{chan}"
                keep_tg_cursor = True
    elif host == "networkly.app":
        m_net = re.fullmatch(r"/(?:(?:en|ru)/)?event/(?:[^/]+_)?(\d+)", path, flags=re.I)
        if m_net:
            path = f"/event/{m_net.group(1)}"

    q_pairs = _sanitize_query(p.query, keep_tg_cursor=keep_tg_cursor)
    query = urlencode(q_pairs)
    return "https", netloc, path, query


def canonicalize_url(raw_url: str) -> str:
    """Return scheme-less canonical key `host + path + ?sorted_query` for matching."""
    scheme, netloc, path, query = _normalize_parts(raw_url)
    if not netloc:
        return (raw_url or "").strip()
    if scheme not in ("http", "https"):
        return f"{scheme}://{netloc}{path}"
    base = f"{netloc}{path}" if path != "/" else f"{netloc}/"
    return f"{base}?{query}" if query else base


def clean_display_url(raw_url: str) -> str:
    """Return canonical HTTPS URL suitable for display, storage, and registration_links."""
    scheme, netloc, path, query = _normalize_parts(raw_url)
    if not netloc:
        return (raw_url or "").strip()
    # Re-encode spaces/non-ASCII safely in display path if needed
    safe_path = path.replace(" ", "%20")
    return urlunsplit((scheme, netloc, safe_path, query, ""))


def etld_plus_one(host: str) -> str:
    """Compute eTLD+1 for Russian/CIS/international domains without external deps."""
    h = _normalize_host(host)
    if not h or "." not in h:
        return h
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def extract_gnews_publisher(title: str) -> tuple[str, str | None]:
    """Split trailing Google News publisher suffix from title.

    Returns (cleaned_title, publisher_name_or_None).
    """
    t = (title or "").strip()
    if not t:
        return "", None
    for comp in COMPOUND_GNEWS_PUBLISHERS:
        marker = " - " + comp
        if t.endswith(marker):
            return t[: -len(marker)].strip(), comp
    idx = t.rfind(" - ")
    if idx > 10:
        pub = t[idx + 3 :].strip()
        if 2 <= len(pub) <= 85:
            return t[:idx].strip(), pub
    return t, None


def classify_source(url: str, title: str = "", kind: str = "") -> dict[str, object]:
    """Classify source into independent publisher family, channel type, tier (1..4), and weight.

    Implements R08 §2.1C anti-inflation syndication folding and Google News attribution.
    """
    _, netloc, path, _ = _normalize_parts(url)
    host = netloc.split(":")[0]
    root = etld_plus_one(host)
    inferred_publisher: str | None = None

    # 1. Google News attribution to underlying publisher
    if host == "news.google.com" or kind == "google_news":
        _, pub = extract_gnews_publisher(title)
        inferred_publisher = pub
        if pub:
            for pat, fam, ch_type, _tier in GNEWS_PUBLISHER_MAP:
                if pat.search(pub):
                    return {
                        "domain": host or "news.google.com",
                        "etld1": fam,
                        "source_family": fam,
                        "channel_type": ch_type,
                        "trust_tier": 1,
                        "source_weight": 0.55,
                        "inferred_publisher": pub,
                    }
            # Check if publisher itself looks like a domain
            pub_clean = pub.lower().strip().removeprefix("www.")
            if re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,10}", pub_clean):
                fam = etld_plus_one(pub_clean)
                if ICT_SYNDICATE_RE.match(pub_clean):
                    fam = "syndication:ict-media"
                elif REGIONAL_LENTA_RE.match(pub_clean):
                    fam = "syndication:regional-lenta"
                elif BEZFORMATA_RE.search(pub_clean):
                    fam = "syndication:bezformata"
                return {
                    "domain": host or "news.google.com",
                    "etld1": fam,
                    "source_family": fam,
                    "channel_type": "media",
                    "trust_tier": 1,
                    "source_weight": 0.55,
                    "inferred_publisher": pub,
                }
            # Named Russian publisher without explicit domain
            slug = re.sub(r"[^a-zа-яё0-9]+", "_", pub.lower()).strip("_")[:48]
            fam = f"pub:{slug}" if slug else "news.google.com"
            return {
                "domain": host or "news.google.com",
                "etld1": root,
                "source_family": fam,
                "channel_type": "media",
                "trust_tier": 1,
                "source_weight": 0.50,
                "inferred_publisher": pub,
            }
        return {
            "domain": host or "news.google.com",
            "etld1": root,
            "source_family": "news.google.com",
            "channel_type": "media",
            "trust_tier": 1,
            "source_weight": 0.45,
            "inferred_publisher": None,
        }

    # 2. Telegram channels & hackathons.rus equivalence
    if host == "t.me":
        seg = path.strip("/").split("/")
        chan = seg[1] if (len(seg) >= 2 and seg[0] == "s") else (seg[0] if seg else "")
        chan = TG_CHANNEL_ALIASES.get(chan.lower(), chan.lower())
        if chan == "hackathonsrus":
            return {
                "domain": "t.me",
                "etld1": "t.me",
                "source_family": "hackathonsrus",
                "channel_type": "telegram",
                "trust_tier": 2,
                "source_weight": 0.70,
                "inferred_publisher": None,
            }
        return {
            "domain": "t.me",
            "etld1": "t.me",
            "source_family": f"tg:{chan}" if chan else "tg:unknown",
            "channel_type": "telegram",
            "trust_tier": 2,
            "source_weight": 0.70,
            "inferred_publisher": None,
        }

    if host == "xn--80aa3anexr8c.xn--p1acf":
        return {
            "domain": host,
            "etld1": root,
            "source_family": "hackathonsrus",
            "channel_type": "aggregator",
            "trust_tier": 2,
            "source_weight": 0.70,
            "inferred_publisher": None,
        }

    # 3. PR-syndication farms (anti-inflation folding -> Tier 1, weight 0.45)
    if ICT_SYNDICATE_RE.match(host):
        return {
            "domain": host,
            "etld1": root,
            "source_family": "syndication:ict-media",
            "channel_type": "media",
            "trust_tier": 1,
            "source_weight": 0.45,
            "inferred_publisher": None,
        }
    if REGIONAL_LENTA_RE.match(host):
        return {
            "domain": host,
            "etld1": root,
            "source_family": "syndication:regional-lenta",
            "channel_type": "media",
            "trust_tier": 1,
            "source_weight": 0.45,
            "inferred_publisher": None,
        }
    if BEZFORMATA_RE.search(host):
        return {
            "domain": host,
            "etld1": "bezformata.com",
            "source_family": "syndication:bezformata",
            "channel_type": "media",
            "trust_tier": 1,
            "source_weight": 0.45,
            "inferred_publisher": None,
        }

    # 4. Tier 4: Official event portals & contest platforms
    is_official = (
        host in OFFICIAL_EVENT_DOMAINS
        or (host == "codenrock.com" and path.startswith("/contests/"))
        or (root == "tbank.ru" and "/solutioncup" in path)
        or (host in ("developers.sber.ru", "student.sber.ru"))
        or (host == "events.spbu.ru")
        or (host == "events.nsu.ru")
        or (host == "education.vk.company")
        or (host == "dsworks.ru")
    )
    if is_official:
        fam = "sber.ru" if host.endswith(".sber.ru") else root
        return {
            "domain": host,
            "etld1": root,
            "source_family": fam,
            "channel_type": "official",
            "trust_tier": 4,
            "source_weight": 1.00,
            "inferred_publisher": None,
        }

    # 5. Tier 3: Structured aggregators
    if root in AGGREGATOR_DOMAINS or host in AGGREGATOR_DOMAINS:
        return {
            "domain": host,
            "etld1": root,
            "source_family": root,
            "channel_type": "aggregator",
            "trust_tier": 3,
            "source_weight": 0.85,
            "inferred_publisher": None,
        }

    # 6. Tier 3: Universities (subdomains collapse into eTLD+1)
    if any(host == d or host.endswith("." + d) or (d.startswith(".") and host.endswith(d)) for d in UNI_DOMAINS):
        return {
            "domain": host,
            "etld1": root,
            "source_family": root,
            "channel_type": "university",
            "trust_tier": 3,
            "source_weight": 0.80,
            "inferred_publisher": None,
        }

    # 7. Tier 3: Top federal/tech media
    if root in TOP_MEDIA_DOMAINS:
        return {
            "domain": host,
            "etld1": root,
            "source_family": root,
            "channel_type": "media",
            "trust_tier": 3,
            "source_weight": 0.80,
            "inferred_publisher": None,
        }

    # 8. Tier 2: Independent niche / regional media & org sites
    return {
        "domain": host,
        "etld1": root,
        "source_family": root or host,
        "channel_type": "media",
        "trust_tier": 2,
        "source_weight": 0.65,
        "inferred_publisher": None,
    }


def is_container_item(url: str, title: str = "", excerpt: str = "") -> bool:
    """Gate 0 container/hub/index-page detector (R08 §2.1B & R10 Bug #6).

    Containers are never merged via soft edges and map to `not_competition`.
    """
    _, netloc, path, query = _normalize_parts(url)
    host = netloc.split(":")[0]
    if not host:
        return True

    # Telegram mirrors & channel index feeds without a specific message ID
    if host in TG_MIRROR_HOSTS:
        return True
    if host == "t.me" and not re.fullmatch(r"/(?:s/)?[^/]+/\d+", path):
        return True

    # Aggregator catalog/hub roots
    if host == "hacklist.ru" and (path in ("/", "/events") or path.startswith("/events/")):
        return True
    if host == "codenrock.com" and (
        path in ("/", "/contests", "/hackathon", "/hakatony-dlya-sotrudnikov", "/online-platform-for-hackathons")
        or path.startswith("/blog/tag/")
    ):
        return True
    if host in ("web.zerohub.ru", "zerohub.ru") and path.rstrip("/") == "/hackathons":
        return True

    # Generic junk/hub/service paths
    if CONTAINER_PATH_RE.search(path):
        return True

    # Admissions/staff/newspaper subdomains or root homepages of universities (when query is empty!)
    if host.startswith(("magistrant.", "abiturient.", "priem.", "old-abiturient.")):
        return True
    if path == "/" and not query:
        is_dedicated_root = (
            host in OFFICIAL_EVENT_DOMAINS
            or "hack" in host
            or "champ" in host
            or "ctf" in host
            or "cup" in host
        )
        if not is_dedicated_root:
            is_uni = any(host == d or host.endswith("." + d) or (d.startswith(".") and host.endswith(d)) for d in UNI_DOMAINS)
            if is_uni or host in AGGREGATOR_DOMAINS or host == "xn--80aa3anexr8c.xn--p1acf":
                return True

    # Title-level container / directory / B2B / course marketing checks
    t_low = (title or "").strip()
    if CONTAINER_TITLE_RE.search(t_low):
        return True
    if re.search(r"актуальный список.*хакатон|календарь хакатонов", (excerpt or "")[:250], re.I):
        return True

    return False
