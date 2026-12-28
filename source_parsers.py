"""Python fallback parsers with parity to the Go radar-fetcher for R02 structured APIs and R05 Telegram/VK v2."""
from __future__ import annotations

import datetime as dt
import html
import json
import re
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree as ET

from bs4 import BeautifulSoup

TOPIC_V2 = re.compile(
    r"хакатон|hackathon|геймтон|геймджем|game\s*jam|ml\s*cup|дататон|datathon|"
    r"кейс[- ]чемпионат|хак[- ]контест|киберчемпионат|кибербитв|лига\s+цтф|"
    r"capture\s+the\s+flag|(?<![a-zа-яё0-9_])ctf(?![a-zа-яё0-9_])|"
    r"соревновани[а-яё]*\s+(?:по|на)\s+(?:ml|ai|ии|программирован|машинн|разработ|анализ|данн|кибербезопасн)|"
    r"соревновани.{0,30}(?:программирован|машинн|разработ)|(?:ai|ии)[- ]челлендж|"
    r"на\s+каггл|kaggle|уральск\w*\s+вайбкод|вайбкод\w*\s+хакатон|code\s*run|coderun|all\s*cups",
    re.I,
)

REG_CTA_RE = re.compile(
    r"регистр|заявк|участв|подробн|сайт|ссылк|форм|переход|дедлайн|подать|присоедин|ленд|register|apply|join",
    re.I,
)

AD_SPAM_RE = re.compile(
    r"#реклама|\berid\s*[:=]|инн\s+\d{10,12}|промокод|скидк[а-яё]*\s+\d+%|"
    r"вакансия\s+дня|сохраните\s+каналы|подписывайтесь\s+на\s+папку|gptunnel|альфа-фан",
    re.I,
)

NEW_STAGE_OVERRIDE_RE = re.compile(
    r"регистрац[а-яё]*\s+на\s+(?:раунд|этап|волну|трек)\s*\d*\s*открыт|"
    r"регистрация\s+открыта\s+до\s+\d|открыта\s+регистрация\s+на\s+(?:второй|следующий|новый|2)",
    re.I,
)

RECAP_V2_RE = re.compile(
    r"подвели\s+итоги|итоги\s+(?:\S+\s+){0,3}(?:хакатона|олимпиады|соревнован|чемпионата|ctf|геймджема)|"
    r"наградили\s+победителей|победители\s+хакатона|названы\s+победители|определены\s+победители|"
    r"стали\s+победителями|выиграли\s+хакатон|состоялось\s+награждение|финишировал\s+хакатон|"
    r"занял[аио]?\s+(?:[123]\S{0,4}|перв|втор|трет|призов)[а-яё]*\s+мест|"
    r"завоевал[аи]?\s+(?:золото|серебро|бронзу|призов)|забрал[аи]?\s+(?:золото|серебро|бронзу)|"
    r"#марафон_проектов|сертификаты\s+за\s+участие|провели\s+внутренний\s+хакатон|"
    r"региональный\s+дайджест\s+федерации|(?:сегодня|завтра|прямо\s+сейчас)\s+(?:стартует\s+финал|проходят\s+защит)|"
    r"выбирает\s+финалистов|отобрали\s+финалистов|определены\s+финалисты|"
    r"команды\s+(?:двое|трое|\d+)\s+(?:суток|дн\w+)\s+(?:создавали|решали|разрабатывали)",
    re.I,
)

WEBINAR_NOISE_RE = re.compile(
    r"приглашаем\s+на.{0,35}вебинар|вебинар\s+для\s+организаторов|программа\s+вебинара|"
    r"дайджест\s+мероприятий.{0,120}семинары:|донабор\s+на\s+онлайн[- ]курс|стипендиальный\s+конкурс",
    re.I,
)

FORECAST_PROMO_NOISE_RE = re.compile(
    r"прогноз\w*\s+[^.!?\n]{0,40}на\s+20\d{2}\s*год|прогнозы\s+проверим\s+через\s+год|"
    r"на\s+вопрос\s+о\s+будущем\s+(?:ctf|хакатон)|у\s+нас\s+появилс\w*\s+ии[- ]?помощник|"
    r"подключили\s+к\s+чатам\s+хакатонов|анонсы\s+хакатонов,\s*олимпиад",
    re.I,
)

BULLET_META_LINE_RE = re.compile(
    r"^[•▪▫▸►🔸🔹\-–—*]+\s*(?:описание|когда|локация|призы|регистрация|особенности|ссылка|где|формат|дедлайн|анонсы)\b",
    re.I,
)

SCHOOL_ONLY_RE = re.compile(r"для\s+школьников|только\s+для\s+школьников|8\s*[—–-]\s*11\s*класс|школьной\s+лиги", re.I)
LEADER_NOISE_RE = re.compile(r"мастер[- ]класс|защита\s+проект|вебинар|круглый\s+стол|открытая\s+лекция", re.I)
DATA_POST_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_]{3,31})/([1-9][0-9]{0,12})$")
VIEWS_NUM_RE = re.compile(r"^(\d+(?:[.,]\d+)?)([KkMm])?$")
PLAIN_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+")
VK_WIKI_LINK_RE = re.compile(r"\[(https?://[^|\]]+)\|([^\]]+)\]")
AWAY_VK_RE = re.compile(r"""(?:href=|window\.location(?:\.href)?\s*=\s*)["'](https?://[^"']+)["']""", re.I)
BIDI_CONTROL_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
TRACKING_PARAMS = {"fbclid", "gclid", "yclid", "ysclid", "erid", "ref", "from", "sub_id", "_openstat"}
ICT_HACK_SLUG_RE = re.compile(r"khakaton|hakaton|hack|dataton|datathon|ctf|ml[-_]?cup", re.I)
REG_PLATFORM_HOSTS = (
    "codenrock.com", "devpost.com", "dorahacks.io", "ods.ai", "cups.online",
    "allcups.ru", "contest.yandex.ru", "coderun.yandex.ru", "kaggle.com",
    "ctftime.org", "forms.yandex.ru", "forms.gle", "leader-id.ru", "timepad.ru",
    "changellenge.com", "xn--80aa3anexr8c.xn--p1acf", "hacklist.ru", "zindi.africa",
    "taikai.network", "mlh.com", "mlh.io",
)
SOCIAL_PENALTY_HOSTS = (
    "youtube.com", "youtu.be", "rutube.ru", "vkvideo.ru", "habr.com",
    "vc.ru", "github.com", "arxiv.org", "dzen.ru", "telega.in",
)


def norm_text(s: str) -> str:
    return " ".join(BIDI_CONTROL_RE.sub("", s or "").split())


def strip_html(s: str) -> str:
    if not s:
        return ""
    return norm_text(BeautifulSoup(s, "html.parser").get_text(" ", strip=True))


def normalize_idn_url(raw: str) -> str:
    """Normalizes raw UTF-8 / percent-encoded IDN hostnames into ASCII Punycode (R03/R05)."""
    s = html.unescape((raw or "").strip())
    if not s:
        return s
    p = urlsplit(s)
    host = p.hostname or ""
    if "%" in host:
        host = unquote(host)
    if any(ord(ch) >= 128 for ch in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass
    netloc = host.lower()
    if p.port:
        netloc = f"{netloc}:{p.port}"
    q = [(k, v) for k, v in parse_qsl(p.query) if not k.lower().startswith("utm_") and k.lower() not in TRACKING_PARAMS]
    return urlunsplit((p.scheme, netloc, p.path or "/", urlencode(q), ""))


def _iso_date(val: str | None) -> str | None:
    s = (val or "").strip()
    if len(s) >= 10 and s[4] == "-" and s[7] == "-":
        return s[:10]
    return None


def parse_ics_bytes(raw: bytes, source_url: str) -> dict | None:
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    text = text.replace("\n ", "").replace("\n\t", "")
    in_ev = False
    meta = {"source_url": source_url}
    for line in text.split("\n"):
        line = line.strip()
        if line == "BEGIN:VEVENT":
            in_ev = True
            continue
        if line == "END:VEVENT":
            break
        if not in_ev or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.split(";", 1)[0].upper().strip()
        v = v.strip()
        if k == "SUMMARY":
            meta["summary"] = norm_text(v.replace(r"\,", ","))
        elif k == "DTSTART":
            meta["dtstart"] = f"{v[:4]}-{v[4:6]}-{v[6:8]}" if len(v) >= 8 and v[:8].isdigit() else v
        elif k == "DTEND":
            meta["dtend"] = f"{v[:4]}-{v[4:6]}-{v[6:8]}" if len(v) >= 8 and v[:8].isdigit() else v
        elif k == "URL" and v.startswith(("http://", "https://")):
            meta["event_url"] = normalize_idn_url(v)
    return meta if any(k in meta for k in ("summary", "dtstart", "event_url")) else None


def extract_away_vk_url(raw: bytes) -> str | None:
    s = raw.decode("utf-8", errors="replace")
    for m in AWAY_VK_RE.finditer(s):
        cand = html.unescape(m.group(1).strip())
        host = (urlsplit(cand).hostname or "").lower()
        if host and host not in ("vk.com", "vk.ru", "away.vk.ru") and not host.endswith((".vk.com", ".vk.ru", ".userapi.com", ".vk-cdn.net")):
            return cand
    return None


def parse_codenrock_api(raw: bytes) -> list[dict]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    out = []
    for c in data.get("contests") or []:
        slug = (c.get("slug") or "").strip()
        name = norm_text(c.get("name") or "")
        if not slug or not name or str(c.get("status") or "").lower() == "finished":
            continue
        ctype = str(c.get("contest_type") or "").strip().lower()
        prizes = norm_text(c.get("prizes") or "")
        desc = strip_html(c.get("description") or "")
        end_reg = c.get("endRegistration") or ""
        ctx = norm_text(f"{desc}. Призовой фонд: {prizes}. Регистрация до {end_reg[:10]}")
        item = {
            "url": normalize_idn_url(f"https://codenrock.com/contests/{slug}"),
            "title": name[:220],
            "context": ctx[:2500],
            "published": _iso_date(c.get("startRegistration")),
            "deadline": _iso_date(end_reg),
            "start_date": _iso_date(c.get("startDate")),
            "end_date": _iso_date(c.get("endDate")),
            "prize_raw": prizes,
            "format": norm_text(c.get("location") or ""),
            "organizer": "Codenrock",
            "source_slug": slug,
            "contest_type": ctype,
            "tags": ["Codenrock"],
        }
        if ctype == "remote":
            item["competition_metrics"] = {"count_scope": "unavailable"}
        else:
            item["stats_url"] = f"https://codenrock.com/api/contests/{slug}/stats"
        out.append(item)
    return out


def parse_codenrock_stats(raw: bytes, contest_type: str) -> dict:
    if (contest_type or "").strip().lower() == "remote":
        return {"count_scope": "unavailable"}
    data = (json.loads(raw.decode("utf-8", errors="replace")).get("data") or {})
    p = int(data.get("participantsCount") or 0)
    t = int(data.get("teamsCount") or 0)
    s = int(data.get("submissionsCount") or 0)
    if p == 0 and t == 0 and s == 0:
        return {"count_scope": "unavailable"}
    return {
        "registered_users": p,
        "active_teams": t,
        "submissions_count": s,
        "count_scope": "exact_teams" if t > 0 else "exact_users",
    }


def parse_leaderid_api(raw: bytes) -> list[dict]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    items = ((data.get("data") or {}).get("_items")) or []
    out = []
    seen = set()
    for it in items:
        eid = it.get("id")
        if not eid or eid in seen:
            continue
        seen.add(eid)
        name = norm_text(it.get("full_name") or "")
        if not name or LEADER_NOISE_RE.search(name):
            continue
        info = strip_html(it.get("info") or "")
        type_id = (it.get("type") or {}).get("id")
        if type_id != 88 and not TOPIC_V2.search(f"{name} {info}"):
            continue
        pcount = ((it.get("stat") or {}).get("participants") or {}).get("count")
        metrics = {"registered_users": int(pcount), "count_scope": "exact_users"} if isinstance(pcount, int) and pcount > 0 else {"count_scope": "unavailable"}
        fmt = "online" if str(it.get("format") or "").lower() == "online" else "offline"
        city = norm_text(it.get("city") or "")
        reg_end = str(it.get("registration_date_end") or "")
        out.append({
            "url": f"https://leader-id.ru/events/{eid}",
            "title": name[:220],
            "context": norm_text(f"{info}. Формат: {fmt}. Город: {city}. Регистрация до {reg_end}")[:2500],
            "published": _iso_date(it.get("registration_date_start")),
            "deadline": _iso_date(reg_end),
            "start_date": _iso_date(it.get("date_start")),
            "end_date": _iso_date(it.get("date_end")),
            "format": fmt,
            "location": city,
            "organizer": "Leader-ID",
            "competition_metrics": metrics,
            "tags": ["Leader-ID"],
        })
    return out


def parse_ods_nextdata(raw: bytes) -> list[dict]:
    soup = BeautifulSoup(raw, "html.parser")
    sc = soup.select_one("script#__NEXT_DATA__")
    if not sc or not sc.string:
        return []
    root = json.loads(sc.string)
    pp = ((root.get("props") or {}).get("pageProps")) or {}
    comps = list(((pp.get("activePageData") or {}).get("competitions")) or [])
    if isinstance(pp.get("competition"), dict):
        comps.append(pp["competition"])
    out = []
    seen = set()
    for c in comps:
        slug = (c.get("slug") or "").strip()
        title = norm_text(c.get("title") or "")
        if not slug or not title or slug in seen or (c.get("status") or {}).get("is_finished"):
            continue
        seen.add(slug)
        hype = sum(int(r.get("count") or 0) for r in (c.get("reactions") or []) if isinstance(r, dict))
        pc = c.get("participants_count")
        tc = c.get("teams_count")
        scnt = c.get("solutions_count")
        metrics = {"count_scope": "unavailable"}
        if tc is not None or pc is not None:
            metrics["registered_users"] = pc
            metrics["active_teams"] = tc
            metrics["submissions_count"] = scnt
            if hype > 0:
                metrics["hype_reactions"] = hype
            metrics["count_scope"] = "exact_teams" if (tc or 0) > 0 else ("exact_users" if (pc or 0) > 0 else "unavailable")
        dates = c.get("dates") or {}
        reward = int(c.get("reward_cash") or 0)
        prize_raw = f"{reward} ₽" if reward > 0 else ""
        out.append({
            "url": normalize_idn_url(f"https://ods.ai/competitions/{slug}"),
            "title": title[:220],
            "context": norm_text(f"ODS ML Competition. {prize_raw} {strip_html(c.get('content') or '')}")[:2500],
            "published": _iso_date(dates.get("start_date")),
            "start_date": _iso_date(dates.get("start_date")),
            "end_date": _iso_date(dates.get("final_date")),
            "deadline": _iso_date(dates.get("final_date")),
            "format": "online",
            "organizer": "ODS.ai",
            "prize_raw": prize_raw,
            "competition_metrics": metrics,
            "tags": ["ML/DS", "ODS"],
        })
    return out


def parse_devpost_api(raw: bytes) -> list[dict]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    out = []
    for h in data.get("hackathons") or []:
        if not h.get("title") or not h.get("url") or h.get("winners_announced") or h.get("invite_only"):
            continue
        if h.get("open_state") not in ("open", "upcoming", None, ""):
            continue
        prize = strip_html(h.get("prize_amount") or "").replace("$ ", "$").replace("₹ ", "₹")
        rc = h.get("registrations_count")
        metrics = {"registered_users": int(rc), "count_scope": "exact_users"} if isinstance(rc, int) and rc > 0 else {"count_scope": "unavailable"}
        loc = norm_text(((h.get("displayed_location") or {}).get("location")) or "")
        out.append({
            "url": normalize_idn_url(h["url"]),
            "title": norm_text(h["title"])[:220],
            "context": norm_text(f"Devpost Hackathon. Organizer: {h.get('organization_name','')}. Prize: {prize}. {h.get('submission_period_dates','')} ({h.get('time_left_to_submission','')}).")[:2500],
            "published": None,
            "format": "online" if loc.lower() == "online" else "offline",
            "location": loc,
            "organizer": norm_text(h.get("organization_name") or ""),
            "prize_raw": prize,
            "competition_metrics": metrics,
            "tags": ["Devpost"],
        })
    return out


def parse_kaggle_rpc(raw: bytes) -> list[dict]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    out = []
    for c in data.get("competitions") or []:
        slug = (c.get("competitionName") or "").strip()
        title = norm_text(c.get("title") or "")
        if not slug or not title:
            continue
        rew = c.get("reward") or {}
        qty = rew.get("quantity") or 0
        prize = f"${int(qty)}" if qty and str(rew.get("id") or "USD").upper() == "USD" else (f"{qty} {rew.get('id','')}" if qty else "")
        teams = c.get("totalTeams")
        joined = c.get("totalJoinedUsers")
        scope = "exact_teams" if (teams or 0) > 0 else ("joined_only" if (joined or 0) > 0 else "unavailable")
        out.append({
            "url": normalize_idn_url(f"https://www.kaggle.com/competitions/{slug}"),
            "title": title[:220],
            "context": norm_text(f"Kaggle ML Competition. Prize: {prize}. {rew.get('clarification','')}. Deadline: {c.get('deadline','')}")[:2500],
            "published": _iso_date(c.get("dateEnabled")),
            "deadline": _iso_date(c.get("deadline")),
            "format": "online",
            "organizer": norm_text(((c.get("organization") or {}).get("name")) or "Kaggle"),
            "prize_raw": prize,
            "competition_metrics": {
                "registered_users": joined,
                "active_teams": teams,
                "active_competitors": c.get("totalCompetitors"),
                "submissions_count": c.get("totalSubmissions"),
                "count_scope": scope,
            },
            "tags": ["ML/DS", "Kaggle"],
        })
    return out


def parse_ctftime_api(raw: bytes) -> list[dict]:
    events = json.loads(raw.decode("utf-8", errors="replace"))
    out = []
    for ev in events if isinstance(events, list) else []:
        link = ev.get("ctftime_url") or ev.get("url") or ""
        title = norm_text(ev.get("title") or "")
        if not title or not link:
            continue
        p = ev.get("participants")
        w = ev.get("weight")
        metrics = {"count_scope": "unavailable"}
        if isinstance(p, int) and p > 0:
            metrics["active_teams"] = p
            metrics["count_scope"] = "exact_teams"
        if isinstance(w, (int, float)) and w > 0:
            metrics["prestige_weight"] = float(w)
        out.append({
            "url": normalize_idn_url(link),
            "title": title[:220],
            "context": norm_text(f"CTF competition (weight {w}). {strip_html(ev.get('description') or '')}")[:2500],
            "published": None,
            "start_date": _iso_date(ev.get("start")),
            "end_date": _iso_date(ev.get("finish")),
            "deadline": _iso_date(ev.get("start")),
            "format": "offline" if ev.get("onsite") else "online",
            "location": norm_text(ev.get("location") or ""),
            "competition_metrics": metrics,
            "tags": ["CTF/ИБ", "CTFtime"],
        })
    return out


def parse_zindi_api(raw: bytes) -> list[dict]:
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    items = parsed.get("data") if isinstance(parsed, dict) else parsed
    out = []
    for it in items or []:
        if not it.get("open") or it.get("is_access_restricted") or not it.get("id") or not it.get("title"):
            continue
        pc = it.get("participations_count")
        metrics = {"registered_users": int(pc), "count_scope": "exact_users"} if isinstance(pc, int) and pc > 0 else {"count_scope": "unavailable"}
        out.append({
            "url": normalize_idn_url(f"https://zindi.africa/competitions/{it['id']}"),
            "title": norm_text(it["title"])[:220],
            "context": norm_text(f"Zindi ML Competition. Prize: {it.get('reward','')}. Dates: {it.get('start_time','')}..{it.get('end_time','')}")[:2500],
            "published": _iso_date(it.get("start_time")),
            "deadline": _iso_date(it.get("end_time")),
            "format": "online",
            "organizer": "Zindi",
            "prize_raw": norm_text(it.get("reward") or ""),
            "competition_metrics": metrics,
            "tags": ["ML/DS", "Zindi"],
        })
    return out


def parse_cups_api(raw: bytes) -> list[dict]:
    data = json.loads(raw.decode("utf-8", errors="replace"))
    out = []
    for c in data.get("results") or []:
        slug = (c.get("slug") or "").strip()
        name = norm_text(c.get("name") or "")
        if not slug or not name:
            continue
        if not c.get("registration_active") and not c.get("registration_till"):
            continue
        rounds = c.get("round_set") or []
        out.append({
            "url": normalize_idn_url(f"https://cups.online/ru/contests/{slug}"),
            "title": name[:220],
            "context": norm_text(f"All Cups ({len(rounds)} этапов). Регистрация до {c.get('registration_till','')}. {strip_html(c.get('description') or '')}")[:2500],
            "published": _iso_date(c.get("registration_from")),
            "deadline": _iso_date(c.get("registration_till")),
            "format": "online",
            "organizer": "All Cups / VK",
            "tags": ["All Cups"],
        })
    return out


def parse_lotva_api(raw: bytes) -> list[dict]:
    """Parses hackathons.lotva.ru OpenAPI HackathonFull schema (R02 §5.1)."""
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    if isinstance(parsed, dict):
        items = parsed.get("hackathons") or parsed.get("items") or parsed.get("data") or []
    else:
        items = parsed if isinstance(parsed, list) else []
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if it.get("isActual") is False:
            continue
        title = norm_text(it.get("name") or it.get("title") or "")
        link = (it.get("url") or it.get("link") or "").strip()
        if not link and it.get("id") is not None:
            link = f"https://hackathons.lotva.ru/hackathons/{it['id']}"
        if not title or not link:
            continue
        prizes = "; ".join(norm_text(str(p)) for p in (it.get("prizes") or []) if str(p).strip())
        pc = it.get("participantCount")
        metrics = {"registered_users": int(pc), "count_scope": "exact_users"} if isinstance(pc, int) and pc > 0 else {"count_scope": "unavailable"}
        out.append({
            "url": normalize_idn_url(link),
            "title": title[:220],
            "context": norm_text(f"Призы: {prizes}. {strip_html(it.get('description') or '')} Регистрация до {it.get('registration_deadline','')}")[:2500],
            "published": None,
            "start_date": _iso_date(it.get("dateStart")),
            "end_date": _iso_date(it.get("dateEnd")),
            "deadline": _iso_date(it.get("registration_deadline")),
            "format": norm_text(it.get("format") or ""),
            "prize_raw": prizes,
            "competition_metrics": metrics,
            "tags": ["Lotva"],
        })
    return out


def parse_mlh_microdata(final_url: str, raw: bytes) -> list[dict]:
    soup = BeautifulSoup(raw, "html.parser")
    out = []
    seen = set()
    for card in soup.select('[itemtype="https://schema.org/Event"], [itemtype="http://schema.org/Event"]'):
        name_el = card.select_one('[itemprop="name"]') or card.select_one("h3,h4")
        name = norm_text(name_el.get_text(" ", strip=True) if name_el else "")
        u_meta = card.select_one('meta[itemprop="url"]')
        ev_url = u_meta.get("content", "") if u_meta else ""
        if not ev_url and card.get("href"):
            ev_url = urljoin(final_url, card["href"])
        if not name or not ev_url:
            continue
        cu = normalize_idn_url(ev_url)
        if cu in seen:
            continue
        seen.add(cu)
        s_meta = card.select_one('meta[itemprop="startDate"]')
        e_meta = card.select_one('meta[itemprop="endDate"]')
        m_meta = card.select_one('meta[itemprop="eventAttendanceMode"]')
        mode = (m_meta.get("content", "") if m_meta else "").lower()
        fmt = "online" if "online" in mode else ("hybrid" if "mixed" in mode else "offline")
        start = _iso_date(s_meta.get("content") if s_meta else None)
        end = _iso_date(e_meta.get("content") if e_meta else None)
        out.append({
            "url": cu,
            "title": name[:220],
            "context": norm_text(f"MLH Hackathon ({fmt}). Dates: {start or ''}..{end or ''}")[:2500],
            "published": None,
            "start_date": start,
            "end_date": end,
            "deadline": start,
            "format": fmt,
            "organizer": "Major League Hacking",
            "tags": ["MLH", "Global"],
        })
    return out


def parse_sitemap_xml(kind: str, raw: bytes) -> list[dict]:
    root = ET.fromstring(raw)
    out = []
    seen = set()
    for u in root.iter():
        if not u.tag.endswith("url"):
            continue
        loc = ""
        lastmod = ""
        for ch in u:
            if ch.tag.endswith("loc"):
                loc = (ch.text or "").strip()
            elif ch.tag.endswith("lastmod"):
                lastmod = (ch.text or "").strip()
        if not loc.startswith(("http://", "https://")):
            continue
        path = urlsplit(loc).path
        if kind == "hacklist_sitemap":
            ok = bool(re.fullmatch(r"/itevents/[^/]+/?", path))
        elif kind == "ict_sitemap":
            ok = "/event/" in path and bool(ICT_HACK_SLUG_RE.search(path))
        else:
            ok = bool(ICT_HACK_SLUG_RE.search(path))
        if not ok:
            continue
        cu = normalize_idn_url(loc)
        if cu in seen:
            continue
        seen.add(cu)
        slug = path.strip("/").rsplit("/", 1)[-1]
        out.append({
            "url": cu,
            "title": norm_text(slug.replace("-", " "))[:220],
            "context": f"Sitemap discovery: {slug}",
            "published": _iso_date(lastmod),
            "source_slug": slug,
        })
    return out


def parse_telegram_v2(raw: bytes, *, strict_ad: bool = False, strict_recap: bool = False) -> list[dict]:
    """Python fallback parity for R05 Telegram v2 parser."""
    soup = BeautifulSoup(raw, "html.parser")
    msgs = soup.select(".tgme_widget_message[data-post]")
    if not msgs:
        raise ValueError("Telegram layout / no messages")
    out = []
    for m in msgs:
        classes = m.get("class") or []
        if "service_message" in classes:
            continue
        dp = DATA_POST_RE.fullmatch((m.get("data-post") or "").strip())
        if not dp:
            continue
        ch, msg_id = dp.group(1), dp.group(2)
        post_url = f"https://t.me/{ch}/{msg_id}"
        body = m.select_one(".tgme_widget_message_text")
        preview = m.select_one("a.tgme_widget_message_link_preview")
        if not body and not preview:
            continue
        txt = norm_text(body.get_text(" ", strip=True)) if body else ""
        if not txt or not TOPIC_V2.search(txt):
            continue
        if AD_SPAM_RE.search(txt):
            low = txt.lower()
            if any(k in low for k in ("gptunnel", "альфа-фан", "промокод", "вакансия дня", "сохраните каналы")) or (strict_ad and not REG_CTA_RE.search(txt)):
                continue
        if WEBINAR_NOISE_RE.search(txt) and not NEW_STAGE_OVERRIDE_RE.search(txt):
            continue
        if FORECAST_PROMO_NOISE_RE.search(txt) and not NEW_STAGE_OVERRIDE_RE.search(txt):
            continue
        if RECAP_V2_RE.search(txt) and not NEW_STAGE_OVERRIDE_RE.search(txt):
            continue
        if strict_recap and "итоги" in txt.lower() and not NEW_STAGE_OVERRIDE_RE.search(txt):
            continue

        stamp = m.select_one("time[datetime]")
        pub = stamp.get("datetime", "")[:10] if stamp else None
        views_raw = norm_text(m.select_one(".tgme_widget_message_views").get_text()) if m.select_one(".tgme_widget_message_views") else ""
        reg_urls, reg_bots = [], []
        for el in m.select(".tgme_widget_message_text a[href], .tgme_widget_message_inline_button[href], a.tgme_widget_message_link_preview[href]"):
            href = (el.get("href") or "").strip()
            if not href.startswith(("http://", "https://")):
                continue
            cu = normalize_idn_url(href)
            host = (urlsplit(cu).hostname or "").lower()
            if host.endswith("controller.bot"):
                continue
            if host == "t.me" and urlsplit(cu).path.strip("/").lower().endswith("bot"):
                if cu not in reg_bots:
                    reg_bots.append(cu)
            elif host not in ("t.me",) and not any(host.endswith(s) for s in SOCIAL_PENALTY_HOSTS):
                if cu not in reg_urls:
                    reg_urls.append(cu)

        raw_lines = [norm_text(x) for x in (body.stripped_strings if body else []) if norm_text(x)]
        title = next(
            (x for x in raw_lines if not BULLET_META_LINE_RE.match(x) and TOPIC_V2.search(x)),
            next((x for x in raw_lines if not BULLET_META_LINE_RE.match(x)), txt),
        )[:220]
        out.append({
            "url": post_url,
            "title": title,
            "context": txt[:2500],
            "published": pub,
            "canonical_channel": ch,
            "views_raw": views_raw,
            "registration_urls": reg_urls[:3],
            "registration_bots": reg_bots[:3],
            "audience_tag": "school_only" if SCHOOL_ONLY_RE.search(txt) else "student_adult",
        })
    return out


def parse_vk_ssr(raw: bytes, slug: str = "") -> list[dict]:
    """Python fallback parity for R05 VK keyless SSR apiPrefetchCache parser."""
    text = raw.decode("utf-8", errors="replace")
    idx = text.find('{"apiPrefetchCache"')
    if idx < 0:
        raise ValueError("vk ssr: apiPrefetchCache marker not found")
    dec = json.JSONDecoder()
    obj, _ = dec.raw_decode(text, idx)
    group_id = 0
    wall_items = []
    for entry in obj.get("apiPrefetchCache") or []:
        meth = entry.get("method")
        resp = entry.get("response")
        if meth == "groups.getById":
            grps = resp.get("groups") if isinstance(resp, dict) else resp
            if isinstance(grps, list) and grps:
                group_id = int(grps[0].get("id") or 0)
        elif meth == "wall.get" and isinstance(resp, dict):
            wall_items = resp.get("items") or []
    out = []
    for it in wall_items:
        owner = int(it.get("owner_id") or (-group_id if group_id else 0))
        post_url = f"https://vk.com/wall{owner}_{it.get('id')}"
        raw_t = html.unescape(it.get("text") or "")
        if not raw_t.strip() and it.get("copy_history"):
            raw_t = html.unescape((it["copy_history"][0] or {}).get("text") or "")
        clean = norm_text(VK_WIKI_LINK_RE.sub(r"\2 (\1)", raw_t))
        if not clean or not TOPIC_V2.search(clean) or RECAP_V2_RE.search(clean):
            continue
        ts = it.get("date")
        pub = dt.datetime.fromtimestamp(int(ts), tz=dt.timezone.utc).date().isoformat() if ts else None
        reg_urls = [normalize_idn_url(m.group(1)) for m in VK_WIKI_LINK_RE.finditer(raw_t)][:3]
        out.append({
            "url": post_url,
            "title": norm_text(raw_t.splitlines()[0] if raw_t.splitlines() else clean)[:220],
            "context": clean[:2500],
            "published": pub,
            "canonical_channel": f"vk/{slug}" if slug else "vk",
            "registration_urls": reg_urls,
        })
    return out


ICT_COMPETITION_RE = re.compile(
    r"хакатон|hackathon|соревнован|чемпионат|кейс-?чемпионат|геймтон|дататон|ctf|цтф|олимпиад|challenge",
    re.I,
)


def parse_ict_nextdata(raw: bytes) -> list[dict]:
    """Parse https://ict.moscow/events/ Next.js __NEXT_DATA__ for IT hackathons & competitions."""
    text = raw.decode("utf-8", errors="ignore")
    m = re.search(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', text, re.S)
    if not m:
        return []
    try:
        nd = json.loads(m.group(1))
    except Exception:
        return []
    days = (((nd.get("props") or {}).get("pageProps") or {}).get("events") or {}).get("items") or []
    out: list[dict] = []
    seen: set[str] = set()
    for day in days:
        if not isinstance(day, dict):
            continue
        for ev in day.get("items") or []:
            if not isinstance(ev, dict) or ev.get("is_hide"):
                continue
            url = (ev.get("url") or "").strip()
            if not url or url in seen:
                continue
            title = norm_text(str(ev.get("title") or ""))
            ev_type = norm_text(str(((ev.get("type") or {}).get("name")) or ""))
            desc = norm_text(strip_html(str(ev.get("short_description") or ev.get("description") or "")))
            if not ICT_COMPETITION_RE.search(f"{title} {ev_type} {desc}"):
                continue
            seen.add(url)
            dr = ev.get("date_range") or {}
            start = _iso_date(dr.get("start"))
            end = _iso_date(dr.get("finish"))
            pub = _iso_date(ev.get("published"))
            org = norm_text(str(((ev.get("organizer") or {}).get("name")) or ""))
            src_url = ((ev.get("source") or {}).get("url") or "").strip()
            ctx_parts = [p for p in [ev_type, org, f"Даты: {start}..{end}" if start else "", desc] if p]
            rec = {
                "url": url,
                "title": title or url,
                "published": pub,
                "event_start": start,
                "event_end": end,
                "context": " | ".join(ctx_parts)[:500],
            }
            if src_url.startswith(("http://", "https://")):
                rec["registration_links"] = [src_url]
            out.append(rec)
    return out


def parse_structured_source(kind: str, final_url: str, raw: bytes, **kwargs) -> list[dict]:
    """Routes structured source kinds to their Python fallback parser."""
    if kind == "codenrock_api":
        return parse_codenrock_api(raw)
    if kind == "leaderid_api":
        return parse_leaderid_api(raw)
    if kind == "ods_nextdata":
        return parse_ods_nextdata(raw)
    if kind == "ict_nextdata":
        return parse_ict_nextdata(raw)
    if kind == "devpost_api":
        return parse_devpost_api(raw)
    if kind == "kaggle_rpc":
        return parse_kaggle_rpc(raw)
    if kind == "ctftime_api":
        return parse_ctftime_api(raw)
    if kind == "zindi_api":
        return parse_zindi_api(raw)
    if kind == "cups_api":
        return parse_cups_api(raw)
    if kind == "lotva_api":
        return parse_lotva_api(raw)
    if kind == "mlh_microdata":
        return parse_mlh_microdata(final_url, raw)
    if kind in ("hacklist_sitemap", "ict_sitemap", "ods_sitemap", "sitemap"):
        return parse_sitemap_xml(kind, raw)
    if kind == "vk_ssr":
        return parse_vk_ssr(raw, slug=kwargs.get("channel_handle", ""))
    if kind == "telegram":
        return parse_telegram_v2(raw, strict_ad=kwargs.get("strict_ad", False), strict_recap=kwargs.get("strict_recap", False))
    raise ValueError(f"unsupported structured kind: {kind}")
