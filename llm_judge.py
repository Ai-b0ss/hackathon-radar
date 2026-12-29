"""LLM-backed semantic judge and cleaner for Hackathon Radar via local GeminiTaskGateway.

- Local mode (`--live`): calls GEMINI_GATEWAY_URL (default OpenAI-compatible local gateway, gemini-web-neon-chat)
  in parallel batches for uncached items and persists verdicts to docs/llm_cache.json.
- Offline/CI mode (default when gateway is unavailable): replays committed docs/llm_cache.json
  deterministically ($0, zero network) so GitHub Actions never overwrites local LLM curation.
- Enforces honest economics: confirmed prize_rub only (zero phantom Bayesian priors when prize
  is absent), and moves non-IT / closed / FSP sport-programming items out of review.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import os
import re
import time
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import scoring

ROOT = Path(__file__).resolve().parent


def _load_dotenv_defaults() -> None:
    env_file = ROOT / ".env"
    if not env_file.is_file():
        return
    try:
        for raw in env_file.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k and k not in os.environ:
                os.environ[k] = v
    except Exception:
        pass


_load_dotenv_defaults()

DEFAULT_GATEWAY_URL = os.environ.get("GEMINI_GATEWAY_URL", "http://127.0.0.1:8765/v1/chat/completions").strip()
DEFAULT_KEY_PATH = Path.home() / "Documents" / "GeminiTaskGateway" / "gateway.key"
DEFAULT_MODEL = "gemini-web-neon-chat"
DEFAULT_CACHE_PATH = ROOT / "docs" / "llm_cache.json"

SYSTEM_PROMPT = (
    "Ты строгий NLU-редактор каталога IT-хакатонов в РФ. Сегодня {today}.\n"
    "Для каждого элемента ты получаешь ПОЛНЫЙ текст страницы события и (если есть) страницы регистрации. "
    "Внимательно анализируй весь текст целиком и верни объект JSON в массиве (СТРОГО JSON-массив без markdown и пояснений):\n"
    '[{{"i": int, "clean_title": str, "is_it_hackathon": bool, "reject_reason": str|null, '
    '"eligibility_quote": str|null, '
    '"reg_status": "open"|"announced"|"closed"|"selection_in_progress"|"unknown", "reg_deadline": "YYYY-MM-DD"|null, '
    '"event_start": "YYYY-MM-DD"|null, '
    '"prize_rub": int|null, "prize_type": "cash"|"gadgets"|"none", '
    '"format": "online"|"offline"|"hybrid"|"unknown", "city": str|null, '
    '"ai_allowed": "yes"|"no_proctored_cp"|"unknown"}}]\n'
    "Правила:\n"
    "- is_it_hackathon=false ТОЛЬКО для статей (Хабр), новостей конференций/недель, стажировок/вакансий, страниц-заглушек ('О хакатоне'), "
    "иностранных очных/санкционных мероприятий не для РФ, битых постов без смысла, страниц 404/заглушек, "
    "а также прокторинговых олимпиад по спортивному программированию с запретом ИИ (например, ФСП, CodeRun: ai_allowed='no_proctored_cp').\n"
    "- Предметная область НЕ важна: любой реальный открытый хакатон, кейс-чемпионат, дататон или конкурс (ИИ, бизнес, логистика, фотоника, полимеры, робототехника, наука и т.д.), где можно применять ИИ для решения и защиты, ОСТАВЛЯЙ (is_it_hackathon=true).\n"
    "- Если на сайте реальный предстоящий IT/AI-хакатон (указана будущая дата/месяц/год, предрегистрация или набор кейсов/команд), "
    "ставь is_it_hackathon=true, reg_status='announced' (или 'open' если регистрация участников открыта) и заполни event_start (можно 1-м числом месяца, например '2027-02-01').\n"
    "- prize_rub бери ТОЛЬКО если сумма явно подтверждена в тексте; НЕ выдумывай приз. Если приз не указан — prize_rub=null, prize_type='none'.\n"
    "- reg_status='closed' если дедлайн регистрации < {today}, или уже идёт проверка отборочных / подведение итогов, или старый архивный лендинг.\n"
    "- city указывай только реальный город очного проведения (не путай Пермь и Екатеринбург).\n"
    "- Профиль участника: студент 1 курса бакалавриата НИТУ МИСИС (Москва), гражданин РФ. "
    "ВАЖНО: участник МОЖЕТ и готов участвовать в региональных и даже очных хакатонах в других городах РФ (Владивосток, Казань, СПб и т.д.), "
    "поэтому НИКОГДА не ставь is_it_hackathon=false просто из-за другого города или очного формата!\n"
    "- Ставь is_it_hackathon=false ТОЛЬКО если в тексте есть ЯВНЫЙ ЗАПРЕТ допуска для нашего профиля:\n"
    "  1) Запрет 1 курса: строго для 2-4 / 3-4 курса, магистратуры, аспирантуры, выпускников, либо строго только для школьников (без студентов вузов).\n"
    "  2) Запрет по региону проживания / резидентству: участвовать могут ТОЛЬКО жители / обучающиеся / резиденты конкретного другого региона РФ "
    "(например: 'Живёте в Калининградской области?', 'только для жителей Краснодарского края / Приамурья / Татарстана' — то есть резидент Москвы/МО не допускается).\n"
    "  3) Вузовский ценз: строго только для студентов другого конкретного вуза (только НГУ/МГУ/ВШЭ/ИТМО и т.п.).\n"
    "- Если банишь по одному из этих запретов, ОБЯЗАТЕЛЬНО приведи дословную короткую цитату запрета из текста в поле eligibility_quote.\n"
    "- Если форма регистрации закрыта или в тексте указана прошедшая дата (например, до 11 ноября) или сломанный таймер (NaN/aN) — ставь reg_status='closed'."
)


def content_hash(item: dict[str, Any]) -> str:
    raw = "|".join([
        "v3_fulltext_nlu_restrictions",
        str(item.get("title") or ""),
        str(item.get("deadline") or ""),
        str(item.get("prize_display") or ""),
        str(item.get("evidence_excerpt") or "")[:650],
    ])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_cache(cache_path: Path = DEFAULT_CACHE_PATH) -> dict[str, dict[str, Any]]:
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(cache: dict[str, dict[str, Any]], cache_path: Path = DEFAULT_CACHE_PATH) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(cache, ensure_ascii=False, indent=2), encoding="utf-8")


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _gateway_available(key_path: Path = DEFAULT_KEY_PATH) -> str | None:
    if not key_path.is_file():
        return None
    try:
        key = key_path.read_text(encoding="utf-8").strip()
        if not key:
            return None
        parsed = urlsplit(os.environ.get("GEMINI_GATEWAY_URL", DEFAULT_GATEWAY_URL).strip() or DEFAULT_GATEWAY_URL)
        health_url = f"{parsed.scheme or 'http'}://{parsed.netloc}/health"
        req = urllib.request.Request(health_url)
        with _LOCAL_OPENER.open(req, timeout=3) as r:
            h = json.loads(r.read().decode("utf-8"))
            return key if h.get("ok") else None
    except Exception:
        return None


MAX_LLM_TEXT_CHARS = 10000
MAX_BATCH_USER_CHARS = 22000


def _html_to_clean_text(raw: bytes) -> str:
    txt = raw.decode("utf-8", errors="replace")
    txt = re.sub(r"(?is)<(script|style|noscript|svg|head)[^>]*>.*?</\1>", " ", txt)
    txt = re.sub(r"(?s)<[^>]+>", " ", txt)
    txt = re.sub(r"&nbsp;|&#160;", " ", txt)
    txt = re.sub(r"&amp;", "&", txt)
    txt = re.sub(r"&quot;", '"', txt)
    txt = re.sub(r"&lt;", "<", txt)
    txt = re.sub(r"&gt;", ">", txt)
    return re.sub(r"\s+", " ", txt).strip()


def _fetch_url_text(url: str, timeout: int = 8) -> str:
    if not url or not url.startswith(("http://", "https://")):
        return ""
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
            },
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ctype = (r.headers.get("Content-Type") or "").lower()
            if "pdf" in ctype or "image" in ctype or "octet-stream" in ctype:
                return ""
            raw = r.read(350_000)
        return _html_to_clean_text(raw)
    except Exception:
        return ""


def _build_full_text_for_llm(item: dict[str, Any], *, fetch_live: bool = True, max_chars: int = MAX_LLM_TEXT_CHARS) -> str:
    parts: list[str] = []
    base = str(item.get("evidence_full") or item.get("evidence_excerpt") or "").strip()
    if base:
        parts.append(base)
    if fetch_live:
        urls_to_try: list[str] = []
        u = str(item.get("url") or "").strip()
        if u and len(base) < 4000 and "t.me/" not in u:
            urls_to_try.append(u)
        for rl in (item.get("registration_links") or [])[:2]:
            rl_s = str(rl or "").strip()
            if rl_s and rl_s not in urls_to_try and "t.me/" not in rl_s:
                urls_to_try.append(rl_s)
        for target_u in urls_to_try:
            fetched = _fetch_url_text(target_u)
            if fetched and len(fetched) > 120:
                parts.append(f"[PAGE {target_u}]: {fetched[:7000]}")
    combined = "\n\n".join(parts)
    return combined[:max_chars]


def _call_gateway_batch(
    batch: list[tuple[int, dict[str, Any]]],
    *,
    api_key: str,
    today: dt.date,
    model: str = DEFAULT_MODEL,
    gateway_url: str = DEFAULT_GATEWAY_URL,
) -> list[dict[str, Any]]:
    payload_items = [
        {
            "i": idx,
            "title": x.get("title"),
            "url": x.get("url"),
            "published": x.get("published"),
            "extracted_deadline": x.get("deadline"),
            "extracted_prize": x.get("prize_display"),
            "event_start": x.get("event_start"),
            "event_end": x.get("event_end"),
            "reg_checks": [((rc.get("status") or "") + ": " + " ".join(rc.get("evidence") or [])[:180]) for rc in (x.get("registration_checks") or [])[:2]],
            "full_page_text": (x.pop("_llm_full_text", None) or _build_full_text_for_llm(x, fetch_live=False))[:MAX_LLM_TEXT_CHARS],
        }
        for idx, x in batch
    ]
    body = json.dumps(
        {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT.format(today=today.isoformat())},
                {"role": "user", "content": json.dumps(payload_items, ensure_ascii=False)},
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        gateway_url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    with _LOCAL_OPENER.open(req, timeout=150) as r:
        resp = json.loads(r.read().decode("utf-8"))
    content = resp["choices"][0]["message"]["content"]
    m = re.search(r"\[.*\]", content, re.S)
    if not m:
        raise ValueError(f"No JSON array in LLM response: {content[:240]}")
    parsed = json.loads(m.group(0))
    if not isinstance(parsed, list):
        raise ValueError("LLM response is not a JSON list")
    return parsed


def _cap_score_with_quantiles(item: dict[str, Any], cap: float) -> float:
    """Cap rank_score at `cap` while preserving HGB-LCB quantile monotonicity.

    Guarantees 0 <= score_ci_low <= rank_score <= score_median <= score_ucb <= score_ci_high <= 100
    and keeps `roi_breakdown["quantiles"]` + `roi_breakdown["tier"]` synchronized.
    """
    old_score = float(item.get("rank_score") or 0.0)
    new_score = round(max(0.0, min(old_score, cap)), 2)
    scale = (new_score / old_score) if (old_score > 1e-6 and new_score < old_score) else 1.0

    def _scaled(key: str, default: float) -> float:
        raw = item.get(key)
        val = float(raw) if raw is not None else default
        return round(max(0.0, min(100.0, val * scale)), 2)

    ci_low = min(new_score, _scaled("score_ci_low", new_score))
    median = max(new_score, _scaled("score_median", new_score))
    ucb = max(median, _scaled("score_ucb", median))
    ci_high = max(ucb, _scaled("score_ci_high", ucb))

    item["rank_score"] = new_score
    item["roi_score"] = int(round(new_score))
    item["score_ci_low"] = ci_low
    item["score_median"] = median
    item["score_ucb"] = ucb
    item["score_ci_high"] = ci_high

    rb = item.get("roi_breakdown")
    if isinstance(rb, dict):
        q = rb.get("quantiles")
        if isinstance(q, dict):
            q["ci_low_05"] = ci_low
            q["rank_lcb"] = new_score
            q["median_50"] = median
            q["ucb"] = ucb
            q["ci_high_95"] = ci_high
    return new_score


def _apply_honest_no_prior_economics(item: dict[str, Any], verdict: dict[str, Any]) -> None:
    """Enforce zero phantom Bayesian prize priors when prize_rub is absent."""
    prize_rub = verdict.get("prize_rub")
    prize_type = verdict.get("prize_type") or "none"
    reg_status = verdict.get("reg_status") or "unknown"

    if prize_rub is None or prize_type == "none":
        item["prize_rub"] = None
        item["has_prize"] = False
        item["prize_type"] = "none"
        item["is_cash_prize"] = False
        item["prize_display"] = None

        # Cap score honestly: no confirmed prize must NEVER outrank confirmed cash/gadget hackathons
        cap = 26.0 if reg_status == "open" else (20.0 if reg_status == "announced" else 16.0)
        _cap_score_with_quantiles(item, cap)
        item["profit_score"] = 0
        if item.get("tier") in ("S", "A", "B"):
            item["tier"] = "C"

        exp = item.get("explanation")
        if isinstance(exp, dict):
            ec = exp.get("economics")
            if isinstance(ec, dict):
                ec["prize_raw_rub"] = None
                ec["prize_kind"] = "none"
                ec["prize_per_track_rub"] = None
                ec["prize_soft_capped_rub"] = 0
                ec["non_cash_career_rub"] = 0
                ec["ev_point_rub_per_hour"] = 0.0
                ec["ev_risk_adj_rub_per_hour"] = 0.0
            dl_note = f"дедлайн {item['deadline']}" if item.get("deadline") else "дедлайн не указан"
            status_note = "регистрация открыта" if reg_status == "open" else ("анонсирован" if reg_status == "announced" else "статус регистрации не подтверждён")
            exp["summary_ru"] = f"Без подтверждённого приза (C): {status_note}, {dl_note}"
            warns = list(exp.get("warnings") or [])
            warns = [w for w in warns if "байесовский приор" not in w.lower()]
            if "Призовой фонд не указан (оценка без выдуманного приора)" not in warns:
                warns.insert(0, "Призовой фонд не указан (оценка без выдуманного приора)")
            exp["warnings"] = warns

        rb = item.get("roi_breakdown")
        if isinstance(rb, dict):
            rb["tier"] = item["tier"]
            do = rb.get("data_origin")
            if isinstance(do, dict):
                do["prize"] = "none_verified_by_llm"
    else:
        item["prize_rub"] = int(prize_rub)
        item["has_prize"] = True
        if prize_type == "gadgets":
            item["prize_type"] = "in_kind_gadgets"
            item["is_cash_prize"] = False
            item["prize_display"] = scoring.format_prize(int(prize_rub), "in_kind_gadgets")
        else:
            item["prize_type"] = "cash"
            item["is_cash_prize"] = True
            item["prize_display"] = scoring.format_prize(int(prize_rub), None)

    if reg_status == "unknown" and not item.get("deadline"):
        # Downrank undated unknown-status items cleanly below confirmed open ones
        _cap_score_with_quantiles(item, 19.0)
        if item.get("tier") in ("S", "A", "B"):
            item["tier"] = "C"
        rb = item.get("roi_breakdown")
        if isinstance(rb, dict):
            rb["tier"] = item["tier"]


def _apply_format_and_city_tags(item: dict[str, Any], verdict: dict[str, Any]) -> None:
    fmt = verdict.get("format")
    city = (verdict.get("city") or "").strip() or None
    if fmt in ("online", "offline", "hybrid"):
        item["format_mode"] = fmt
    tags = [t for t in (item.get("tags") or []) if not (t in ("Онлайн", "Очно", "Гибрид") or t.startswith("Очно:") or t.startswith("Гибрид:"))]
    if fmt == "online":
        tags.append("Онлайн")
    elif fmt == "offline":
        tags.append(f"Очно: {city}" if city else "Очно")
    elif fmt == "hybrid":
        tags.append(f"Гибрид: {city}" if city else "Гибрид")
    if verdict.get("ai_allowed") == "no_proctored_cp":
        tags.append("Без ИИ / ФСП")
    item["tags"] = list(dict.fromkeys(tags))[:6]



SOFT_404_RE = re.compile(
    r"(?:страница\s+не\s+найдена|page\s+not\s+found|ссылка\s+устарела|ошибка\s+404|\b404\s+not\s+found\b)",
    re.I,
)
CLOSED_FORM_RE = re.compile(
    r"(?:регистрация[^.]{0,60}закрыт|больше\s+не\s+принимает\s+ответ|no\s+longer\s+accepting\s+responses|при[её]м\s+заявок\s+(?:закрыт|заверш[её]н))",
    re.I,
)


def _hard_reject_reason(item: dict[str, Any], verdict: dict[str, Any], today: dt.date) -> str | None:
    """Deterministic guard against soft-404s, closed registration forms, past deadlines, and undated zombies."""
    blob_parts = [
        str(item.get("title") or ""),
        str(item.get("evidence_excerpt") or ""),
    ]
    for rc in item.get("registration_checks") or []:
        if isinstance(rc, dict):
            if rc.get("registration_status") == "closed":
                return "closed_registration_form"
            blob_parts.append(str(rc.get("title") or ""))
            blob_parts.extend(str(e) for e in (rc.get("evidence") or []))
    blob = " ".join(blob_parts)
    if SOFT_404_RE.search(blob):
        return "soft_404_page"
    if CLOSED_FORM_RE.search(blob):
        return "closed_registration_form"

    # Past deadline check
    dl_str = str(item.get("deadline") or verdict.get("reg_deadline") or "")[:10]
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", dl_str):
        try:
            if dt.date.fromisoformat(dl_str) < today:
                return f"deadline_passed:{dl_str}"
        except ValueError:
            pass

    # For RU items: require either a confirmed future date (deadline/event_start/event_end >= today)
    # or an explicitly verified open/announced registration status
    if item.get("ru_payout_eligible", True) is not False:
        future_date = False
        for ds_raw in (
            item.get("deadline"),
            item.get("event_start"),
            item.get("event_end"),
            verdict.get("reg_deadline"),
            verdict.get("event_start"),
        ):
            ds = str(ds_raw or "")[:10]
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", ds):
                try:
                    if dt.date.fromisoformat(ds) >= today:
                        future_date = True
                except ValueError:
                    pass
        reg_st = str(verdict.get("reg_status") or "unknown")
        if (not future_date) and reg_st not in ("open", "announced"):
            return "undated_unverified_zombie"
    return None


def _is_borderline_noise_candidate(item: dict[str, Any]) -> bool:
    """Return True if a filtered_noise item is a plausible upcoming hackathon worth LLM verification."""
    if item.get("llm_rejected"):
        return False
    if item.get("ru_payout_eligible", True) is False:
        return False
    if item.get("state") == "closed" or item.get("has_conflict_ended"):
        return False
    url = str(item.get("url") or "")
    if scoring.NON_EVENT_PATH_RE.search(url):
        return False
    blob = f"{item.get('title') or ''} {item.get('evidence_excerpt') or ''}"
    if SOFT_404_RE.search(blob) or CLOSED_FORM_RE.search(blob):
        return False
    gate = ((item.get("explanation") or {}).get("gate") or {}) if isinstance(item.get("explanation"), dict) else {}
    p_active = gate.get("p_active")
    p_fit = gate.get("p_fit")
    if p_active is not None and float(p_active) < 0.35:
        return False
    if p_fit is not None and float(p_fit) < 0.50:
        return False
    return True


def _apply_verdict_metadata(item: dict[str, Any], entry: dict[str, Any], verdict: dict[str, Any], model: str) -> None:
    item["llm_verdict"] = {
        "model": entry.get("model", model),
        "judged_at": entry.get("judged_at"),
        "is_it_hackathon": verdict.get("is_it_hackathon"),
        "reg_status": verdict.get("reg_status"),
        "ai_allowed": verdict.get("ai_allowed"),
        "reject_reason": verdict.get("reject_reason"),
        "eligibility_quote": verdict.get("eligibility_quote"),
    }
    if verdict.get("clean_title"):
        item["title"] = str(verdict["clean_title"])[:220]
    if verdict.get("reg_deadline"):
        item["deadline"] = str(verdict["reg_deadline"])[:10]
    if verdict.get("event_start") and not item.get("event_start"):
        item["event_start"] = str(verdict["event_start"])[:10]


def curate_catalog(
    catalog: dict[str, Any],
    *,
    today: dt.date | None = None,
    live: bool = True,
    cache_path: Path = DEFAULT_CACHE_PATH,
    model: str = DEFAULT_MODEL,
    batch_size: int = 8,
    max_workers: int = 3,
) -> dict[str, Any]:
    today = today or dt.date.today()
    cache = load_cache(cache_path)
    review = list(catalog.get("review") or [])
    noise = list(catalog.get("filtered_noise") or [])

    # Determine which RU-eligible review AND borderline filtered_noise items need fresh LLM judgement
    to_judge: list[tuple[int, dict[str, Any], str, str]] = []
    seen_judge_urls: set[str] = set()
    next_idx = 0

    def _enqueue_if_needed(item: dict[str, Any]) -> None:
        nonlocal next_idx
        url = str(item.get("canonical_key") or item.get("url") or "")
        if not url or url in seen_judge_urls:
            return
        ch = content_hash(item)
        cached = cache.get(url)
        if cached and cached.get("content_hash") == ch and cached.get("verdict"):
            return
        seen_judge_urls.add(url)
        to_judge.append((next_idx, item, url, ch))
        next_idx += 1

    for item in review:
        if item.get("ru_payout_eligible", True) is False:
            continue
        _enqueue_if_needed(item)

    borderline_noise_count = 0
    for item in noise:
        if _is_borderline_noise_candidate(item):
            borderline_noise_count += 1
            _enqueue_if_needed(item)

    api_key = _gateway_available() if (live and to_judge) else None
    llm_called = 0
    llm_errors: list[str] = []

    if api_key and to_judge:
        # Pre-fetch full page texts in parallel and pack batches under gateway char limit
        with cf.ThreadPoolExecutor(max_workers=6) as pex:
            full_texts = list(pex.map(lambda t: _build_full_text_for_llm(t[1], fetch_live=True), to_judge))
        for (_, item, _, _), ft in zip(to_judge, full_texts):
            item["_llm_full_text"] = ft
        batches: list[list[tuple[int, dict[str, Any]]]] = []
        cur_batch: list[tuple[int, dict[str, Any]]] = []
        cur_chars = 0
        for idx, item, _, _ in to_judge:
            est = len(item.get("_llm_full_text") or "") + 350
            if cur_batch and (len(cur_batch) >= batch_size or cur_chars + est > MAX_BATCH_USER_CHARS):
                batches.append(cur_batch)
                cur_batch = []
                cur_chars = 0
            cur_batch.append((idx, item))
            cur_chars += est
        if cur_batch:
            batches.append(cur_batch)
        by_idx = {idx: (url, ch) for idx, _, url, ch in to_judge}
        with cf.ThreadPoolExecutor(max_workers=max_workers) as ex:
            futs = [
                ex.submit(_call_gateway_batch, b, api_key=api_key, today=today, model=model)
                for b in batches
            ]
            for fut in cf.as_completed(futs):
                try:
                    for v in fut.result():
                        v_idx = v.get("i")
                        if v_idx in by_idx:
                            u, ch = by_idx[v_idx]
                            cache[u] = {
                                "content_hash": ch,
                                "judged_at": today.isoformat(),
                                "model": model,
                                "verdict": v,
                            }
                            llm_called += 1
                except Exception as exc:
                    llm_errors.append(str(exc)[:240])
        save_cache(cache, cache_path)

    kept_review: list[dict[str, Any]] = []
    kept_noise: list[dict[str, Any]] = []
    rejected_count = 0
    rescued_count = 0
    applied_count = 0

    for item in review:
        url = str(item.get("canonical_key") or item.get("url") or "")
        entry = cache.get(url)
        verdict = entry.get("verdict") if isinstance(entry, dict) else None
        if not verdict:
            kept_review.append(item)
            continue

        applied_count += 1
        _apply_verdict_metadata(item, entry, verdict, model)

        is_it = bool(verdict.get("is_it_hackathon", True))
        reg_st = str(verdict.get("reg_status") or "unknown")
        hard_reason = _hard_reject_reason(item, verdict, today)
        if (not is_it) or reg_st in ("closed", "selection_in_progress") or hard_reason:
            if hard_reason and not item["llm_verdict"].get("reject_reason"):
                item["llm_verdict"]["reject_reason"] = hard_reason
            item["state"] = "closed" if reg_st in ("closed", "selection_in_progress") else "not_competition"
            item["tier"] = "filtered_noise"
            item["llm_rejected"] = True
            kept_noise.append(item)
            rejected_count += 1
            continue

        _apply_format_and_city_tags(item, verdict)
        _apply_honest_no_prior_economics(item, verdict)
        kept_review.append(item)

    review_keys = {str(x.get("canonical_key") or x.get("url") or "") for x in kept_review}
    for item in noise:
        url = str(item.get("canonical_key") or item.get("url") or "")
        entry = cache.get(url)
        verdict = entry.get("verdict") if isinstance(entry, dict) else None
        if not verdict or not _is_borderline_noise_candidate(item):
            kept_noise.append(item)
            continue

        applied_count += 1
        _apply_verdict_metadata(item, entry, verdict, model)
        is_it = bool(verdict.get("is_it_hackathon", False))
        reg_st = str(verdict.get("reg_status") or "unknown")
        hard_reason = _hard_reject_reason(item, verdict, today)
        if is_it and reg_st not in ("closed", "selection_in_progress") and not hard_reason and url not in review_keys:
            item["state"] = "review"
            item["llm_rescued"] = True
            item["llm_rejected"] = False
            if item.get("tier") == "filtered_noise":
                item["tier"] = "B" if (verdict.get("prize_rub") and reg_st == "open") else "C"
            exp = item.get("explanation")
            if isinstance(exp, dict):
                gate = exp.get("gate")
                if isinstance(gate, dict):
                    gate["passed"] = True
                warns = list(exp.get("warnings") or [])
                exp["warnings"] = [w for w in warns if "Низкая вероятность реального конкурса" not in w]
            _apply_format_and_city_tags(item, verdict)
            _apply_honest_no_prior_economics(item, verdict)
            kept_review.append(item)
            review_keys.add(url)
            rescued_count += 1
        else:
            if hard_reason and not item["llm_verdict"].get("reject_reason"):
                item["llm_verdict"]["reject_reason"] = hard_reason
            item["llm_rejected"] = True
            kept_noise.append(item)

    kept_review.sort(
        key=lambda x: (
            1 if x.get("ru_payout_eligible", True) is not False else 0,
            float(x.get("rank_score") or 0.0),
        ),
        reverse=True,
    )

    catalog["review"] = kept_review
    catalog["review_count"] = len(kept_review)
    catalog["filtered_noise"] = kept_noise
    catalog["filtered_noise_count"] = len(kept_noise)
    catalog["llm_judge"] = {
        "model": model,
        "today": today.isoformat(),
        "live_mode": bool(api_key),
        "newly_judged": llm_called,
        "cache_applied": applied_count,
        "rejected_to_noise": rejected_count,
        "rescued_from_noise": rescued_count,
        "borderline_noise_candidates": borderline_noise_count,
        "errors": llm_errors,
    }
    return catalog

def main() -> None:
    ap = argparse.ArgumentParser(description="Curate docs/catalog.json via local GeminiTaskGateway")
    ap.add_argument("--catalog", default=str(ROOT / "docs" / "catalog.json"))
    ap.add_argument("--cache", default=str(DEFAULT_CACHE_PATH))
    ap.add_argument("--offline", action="store_true", help="Replay docs/llm_cache.json only (no gateway calls)")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    args = ap.parse_args()

    cat_path = Path(args.catalog)
    catalog = json.loads(cat_path.read_text(encoding="utf-8"))
    t0 = time.monotonic()
    updated = curate_catalog(
        catalog,
        live=not args.offline,
        cache_path=Path(args.cache),
        model=args.model,
    )
    cat_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
    meta = updated["llm_judge"]
    print(
        f"LLM Judge done in {time.monotonic() - t0:.1f}s | "
        f"live={meta['live_mode']} newly_judged={meta['newly_judged']} "
        f"applied={meta['cache_applied']} rejected={meta['rejected_to_noise']} "
        f"review={updated['review_count']}"
    )


if __name__ == "__main__":
    main()
