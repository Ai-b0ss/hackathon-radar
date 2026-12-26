"""Smart Telegram alerting, anti-spam state machine, and static digest generator.

Secrets remain strictly in the runner environment and are redacted from all logs/errors.
Supports both v2 HGB-LCB + EventCluster catalogs and legacy v1 catalogs transparently.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import math
import os
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

DEFAULT_CATALOG_PATH = Path("docs/catalog.json")
DEFAULT_HEALTH_PATH = Path("docs/health.json")
DEFAULT_DIGEST_PATH = Path("docs/digest.md")
DEFAULT_STATE_PATH = Path("state/notify_state.json")
DEFAULT_SITE_URL = "https://ai-b0ss.github.io/hackathon-radar/"

TELEGRAM_UTF16_LIMIT = 3900
STATE_TTL_DAYS = 90
DEFAULT_COOLDOWN_HOURS = 20.0
DEFAULT_UPGRADE_COOLDOWN_HOURS = 48.0
DEFAULT_MAX_ALERTS = 8
DEFAULT_MIN_CONFIDENCE = 0.55

BUCKET_PRIORITY: dict[str, int] = {
    "dl_24h": 0,
    "dl_72h": 1,
    "initial_high_roi": 2,
    "material_upgrade": 3,
}

BUCKET_SUBSUMPTION: dict[str, frozenset[str]] = {
    "dl_24h": frozenset({"dl_24h", "dl_72h", "initial_high_roi"}),
    "dl_72h": frozenset({"dl_72h", "initial_high_roi"}),
    "initial_high_roi": frozenset({"initial_high_roi"}),
    "material_upgrade": frozenset({"material_upgrade", "initial_high_roi"}),
}

BUCKET_LABELS_RU: dict[str, tuple[str, str]] = {
    "dl_24h": ("🔥", "Срочный дедлайн (≤24ч)"),
    "dl_72h": ("⏰", "Скоро дедлайн (≤72ч)"),
    "initial_high_roi": ("💎", "Высокий ROI / приоритетные события"),
    "material_upgrade": ("📈", "Существенное обновление условий"),
}

TRACKING_PARAMS_EXACT = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "gbraid",
        "wbraid",
        "yclid",
        "ysclid",
        "etext",
        "erid",
        "ybaip",
        "clid",
        "rb_clickid",
        "srsltid",
        "mc_cid",
        "mc_eid",
        "ref",
        "referrer",
        "from",
        "partner",
        "vk_ref",
        "tg",
        "share",
        "amp",
        "embed",
        "single",
        "comment",
        "oc",
        "utf",
    }
)
TRACKING_PARAM_PREFIXES = ("utm_", "roistat", "_openstat", "ym_")

SIG_STOPWORDS = frozenset(
    {
        "хакатон",
        "hackathon",
        "конкурс",
        "чемпионат",
        "соревнование",
        "соревнования",
        "всероссийский",
        "международный",
        "студенческий",
        "онлайн",
        "очный",
        "открыт",
        "открыта",
        "регистрация",
        "прием",
        "приём",
        "заявок",
        "на",
        "по",
        "от",
        "для",
        "и",
        "в",
        "с",
        "the",
        "for",
        "and",
        "2025",
        "2026",
        "2027",
        "2028",
    }
)

LEGACY_RETRO_NOISE_RE = re.compile(
    r"(?:подводим\s+итоги|подведены\s+итоги|итоги\s+(?:хакатона|конкурса|соревнования)"
    r"|церемони[яи]\s+награждения|стали\s+(?:победителями|приз[её]рами)"
    r"|серебряные\s+приз[её]ры|золотые\s+приз[её]ры|мероприятие\s+завершено"
    r"|хакатон\s+завершился|финал\s+(?:состоялся|прош[её]л)|решения\s+вышли\s+на\s+проектную"
    r"|фотогалерея|/photo\b)",
    re.I,
)

TOKEN_RE = re.compile(r"bot\d+:[A-Za-z0-9_-]+")
WHITESPACE_RE = re.compile(r"\s+")


def norm_ws(value: Any) -> str:
    if value is None:
        return ""
    return WHITESPACE_RE.sub(" ", str(value)).strip()


def utf16_len(text: str) -> int:
    """Return length in UTF-16 code units (Telegram Bot API measurement unit)."""
    return len(text.encode("utf-16-le")) // 2


def safe_url(raw_url: Any) -> str | None:
    """Allow only public http/https URLs without control characters."""
    if not isinstance(raw_url, str):
        return None
    cleaned = raw_url.strip()
    if not cleaned or any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        return None
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path, parsed.query, parsed.fragment))


def redact_secrets(message: str, token: str | None = None) -> str:
    """Scrub Telegram bot tokens from any error or diagnostic text."""
    out = TOKEN_RE.sub("bot<REDACTED>", str(message))
    if token:
        out = out.replace(token, "<REDACTED>")
    return out


def canonicalize_url_key(raw_url: str) -> str:
    """Deterministic URL key matching R08 canonicalization rules."""
    unescaped = html.unescape(html.unescape(raw_url or "")).strip()
    try:
        parsed = urlsplit(unescaped)
    except ValueError:
        return unescaped.lower()
    host = parsed.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    if host in ("telegram.me", "telegram.dog"):
        host = "t.me"
    if host in ("m.vk.com", "mobile.vk.com"):
        host = "vk.com"
    path = re.sub(r"/{2,}", "/", parsed.path or "/")
    if host == "t.me":
        m_tg = re.fullmatch(r"/(?:s/)?([^/]+)/(\d+)/?", path, re.I)
        if m_tg:
            chan = m_tg.group(1).lower()
            if chan == "hackathonlist":
                chan = "hackathons"
            path = f"/{chan}/{m_tg.group(2)}"
    elif host == "networkly.app":
        m_net = re.fullmatch(r"/(?:en|ru)/event/[^/]+_(\d+)/?", path, re.I)
        if m_net:
            path = f"/event/{m_net.group(1)}"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    kept_q: list[tuple[str, str]] = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=False):
        kl = k.lower()
        if kl.startswith("amp;"):
            kl = kl[4:]
        if kl in TRACKING_PARAMS_EXACT or kl.startswith(TRACKING_PARAM_PREFIXES):
            continue
        if host == "t.me" and kl in ("before", "after"):
            continue
        kept_q.append((kl, v))
    kept_q.sort()
    query_str = urlencode(kept_q)
    return f"{host}{path}" + (f"?{query_str}" if query_str else "")


def parse_iso_date(raw: Any) -> dt.date | None:
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if len(raw) < 10:
        return None
    try:
        return dt.date.fromisoformat(raw[:10])
    except ValueError:
        return None


def parse_iso_datetime(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def format_rub_compact(amount: float | int | None) -> str:
    if amount is None or amount <= 0:
        return "—"
    val = float(amount)
    if val >= 1_000_000:
        mln = val / 1_000_000.0
        txt = f"{mln:.1f}".rstrip("0").rstrip(".")
        return f"{txt} млн ₽"
    if val >= 1_000:
        k = val / 1_000.0
        txt = f"{k:.0f}" if k >= 100 else f"{k:.1f}".rstrip("0").rstrip(".")
        return f"{txt} тыс. ₽"
    return f"{int(round(val))} ₽"


def _infer_format_mode(raw: dict[str, Any]) -> str:
    explicit = raw.get("format_mode")
    if isinstance(explicit, str) and explicit in ("online", "offline", "hybrid", "unknown"):
        return explicit
    tags = [str(t).lower() for t in (raw.get("tags") or [])]
    has_on = any("онлайн" in t or "online" in t for t in tags)
    has_off = any("очн" in t or "offline" in t for t in tags)
    has_hyb = any("гибрид" in t or "hybrid" in t for t in tags)
    if has_hyb or (has_on and has_off):
        return "hybrid"
    if has_on:
        return "online"
    if has_off:
        return "offline"
    return "unknown"


def format_mode_ru(mode: str) -> str:
    return {
        "online": "Онлайн",
        "offline": "Очно",
        "hybrid": "Гибрид",
        "unknown": "Не указан",
    }.get(mode, "Не указан")


def _extract_domain(url: str) -> str:
    try:
        host = urlsplit(url).netloc.lower()
        return host[4:] if host.startswith("www.") else host
    except ValueError:
        return ""


def normalize_alert_item(raw: dict[str, Any], today: dt.date) -> dict[str, Any]:
    """Normalize either a v2 (R06+R08) or legacy v1 catalog record into a unified dict."""
    explanation = raw.get("explanation") if isinstance(raw.get("explanation"), dict) else None
    is_v2 = bool(raw.get("model_version") and explanation is not None)

    title = norm_ws(raw.get("title")) or "Без названия"
    url = safe_url(raw.get("url")) or ""
    evidence = norm_ws(raw.get("evidence_excerpt") or raw.get("evidence") or "")
    state = str(raw.get("state") or "review")

    deadline_str = raw.get("deadline") if isinstance(raw.get("deadline"), str) else None
    dl_date = parse_iso_date(deadline_str)
    if dl_date is None:
        deadline_str = None
    days_left = (dl_date - today).days if dl_date is not None else None

    if isinstance(raw.get("rollover_risk"), bool):
        rollover_risk = raw["rollover_risk"]
    elif dl_date is not None and dl_date.year > today.year and days_left is not None and days_left > 75:
        combined_txt = f"{title} {evidence}"
        rollover_risk = str(dl_date.year) not in combined_txt
    else:
        rollover_risk = False

    has_conflict_ended = bool(raw.get("has_conflict_ended", False))
    reg_links = [u for u in (safe_url(x) for x in (raw.get("registration_links") or [])) if u]
    detail_error = raw.get("detail_error")

    gate = (explanation or {}).get("gate") if isinstance((explanation or {}).get("gate"), dict) else {}
    econ = (explanation or {}).get("economics") if isinstance((explanation or {}).get("economics"), dict) else {}
    unc = (explanation or {}).get("uncertainty") if isinstance((explanation or {}).get("uncertainty"), dict) else {}

    if is_v2:
        rank_score = float(raw.get("rank_score", raw.get("roi_score", 0.0)) or 0.0)
        score_median = float(raw.get("score_median", rank_score) or rank_score)
        score_ucb = float(raw.get("score_ucb", rank_score) or rank_score)
        ci_low = float(raw.get("score_ci_low", max(0.0, rank_score - 10.0)) or 0.0)
        ci_high = float(raw.get("score_ci_high", min(100.0, rank_score + 10.0)) or 100.0)
        confidence = float(raw.get("confidence", 0.5) or 0.5)
        v_gate = float(gate.get("v_gate", 0.0 if raw.get("tier") == "filtered_noise" else 0.75))
        tier = str(raw.get("tier") or ("filtered_noise" if v_gate < 0.25 else "C"))

        prize_raw = econ.get("prize_raw_rub", raw.get("prize_rub"))
        prize_raw_rub = float(prize_raw) if prize_raw is not None else None
        prize_per_track = econ.get("prize_per_track_rub", prize_raw_rub)
        prize_per_track_rub = float(prize_per_track) if prize_per_track is not None else None
        prize_kind = str(econ.get("prize_kind") or "cash")
        n_tracks = int(econ.get("n_tracks") or 1)
        est_teams = float(econ.get("est_teams_per_track") or 60.0)
        teams_observed = bool(econ.get("teams_observed", False))
        win_prob_top3 = float(econ.get("win_prob_top3") or min(0.85, 3.0 / max(4.0, est_teams)))
        ev_risk_adj_raw = econ.get("ev_risk_adj_rub_per_hour")
        ev_risk_adj = float(ev_risk_adj_raw) if ev_risk_adj_raw is not None else None
        summary_ru = norm_ws((explanation or {}).get("summary_ru") or "")
    else:
        rank_score = float(raw.get("roi_score") or 0.0)
        score_median = rank_score
        score_ucb = min(100.0, rank_score + 12.0)
        ci_low = max(0.0, rank_score - 15.0)
        ci_high = min(100.0, rank_score + 15.0)

        prize_raw_val = raw.get("prize_rub")
        prize_raw_rub = float(prize_raw_val) if prize_raw_val is not None else None
        prize_per_track_rub = prize_raw_rub
        prize_kind = "cash"
        n_tracks = 1

        comp_score = float(raw.get("competition_score") if raw.get("competition_score") is not None else 50.0)
        est_teams = round(8.0 * (1.055 ** comp_score), 1)
        teams_observed = False
        win_prob_top3 = min(0.85, 3.0 / max(4.0, est_teams))
        ev_risk_adj = None

        conf_est = 0.35
        if dl_date is not None and not rollover_risk:
            conf_est += 0.25
        if prize_raw_rub is not None:
            conf_est += 0.20
        if reg_links:
            conf_est += 0.10
        if detail_error:
            conf_est -= 0.15
        confidence = round(max(0.10, min(0.95, conf_est)), 3)

        is_retro = bool(LEGACY_RETRO_NOISE_RE.search(f"{title} {evidence} {url}")) and (
            days_left is None or days_left < 0
        )
        if is_retro:
            v_gate = 0.20
            tier = "filtered_noise"
        else:
            v_gate = 0.50 if detail_error else 0.75
            if rank_score >= 55:
                tier = "S"
            elif rank_score >= 48:
                tier = "A"
            elif rank_score >= 35:
                tier = "B"
            else:
                tier = "C"
        summary_ru = ""

    prize_display = norm_ws(raw.get("prize_display") or "")
    if not prize_display:
        if prize_raw_rub is not None:
            prize_display = format_rub_compact(prize_raw_rub)
        else:
            prize_display = "Не указан"

    raw_sources = raw.get("sources") if isinstance(raw.get("sources"), list) else []
    if raw_sources:
        sources = raw_sources
    else:
        kinds = raw.get("source_kinds") or ["web"]
        sources = [
            {
                "url": url,
                "kind": kinds[0] if kinds else "web",
                "domain": _extract_domain(url),
                "published": raw.get("published"),
                "title": title,
            }
        ]
    unique_domains = {
        str(s.get("source_family") or s.get("domain") or _extract_domain(str(s.get("url") or "")))
        for s in sources
        if isinstance(s, dict)
    }
    unique_domains.discard("")
    source_count = int(
        raw.get("independent_sources_count")
        or unc.get("corroborating_sources")
        or max(1, len(unique_domains), len(raw.get("source_kinds") or []))
    )

    profit_score = float(raw.get("profit_score") or 0.0)
    competition_score = float(raw.get("competition_score") if raw.get("competition_score") is not None else 50.0)
    if is_v2:
        is_golden_vein = (
            tier in ("S", "A", "B")
            and v_gate >= 0.55
            and confidence >= 0.60
            and est_teams <= 80.0
            and (
                (ev_risk_adj is not None and ev_risk_adj >= 120.0)
                or (prize_raw_rub is not None and (prize_per_track_rub or 0.0) >= 250_000.0)
            )
        )
    else:
        is_golden_vein = (
            tier != "filtered_noise"
            and v_gate >= 0.55
            and competition_score <= 50.0
            and profit_score >= 45.0
        )

    item = {
        "is_v2": is_v2,
        "model_version": str(raw.get("model_version") or "legacy-v1"),
        "cluster_id": raw.get("cluster_id"),
        "url": url,
        "title": title,
        "state": state,
        "deadline": deadline_str,
        "days_left": days_left,
        "rollover_risk": rollover_risk,
        "has_conflict_ended": has_conflict_ended,
        "published": raw.get("published"),
        "first_seen": raw.get("first_seen"),
        "detail_error": detail_error,
        "registration_links": reg_links,
        "tags": [norm_ws(t) for t in (raw.get("tags") or []) if norm_ws(t)],
        "format_mode": _infer_format_mode(raw),
        "tier": tier,
        "v_gate": round(v_gate, 4),
        "rank_score": round(rank_score, 2),
        "score_median": round(score_median, 2),
        "score_ucb": round(score_ucb, 2),
        "ci_low": round(ci_low, 2),
        "ci_high": round(ci_high, 2),
        "confidence": round(confidence, 3),
        "prize_rub": int(round(prize_raw_rub)) if prize_raw_rub is not None else None,
        "prize_per_track_rub": int(round(prize_per_track_rub)) if prize_per_track_rub is not None else None,
        "prize_display": prize_display,
        "prize_kind": prize_kind,
        "n_tracks": n_tracks,
        "est_teams": round(est_teams, 1),
        "teams_observed": teams_observed,
        "win_prob_top3": round(win_prob_top3, 4),
        "ev_risk_adj": round(ev_risk_adj, 1) if ev_risk_adj is not None else None,
        "summary_ru": summary_ru,
        "sources": sources,
        "source_count": source_count,
        "is_golden_vein": is_golden_vein,
        "change": raw.get("change"),
    }
    ek, sig = event_key_and_sig(item)
    item["event_key"] = ek
    item["sig"] = sig
    return item


def event_key_and_sig(item: dict[str, Any]) -> tuple[str, str]:
    """Compute hierarchical dedup key (cluster > url) and secondary title+deadline signature."""
    cluster_id = norm_ws(item.get("cluster_id"))
    if cluster_id:
        event_key = f"cluster:{cluster_id}"
    else:
        canon = canonicalize_url_key(str(item.get("url") or ""))
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]
        event_key = f"url:{digest}"

    raw_title = norm_ws(item.get("title") or "").lower()
    raw_tokens = re.findall(r"[a-zа-яё0-9]+", raw_title)
    dl_part = item.get("deadline") or "none"
    # Preserve explicit edition year tokens (2025..2029) when deadline is missing so
    # distinct undated annual editions (e.g. "Hackathon 2026" vs "Hackathon 2027") do not collide.
    stopwords = SIG_STOPWORDS if dl_part != "none" else (SIG_STOPWORDS - {"2025", "2026", "2027", "2028", "2029"})
    core_tokens = sorted({tok for tok in raw_tokens if len(tok) >= 3 and tok not in stopwords})
    if not core_tokens:
        core_tokens = sorted(set(raw_tokens))[:8]
    sig_payload = f"{' '.join(core_tokens[:12])}|{dl_part}"
    sig = f"sig:{hashlib.sha256(sig_payload.encode('utf-8')).hexdigest()[:16]}"
    return event_key, sig


def passes_noise_gate(item: dict[str, Any]) -> tuple[bool, str | None]:
    """Hard Noise-Gate (Step 0): absolute ban on noise, expired, or conflicting items."""
    if item["state"] != "review":
        return False, "state_not_review"
    if item["tier"] == "filtered_noise":
        return False, "filtered_noise"
    if item["v_gate"] < 0.45:
        return False, "low_v_gate"
    if item["has_conflict_ended"]:
        return False, "conflict_ended"
    if item["days_left"] is not None and item["days_left"] < 0:
        return False, "expired_deadline"
    return True, None


def load_catalog(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_health(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"version": 2, "events": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"version": 2, "events": {}}
    if not isinstance(data, dict) or not isinstance(data.get("events"), dict):
        return {"version": 2, "events": {}}
    return {"version": 2, "events": dict(data["events"])}


def prune_state_events(
    events: dict[str, dict[str, Any]],
    now: dt.datetime,
    ttl_days: int = STATE_TTL_DAYS,
) -> dict[str, dict[str, Any]]:
    cutoff = now - dt.timedelta(days=ttl_days)
    kept: dict[str, dict[str, Any]] = {}
    for key, rec in events.items():
        if not isinstance(rec, dict):
            continue
        ts = parse_iso_datetime(rec.get("last_sent_at"))
        if ts is not None and ts < cutoff:
            continue
        kept[key] = rec
    return kept


def commit_state_atomic(
    state_path: Path,
    state: dict[str, Any],
    delivered_alerts: list[dict[str, Any]],
    now: dt.datetime,
    ttl_days: int = STATE_TTL_DAYS,
) -> dict[str, Any]:
    """Update state for delivered alerts, run 90-day GC, and atomically replace file."""
    events = dict(state.get("events") or {})
    now_iso = now.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    for alert in delivered_alerts:
        item = alert["item"]
        bucket = alert["bucket"]
        key = alert["state_key"]
        prev = dict(events.get(key) or {})
        sent_buckets = set(prev.get("sent_buckets") or [])
        sent_buckets.update(BUCKET_SUBSUMPTION[bucket])
        events[key] = {
            "sig": item["sig"],
            "sent_buckets": sorted(sent_buckets),
            "last_bucket": bucket,
            "last_sent_at": now_iso,
            "last_rank_score": item["rank_score"],
            "last_prize_rub": item["prize_rub"],
            "last_deadline": item["deadline"],
        }

    pruned = prune_state_events(events, now=now, ttl_days=ttl_days)
    payload = {
        "version": 2,
        "updated_at": now_iso,
        "events": pruned,
    }
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_path.with_suffix(state_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, state_path)
    return payload


def _find_state_entry(
    events: dict[str, dict[str, Any]],
    event_key: str,
    sig: str,
) -> tuple[str, dict[str, Any] | None]:
    if event_key in events:
        return event_key, events[event_key]
    for existing_key, rec in events.items():
        if isinstance(rec, dict) and rec.get("sig") == sig:
            return existing_key, rec
    return event_key, None


def _is_urgent_eligible(
    item: dict[str, Any],
    min_confidence: float,
    min_urgent_roi: float = 42.0,
) -> bool:
    if item["rollover_risk"] or item["days_left"] is None:
        return False
    if item["is_v2"]:
        return item["tier"] in ("S", "A", "B") and item["confidence"] >= min_confidence
    return item["rank_score"] >= min_urgent_roi and item["detail_error"] is None


def _is_initial_high_roi(
    item: dict[str, Any],
    min_confidence: float,
    min_roi: float | None = None,
) -> bool:
    if min_roi is not None and item["rank_score"] < min_roi:
        return False
    if item["is_v2"]:
        if item["tier"] in ("S", "A") and item["confidence"] >= min_confidence:
            return True
        if (
            item["tier"] == "B"
            and (item["prize_rub"] or 0) >= 500_000
            and item["v_gate"] >= 0.60
            and item["confidence"] >= max(0.60, min_confidence)
        ):
            return True
        if (
            item["ev_risk_adj"] is not None
            and item["ev_risk_adj"] >= 180.0
            and item["v_gate"] >= 0.60
            and item["confidence"] >= max(0.60, min_confidence)
        ):
            return True
        return False
    eff_roi = max(48.0, min_roi) if min_roi is not None else 48.0
    if item["rank_score"] >= eff_roi:
        return True
    if (item["prize_rub"] or 0) >= 500_000 and item["rank_score"] >= max(42.0, min_roi or 0.0):
        return True
    return False


def _is_material_upgrade(item: dict[str, Any], prev: dict[str, Any]) -> bool:
    prev_score = float(prev.get("last_rank_score") or 0.0)
    prev_prize = int(prev.get("last_prize_rub") or 0)
    prev_dl = prev.get("last_deadline")

    if item["is_v2"] and (item["rank_score"] - prev_score) >= 10.0:
        return True
    cur_prize = item["prize_rub"] or 0
    if cur_prize >= max(250_000, int(math.ceil(1.5 * prev_prize))) and cur_prize > prev_prize:
        return True
    if item["deadline"] is not None and not item["rollover_risk"] and not prev_dl:
        return True
    return False


def _dedupe_normalized_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse duplicate records within a single catalog snapshot before alerting."""
    best_by_key: dict[str, dict[str, Any]] = {}
    sig_to_key: dict[str, str] = {}
    for item in items:
        ek = item["event_key"]
        sig = item["sig"]
        target_key = ek if ek in best_by_key else sig_to_key.get(sig, ek)
        existing = best_by_key.get(target_key)
        if existing is None or (item["rank_score"], item["confidence"]) > (
            existing["rank_score"],
            existing["confidence"],
        ):
            best_by_key[target_key] = item
        sig_to_key[sig] = target_key
    return list(best_by_key.values())


def evaluate_alerts(
    items: list[dict[str, Any]],
    state: dict[str, Any],
    now: dt.datetime,
    *,
    min_roi: float | None = None,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    max_alerts: int = DEFAULT_MAX_ALERTS,
    cooldown_hours: float = DEFAULT_COOLDOWN_HOURS,
    upgrade_cooldown_hours: float = DEFAULT_UPGRADE_COOLDOWN_HOURS,
) -> dict[str, Any]:
    """Evaluate 4-bucket finite state machine over normalized items."""
    events_state = state.get("events") or {}
    deduped = _dedupe_normalized_items(items)
    suppressed_counts: Counter[str] = Counter()
    triggered: list[dict[str, Any]] = []

    for item in deduped:
        ok, noise_reason = passes_noise_gate(item)
        if not ok:
            suppressed_counts[noise_reason or "filtered_noise"] += 1
            continue

        state_key, prev = _find_state_entry(events_state, item["event_key"], item["sig"])
        sent_buckets = set((prev or {}).get("sent_buckets") or [])
        last_sent_dt = parse_iso_datetime((prev or {}).get("last_sent_at")) if prev else None
        hours_since_last = (
            (now - last_sent_dt).total_seconds() / 3600.0 if last_sent_dt is not None else float("inf")
        )

        # Determine highest-priority eligible bucket
        days_left = item["days_left"]
        candidate_bucket: str | None = None
        urgent_ok = _is_urgent_eligible(item, min_confidence=min_confidence)

        if urgent_ok and days_left is not None and 0 <= days_left <= 1:
            if "dl_24h" not in sent_buckets:
                candidate_bucket = "dl_24h"
            else:
                suppressed_counts["already_sent"] += 1
                continue
        elif urgent_ok and days_left is not None and 2 <= days_left <= 3:
            if "dl_72h" not in sent_buckets:
                candidate_bucket = "dl_72h"
            else:
                suppressed_counts["already_sent"] += 1
                continue
        elif "initial_high_roi" not in sent_buckets:
            if _is_initial_high_roi(item, min_confidence=min_confidence, min_roi=min_roi):
                candidate_bucket = "initial_high_roi"
            else:
                suppressed_counts["below_threshold"] += 1
                continue
        elif (
            prev is not None
            and "material_upgrade" not in sent_buckets
            and _is_material_upgrade(item, prev)
        ):
            if hours_since_last >= upgrade_cooldown_hours:
                candidate_bucket = "material_upgrade"
            else:
                suppressed_counts["cooldown"] += 1
                continue
        else:
            suppressed_counts["already_sent"] += 1
            continue

        if prev is not None and hours_since_last < cooldown_hours:
            suppressed_counts["cooldown"] += 1
            continue

        triggered.append(
            {
                "bucket": candidate_bucket,
                "priority": BUCKET_PRIORITY[candidate_bucket],
                "state_key": state_key,
                "item": item,
            }
        )

    triggered.sort(
        key=lambda a: (
            a["priority"],
            -a["item"]["rank_score"],
            a["item"]["days_left"] if a["item"]["days_left"] is not None else 9999,
            a["item"]["title"].lower(),
        )
    )
    selected = triggered[: max(0, max_alerts)]
    overflow_count = max(0, len(triggered) - len(selected))
    if overflow_count:
        suppressed_counts["daily_cap"] += overflow_count

    return {
        "total_candidates": len(items),
        "unique_candidates": len(deduped),
        "selected": selected,
        "overflow_count": overflow_count,
        "suppressed": dict(suppressed_counts),
    }


def _truncate_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[: max(1, max_chars - 1)].rstrip() + "…"


def _format_alert_block_html(alert: dict[str, Any], title_limit: int = 120) -> str:
    item = alert["item"]
    bucket = alert["bucket"]
    icon, _ = BUCKET_LABELS_RU[bucket]
    safe_title = html.escape(_truncate_text(item["title"], title_limit))
    main_url = safe_url(item["url"])
    if main_url:
        title_html = f'<a href="{html.escape(main_url, quote=True)}">{safe_title}</a>'
    else:
        title_html = safe_title

    tier_badge = f"[{html.escape(item['tier'])} · {item['rank_score']:.1f}]"
    parts: list[str] = []
    if item["prize_rub"] is not None:
        parts.append(f"💰 {html.escape(item['prize_display'])}")
    if item["ev_risk_adj"] is not None:
        parts.append(f"⚡ ~{item['ev_risk_adj']:.0f} ₽/ч")
    if item["is_v2"]:
        parts.append(f"🎯 топ-3: {item['win_prob_top3'] * 100:.1f}%")
    if item["deadline"]:
        dl_label = item["deadline"]
        if item["days_left"] is not None and not item["rollover_risk"]:
            dl_label += f" ({item['days_left']} дн.)"
        parts.append(f"📅 {html.escape(dl_label)}")
    if item["source_count"] >= 2:
        parts.append(f"🔗 {item['source_count']} источн.")

    lines = [f"{icon} <b>{tier_badge}</b> {title_html}"]
    if parts:
        lines.append(" · ".join(parts))
    if item["summary_ru"]:
        lines.append(f"<i>{html.escape(_truncate_text(item['summary_ru'], 180))}</i>")

    reg_links = [u for u in (safe_url(x) for x in item["registration_links"]) if u]
    if reg_links:
        lines.append(f'→ <a href="{html.escape(reg_links[0], quote=True)}">Регистрация</a>')
    return "\n".join(lines)


def format_telegram_html_chunks(
    alerts: list[dict[str, Any]],
    catalog_date: str,
    *,
    overflow_count: int = 0,
    site_url: str = DEFAULT_SITE_URL,
    max_utf16: int = TELEGRAM_UTF16_LIMIT,
) -> list[dict[str, Any]]:
    """Build UTF-16-safe Telegram HTML chunks strictly split along event boundaries.

    Returns list of dicts: {"text": str, "utf16_len": int, "alerts": list[dict]}.
    """
    if not alerts:
        return []

    safe_site = safe_url(site_url)
    header_lines = [f"<b>Hackathon Radar — {html.escape(catalog_date)}</b>"]
    if safe_site:
        header_lines.append(f'📊 <a href="{html.escape(safe_site, quote=True)}">Интерактивный дашборд</a>')
    header = "\n".join(header_lines)

    footer = ""
    if overflow_count > 0:
        if safe_site:
            digest_url = safe_site.rstrip("/") + "/digest.md"
            footer = (
                f"\n\n…и ещё <b>{overflow_count}</b> событий в "
                f'<a href="{html.escape(digest_url, quote=True)}">полном дайджесте</a>.'
            )
        else:
            footer = f"\n\n…и ещё <b>{overflow_count}</b> событий в полном дайджесте."

    chunks: list[dict[str, Any]] = []
    cur_parts: list[str] = [header]
    cur_alerts: list[dict[str, Any]] = []
    cur_bucket: str | None = None

    def flush_chunk(append_footer: bool = False) -> None:
        if not cur_alerts:
            return
        body = "\n\n".join(cur_parts)
        if append_footer and footer:
            if utf16_len(body + footer) <= max_utf16:
                body += footer
        chunks.append(
            {
                "text": body,
                "utf16_len": utf16_len(body),
                "alerts": list(cur_alerts),
            }
        )

    for idx, alert in enumerate(alerts):
        bucket = alert["bucket"]
        icon, label = BUCKET_LABELS_RU[bucket]
        section_hdr = f"\n<b>{icon} {html.escape(label)}</b>" if bucket != cur_bucket else ""
        block = _format_alert_block_html(alert)
        if utf16_len(block) > max_utf16 - 200:
            block = _format_alert_block_html(alert, title_limit=60)
        piece = f"{section_hdr}\n{block}".lstrip("\n") if section_hdr else block

        is_last = idx == len(alerts) - 1
        reserve = utf16_len(footer) if (is_last and footer) else 0
        prospective = "\n\n".join(cur_parts + [piece])

        if cur_alerts and utf16_len(prospective) + reserve > max_utf16:
            flush_chunk(append_footer=False)
            cont_hdr = f"<b>Hackathon Radar — {html.escape(catalog_date)} (продолжение)</b>"
            section_hdr_new = f"<b>{icon} {html.escape(label)}</b>"
            cur_parts = [cont_hdr, f"{section_hdr_new}\n{block}"]
            cur_alerts = [alert]
            cur_bucket = bucket
        else:
            cur_parts.append(piece)
            cur_alerts.append(alert)
            cur_bucket = bucket

    flush_chunk(append_footer=True)
    return chunks


def _md_escape(text: str) -> str:
    return norm_ws(text).replace("|", "\\|").replace("[", "\\[").replace("]", "\\]")


def _md_link(label: str, url: str | None) -> str:
    clean_label = _md_escape(label)
    valid = safe_url(url)
    if not valid:
        return clean_label
    safe_md_url = valid.replace("(", "%28").replace(")", "%29")
    return f"[{clean_label}]({safe_md_url})"


def render_digest_md(
    catalog: dict[str, Any],
    items: list[dict[str, Any]],
    eval_result: dict[str, Any],
    *,
    health: dict[str, Any] | None = None,
    site_url: str = DEFAULT_SITE_URL,
) -> str:
    """Deterministically generate Russian analytical docs/digest.md (zero wall-clock drift)."""
    catalog_date = str(catalog.get("date") or "unknown")
    status_ru = "частичное покрытие" if catalog.get("status") == "partial" else "полное покрытие"
    deduped = _dedupe_normalized_items(items)

    active: list[dict[str, Any]] = []
    noise: list[dict[str, Any]] = []
    for it in deduped:
        ok, _ = passes_noise_gate(it)
        if ok:
            active.append(it)
        else:
            noise.append(it)

    active.sort(
        key=lambda x: (
            -x["rank_score"],
            -x["confidence"],
            x["days_left"] if x["days_left"] is not None else 9999,
            x["title"].lower(),
        )
    )
    golden = [x for x in active if x["is_golden_vein"]]
    urgent_7d = sorted(
        [
            x
            for x in active
            if x["days_left"] is not None and 0 <= x["days_left"] <= 7 and not x["rollover_risk"]
        ],
        key=lambda x: (x["days_left"], -x["rank_score"], x["title"].lower()),
    )

    catalog_noise_count = len(catalog.get("filtered_noise") or []) if isinstance(catalog.get("filtered_noise"), list) else int(catalog.get("filtered_noise_count") or 0)
    total_noise_count = len(noise) + catalog_noise_count

    model_label = "HGB-LCB v2.0" if any(x["is_v2"] for x in deduped) else "Legacy ROI v1"
    safe_site = safe_url(site_url)
    dash_link = f"**[Открыть интерактивный дашборд]({safe_site})**" if safe_site else "Интерактивный дашборд"

    lines: list[str] = [
        f"# Hackathon Radar — Аналитический дайджест ({catalog_date})",
        "",
        (
            f"> **Статус сбора:** {status_ru} · **Актуальных событий:** {len(active)} · "
            f"**Золотых жил:** {len(golden)} · **Срочных дедлайнов (≤7д):** {len(urgent_7d)} · "
            f"**Отфильтровано шума:** {total_noise_count}  "
        ),
        f"> 📊 {dash_link} · Модель ранжирования: `{model_label}`",
        "",
        "## 🔥 Срочные дедлайны (≤ 7 дней)",
        "",
    ]

    if urgent_7d:
        lines.extend(
            [
                "| Осталось | Событие | Тир / Скор | Приз / трек | EV/час | Формат | Регистрация |",
                "|---:|---|---:|---:|---:|---|---|",
            ]
        )
        for it in urgent_7d[:15]:
            ev_str = f"~{it['ev_risk_adj']:.0f} ₽/ч" if it["ev_risk_adj"] is not None else "—"
            prize_str = it["prize_display"] if it["prize_rub"] is not None else "Приор / н/д"
            reg_cell = (
                _md_link("Регистрация", it["registration_links"][0])
                if it["registration_links"]
                else _md_link("Источник", it["url"])
            )
            lines.append(
                f"| `{it['days_left']} дн.` | {_md_link(_truncate_text(it['title'], 78), it['url'])} "
                f"| `{it['tier']} · {it['rank_score']:.1f}` | {_md_escape(prize_str)} | {ev_str} "
                f"| {format_mode_ru(it['format_mode'])} | {reg_cell} |"
            )
    else:
        lines.append("_Нет подтверждённых срочных дедлайнов в ближайшие 7 дней._")

    lines.extend(["", f"## 💎 TOP-10 по риск-скорректированному ROI ({model_label})", ""])
    top10 = active[:10]
    if top10:
        lines.extend(
            [
                "| # | Событие | Тир | Скор [90% ДИ] | EV/час | Приз / трек | Конкуренция (топ-3%) | Увер. | Дедлайн | Источн. |",
                "|---:|---|:---:|---:|---:|---:|---:|---:|---|---:|",
            ]
        )
        for rank_idx, it in enumerate(top10, start=1):
            ev_str = f"{it['ev_risk_adj']:.0f} ₽/ч" if it["ev_risk_adj"] is not None else "—"
            prize_str = (
                format_rub_compact(it["prize_per_track_rub"])
                if it["prize_rub"] is not None
                else "Приор"
            )
            comp_str = f"~{it['est_teams']:.0f} ком. ({it['win_prob_top3'] * 100:.1f}%)"
            dl_str = it["deadline"] or "—"
            if it["rollover_risk"] and it["deadline"]:
                dl_str += " ⚠️"
            lines.append(
                f"| {rank_idx} | {_md_link(_truncate_text(it['title'], 72), it['url'])} "
                f"| `{it['tier']}` | **{it['rank_score']:.1f}** `[{it['ci_low']:.0f}–{it['ci_high']:.0f}]` "
                f"| {ev_str} | {_md_escape(prize_str)} | {comp_str} | {int(round(it['confidence'] * 100))}% "
                f"| {dl_str} | {it['source_count']} |"
            )
    else:
        lines.append("_Нет актуальных событий, прошедших фильтр шума._")

    lines.extend(["", "## 🆕 Новые и обновлённые события за сегодня (прошедшие фильтр шума)", ""])
    raw_changes = catalog.get("changes") if isinstance(catalog.get("changes"), list) else []
    today = parse_iso_date(catalog_date) or dt.date.today()
    valid_changes: list[dict[str, Any]] = []
    seen_change_keys: set[str] = set()
    for ch in raw_changes:
        if not isinstance(ch, dict):
            continue
        norm_ch = normalize_alert_item(ch, today)
        ok, _ = passes_noise_gate(norm_ch)
        if not ok:
            continue
        if norm_ch["event_key"] in seen_change_keys or norm_ch["sig"] in seen_change_keys:
            continue
        seen_change_keys.add(norm_ch["event_key"])
        seen_change_keys.add(norm_ch["sig"])
        valid_changes.append(norm_ch)
    valid_changes.sort(key=lambda x: (-x["rank_score"], x["title"].lower()))
    if valid_changes:
        for ch in valid_changes[:12]:
            note = ch["summary_ru"] or (
                f"Приз: {ch['prize_display']}, дедлайн: {ch['deadline'] or 'не подтверждён'}"
            )
            lines.append(
                f"- **[{ch['tier']} · {ch['rank_score']:.1f}]** "
                f"{_md_link(_truncate_text(ch['title'], 95), ch['url'])} — _{_md_escape(note)}_"
            )
    else:
        lines.append("_За сегодня новых релевантных событий не зафиксировано (или все отфильтрованы как шум)._")

    lines.extend(["", "## 📡 Покрытие источников и сводка алертов", ""])
    health_src = health if isinstance(health, dict) else catalog
    checks = health_src.get("checks") if isinstance(health_src.get("checks"), list) else []
    err_checks = [c for c in checks if isinstance(c, dict) and c.get("error")]
    if err_checks:
        err_hosts = sorted({_extract_domain(str(c.get("url") or "")) or str(c.get("kind") or "src") for c in err_checks})
        err_preview = ", ".join(f"`{h}`" for h in err_hosts[:6])
        if len(err_hosts) > 6:
            err_preview += f" и ещё {len(err_hosts) - 6}"
        lines.append(f"- Проверено источников: `{len(checks)}` (ошибок: `{len(err_checks)}` — {err_preview}).")
    else:
        lines.append(f"- Проверено источников: `{len(checks)}` (ошибок: `0`).")

    keenable = health_src.get("keenable") if isinstance(health_src.get("keenable"), dict) else {}
    keen_status = str(keenable.get("status") or "disabled")
    lines.append(f"- Квота Keenable: `{keen_status}` (резерв 20 000 кредитов защищён).")

    dedup_stats = catalog.get("dedup_stats") if isinstance(catalog.get("dedup_stats"), dict) else None
    if dedup_stats:
        lines.append(
            f"- Дедупликация (EventCluster v2): `{dedup_stats.get('raw_records_in_history', '—')}` записей → "
            f"`{dedup_stats.get('total_canonical_clusters', '—')}` кластеров "
            f"(−`{dedup_stats.get('duplicates_collapsed', 0)}` дублей, мульти-источниковых: `{dedup_stats.get('multi_source_clusters_total', 0)}`)."
        )

    suppressed = eval_result.get("suppressed") or {}
    noise_suppressed = sum(
        int(suppressed.get(k, 0))
        for k in ("filtered_noise", "low_v_gate", "conflict_ended", "expired_deadline", "state_not_review")
    )
    antispam_suppressed = sum(int(suppressed.get(k, 0)) for k in ("cooldown", "already_sent", "daily_cap"))
    lines.append(
        f"- Отобрано алертов Telegram: `{len(eval_result.get('selected') or [])}` "
        f"(подавлено антиспамом: `{antispam_suppressed}`, ниже порога: `{int(suppressed.get('below_threshold', 0))}`, "
        f"отфильтровано как шум: `{noise_suppressed}`)."
    )
    lines.append("")
    return "\n".join(lines)


def send_telegram_chunks(
    token: str,
    chat_id: str,
    chunks: list[dict[str, Any]],
    *,
    session: requests.Session | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[list[dict[str, Any]], str | None]:
    """Send pre-chunked HTML messages to Telegram with 429 retry and token redaction.

    Returns (delivered_alerts, error_message_or_none).
    """
    delivered: list[dict[str, Any]] = []
    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    owns_session = session is None
    sess = session or requests.Session()
    sess.trust_env = False

    try:
        for chunk in chunks:
            payload = {
                "chat_id": chat_id,
                "text": chunk["text"],
                "parse_mode": "HTML",
                "link_preview_options": {"is_disabled": True},
            }
            sent_ok = False
            last_err = "unknown error"
            for attempt in range(3):
                try:
                    res = sess.post(api_url, json=payload, timeout=(5, 15))
                except Exception as exc:
                    last_err = redact_secrets(f"{type(exc).__name__}: {exc}", token)
                    if attempt < 2:
                        sleep_fn(min(5.0, float(attempt + 1)))
                        continue
                    return delivered, f"Telegram delivery failed: {last_err}"

                if res.status_code == 429 and attempt < 2:
                    retry_after = 3.0
                    try:
                        body = res.json()
                        retry_after = float((body.get("parameters") or {}).get("retry_after", 3.0))
                    except Exception:
                        pass
                    sleep_fn(min(15.0, max(0.5, retry_after)))
                    continue

                try:
                    body = res.json()
                except Exception:
                    body = {}

                if res.ok and body.get("ok") is True:
                    sent_ok = True
                    break

                desc = redact_secrets(str(body.get("description") or f"HTTP {res.status_code}"), token)
                last_err = f"HTTP {res.status_code}: {desc}"
                if 500 <= res.status_code < 600 and attempt < 2:
                    sleep_fn(min(5.0, float(attempt + 1)))
                    continue
                return delivered, f"Telegram delivery failed: {last_err}"

            if sent_ok:
                delivered.extend(chunk["alerts"])
            else:
                return delivered, f"Telegram delivery failed: {last_err}"
    finally:
        if owns_session:
            sess.close()

    return delivered, None


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Smart Hackathon Radar Telegram notifier & digest generator.")
    p.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG_PATH, help="Path to docs/catalog.json")
    p.add_argument("--health", type=Path, default=DEFAULT_HEALTH_PATH, help="Optional path to docs/health.json")
    p.add_argument("--digest", type=Path, default=DEFAULT_DIGEST_PATH, help="Output path for docs/digest.md")
    p.add_argument("--state", type=Path, default=DEFAULT_STATE_PATH, help="Anti-spam state JSON path")
    p.add_argument("--site-url", default=os.getenv("RADAR_SITE_URL") or DEFAULT_SITE_URL, help="Public dashboard URL")
    p.add_argument("--dry-run", action="store_true", help="Evaluate and preview without HTTP calls or state writes")
    p.add_argument("--digest-only", action="store_true", help="Only generate digest.md without Telegram delivery")
    p.add_argument("--no-write-digest", action="store_true", help="Do not write digest.md")
    p.add_argument("--non-fatal", action="store_true", help="Exit 0 even if Telegram delivery fails")
    p.add_argument("--json-summary", action="store_true", help="Emit structured JSON summary to stdout")
    p.add_argument("--min-roi", type=float, default=None, help="Optional minimum rank_score override")
    p.add_argument("--min-confidence", type=float, default=DEFAULT_MIN_CONFIDENCE, help="Minimum confidence threshold")
    p.add_argument("--max-alerts", type=int, default=DEFAULT_MAX_ALERTS, help="Maximum alerts per run")
    p.add_argument("--cooldown-hours", type=float, default=DEFAULT_COOLDOWN_HOURS, help="Per-event cooldown hours")
    p.add_argument(
        "--upgrade-cooldown-hours",
        type=float,
        default=DEFAULT_UPGRADE_COOLDOWN_HOURS,
        help="Cooldown hours before material_upgrade",
    )
    return p


def main(argv: list[str] | None = None, *, now: dt.datetime | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    catalog = load_catalog(args.catalog)
    health = load_health(args.health)
    today = parse_iso_date(catalog.get("date")) or dt.date.today()
    now_utc = now or dt.datetime.now(dt.timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=dt.timezone.utc)

    raw_review = catalog.get("review") if isinstance(catalog.get("review"), list) else []
    items = [normalize_alert_item(r, today) for r in raw_review if isinstance(r, dict)]
    state = load_state(args.state)

    eval_result = evaluate_alerts(
        items,
        state,
        now_utc,
        min_roi=args.min_roi,
        min_confidence=args.min_confidence,
        max_alerts=args.max_alerts,
        cooldown_hours=args.cooldown_hours,
        upgrade_cooldown_hours=args.upgrade_cooldown_hours,
    )

    chunks = format_telegram_html_chunks(
        eval_result["selected"],
        str(catalog.get("date") or today.isoformat()),
        overflow_count=eval_result["overflow_count"],
        site_url=args.site_url,
    )

    digest_written = False
    if not args.no_write_digest:
        digest_md = render_digest_md(
            catalog,
            items,
            eval_result,
            health=health,
            site_url=args.site_url,
        )
        args.digest.parent.mkdir(parents=True, exist_ok=True)
        args.digest.write_text(digest_md, encoding="utf-8")
        digest_written = True

    mode = "dry_run" if args.dry_run else ("digest_only" if args.digest_only else "live")
    delivery_status = "skipped"
    delivered_count = 0
    error_msg: str | None = None

    if args.dry_run or args.digest_only:
        delivery_status = "dry_run" if args.dry_run else "digest_only"
    else:
        token = os.getenv("TELEGRAM_BOT_TOKEN")
        chat_id = os.getenv("TELEGRAM_CHAT_ID")
        if not token or not chat_id:
            delivery_status = "unconfigured"
        elif not chunks:
            delivery_status = "no_alerts"
        else:
            delivered_alerts, error_msg = send_telegram_chunks(token, chat_id, chunks)
            delivered_count = len(delivered_alerts)
            if delivered_alerts:
                commit_state_atomic(args.state, state, delivered_alerts, now=now_utc)
            if error_msg is None:
                delivery_status = "delivered"
            else:
                delivery_status = "error"

    summary = {
        "mode": mode,
        "date": catalog.get("date"),
        "digest_written": digest_written,
        "digest_path": str(args.digest) if digest_written else None,
        "total_candidates": eval_result["total_candidates"],
        "unique_candidates": eval_result["unique_candidates"],
        "selected_count": len(eval_result["selected"]),
        "overflow_count": eval_result["overflow_count"],
        "buckets": dict(Counter(a["bucket"] for a in eval_result["selected"])),
        "suppressed": eval_result["suppressed"],
        "chunks": [{"index": i + 1, "utf16_len": c["utf16_len"], "alerts": len(c["alerts"])} for i, c in enumerate(chunks)],
        "delivery_status": delivery_status,
        "delivered_count": delivered_count,
        "error": error_msg,
    }

    if args.json_summary:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            f"[notify:{mode}] date={summary['date']} candidates={summary['unique_candidates']} "
            f"selected={summary['selected_count']} chunks={len(chunks)} status={delivery_status}"
        )
        if summary["suppressed"]:
            print(f"Suppressed: {json.dumps(summary['suppressed'], ensure_ascii=False)}")
        if digest_written:
            print(f"Digest written: {args.digest}")
        if args.dry_run and chunks:
            for i, chunk in enumerate(chunks, start=1):
                print(f"\n--- Telegram Chunk {i}/{len(chunks)} (utf16_len={chunk['utf16_len']}) ---")
                print(chunk["text"])
        if error_msg:
            print(error_msg, file=sys.stderr)

    if error_msg and not args.non_fatal:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
