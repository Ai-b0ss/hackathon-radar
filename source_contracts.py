"""Production-grade source contract integrity monitor & quote evidence verifier (R11 §5.1).

Upgrades GoatWhistle/scrapeverse (continuous per-field live/infected/dead rates,
weighted P0 criticality, entropy/title-collapse & date-flatline detection, 2-scan
hysteresis) and GoatWhistle/mvideo + matmod-CloudContext (verbatim quote verification
with automatic nullification of unconfirmed values).
"""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Any, Sequence
from urllib.parse import urlsplit

INFECTED_LITERALS = {"null", "undefined", "nan", "none", "n/a", "-", "0", "error", "подробнее"}

# P0 required fields vs informational fields (R11 §3.1 & §5.1).
P0_FIELDS = ("url", "title")
INFO_FIELDS = ("deadline", "prize_rub", "registration_links")


def _norm_ws(s: str) -> str:
    return " ".join((s or "").split())


def _classify_field_value(field: str, val: Any) -> str:
    """Classifies a single field value into LIVE | INFECTED | DEAD."""
    if val is None:
        return "DEAD"
    if isinstance(val, list):
        if not val:
            return "DEAD"
        if all(isinstance(x, str) and x.startswith(("http://", "https://")) for x in val):
            return "LIVE"
        return "INFECTED"
    if isinstance(val, (int, float)):
        if field == "prize_rub":
            if val <= 0 or val > 500_000_000:
                return "INFECTED"
            return "LIVE"
        return "LIVE" if val >= 0 else "INFECTED"
    if isinstance(val, str):
        s = _norm_ws(val)
        if not s:
            return "DEAD"
        if s.lower() in INFECTED_LITERALS:
            return "INFECTED"
        if field == "url":
            p = urlsplit(s)
            return "LIVE" if p.scheme in ("http", "https") and bool(p.hostname) else "INFECTED"
        if field == "deadline":
            try:
                dt.date.fromisoformat(s[:10])
                return "LIVE"
            except ValueError:
                return "INFECTED"
        if field == "title" and len(s) < 3:
            return "INFECTED"
        return "LIVE"
    return "INFECTED"


def evaluate_source_contract(
    source_name: str,
    rows: Sequence[dict[str, Any]],
    *,
    today: dt.date,
    prev_consecutive_degraded: int = 0,
) -> dict[str, Any]:
    """Evaluates continuous field health, entropy collapse, and 2-scan hysteresis for a source batch.

    Defends against silent scraper decay ('heal-that-lies' pattern from R11):
    a scraper returning 20 rows with title='undefined' or collapsed identical titles
    is flagged INFECTED/DEGRADED, never HEALTHY.
    """
    n = len(rows)
    if n == 0:
        consec = prev_consecutive_degraded + 1
        return {
            "source": source_name,
            "rows": 0,
            "status": "DEAD",
            "degraded": True,
            "alert_triggered": consec >= 2,
            "consecutive_degraded_runs": consec,
            "anomalies": ["zero_rows"],
            "fields": {},
        }

    field_stats: dict[str, dict[str, float | str]] = {}
    anomalies: list[str] = []

    for field in P0_FIELDS + INFO_FIELDS:
        counts = {"LIVE": 0, "INFECTED": 0, "DEAD": 0}
        for row in rows:
            st = _classify_field_value(field, row.get(field))
            counts[st] += 1
        live_rate = round(counts["LIVE"] / n, 4)
        infected_rate = round(counts["INFECTED"] / n, 4)
        dead_rate = round(counts["DEAD"] / n, 4)
        if infected_rate >= 0.2:
            f_status = "INFECTED"
        elif field in P0_FIELDS and live_rate < 0.9:
            f_status = "DEAD" if live_rate == 0 else "INFECTED"
        elif live_rate == 0:
            f_status = "DEAD"
        else:
            f_status = "LIVE"
        field_stats[field] = {
            "status": f_status,
            "live_rate": live_rate,
            "infected_rate": infected_rate,
            "dead_rate": dead_rate,
        }

    # Entropy / flatline collapse checks (R11 §5.1).
    if n >= 8:
        titles = [_norm_ws(str(r.get("title") or "")).lower() for r in rows]
        unique_ratio = len(set(t for t in titles if t)) / n
        if unique_ratio < 0.30:
            anomalies.append("title_collapse")
            field_stats["title"]["status"] = "INFECTED"

        deadlines = [str(r.get("deadline") or "")[:10] for r in rows if r.get("deadline")]
        if len(deadlines) >= 8 and len(set(deadlines)) == 1 and deadlines[0] == str(today):
            anomalies.append("date_flatline")
            field_stats["deadline"]["status"] = "INFECTED"

        prizes = [r.get("prize_rub") for r in rows if r.get("prize_rub") is not None]
        if len(prizes) >= 8 and all(p == 0 for p in prizes):
            anomalies.append("prize_zero_flatline")
            field_stats["prize_rub"]["status"] = "INFECTED"

    # Weighted P0 criticality check: loss of url/title or explicit infection marks source degraded.
    p0_broken = any(field_stats[f]["live_rate"] < 0.9 or field_stats[f]["status"] != "LIVE" for f in P0_FIELDS)
    info_infected = any(field_stats[f]["status"] == "INFECTED" for f in INFO_FIELDS)
    degraded = p0_broken or info_infected or bool(anomalies)

    if anomalies or info_infected or any(field_stats[f]["infected_rate"] >= 0.2 for f in P0_FIELDS):
        status = "INFECTED"
    elif p0_broken:
        status = "DEGRADED"
    else:
        status = "LIVE"

    consec = (prev_consecutive_degraded + 1) if degraded else 0
    return {
        "source": source_name,
        "rows": n,
        "status": status,
        "degraded": degraded,
        "alert_triggered": consec >= 2,  # 2-scan hysteresis (scrapeverse/inc_004)
        "consecutive_degraded_runs": consec,
        "anomalies": anomalies,
        "fields": field_stats,
    }


def evaluate_catalog_contracts(
    items: Sequence[dict[str, Any]],
    *,
    today: dt.date,
    prev_health: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Groups items by primary source kind and computes contract integrity with 2-scan hysteresis."""
    by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in items:
        kinds = item.get("source_kinds") or ["unknown"]
        for k in kinds:
            by_source[str(k)].append(item)

    prev_contracts = (prev_health or {}).get("contract_integrity") or {}
    report: dict[str, dict[str, Any]] = {}
    for src, rows in sorted(by_source.items()):
        prev_consec = int((prev_contracts.get(src) or {}).get("consecutive_degraded_runs") or 0)
        report[src] = evaluate_source_contract(src, rows, today=today, prev_consecutive_degraded=prev_consec)
    return report


def verify_evidence_quote(
    value: Any,
    quote: str | None,
    source_text: str,
) -> tuple[Any, dict[str, Any]]:
    """Verifies that an extracted fact is backed by a verbatim substring of source_text (R11 §5.1).

    If unconfirmed, forcibly nullifies value (`None`) and records `nullified_reason`.
    """
    if value is None:
        return None, {"verified": False, "evidence_quote": None, "quote_span": None, "nullified_reason": "missing_value"}
    q_norm = _norm_ws(quote or "")
    s_norm = _norm_ws(source_text or "")
    if not q_norm or not s_norm:
        return None, {"verified": False, "evidence_quote": None, "quote_span": None, "nullified_reason": "missing_quote"}

    idx = s_norm.lower().find(q_norm.lower())
    if idx < 0:
        return None, {"verified": False, "evidence_quote": None, "quote_span": None, "nullified_reason": "quote_not_found_in_source"}

    return value, {
        "verified": True,
        "evidence_quote": s_norm[idx : idx + len(q_norm)],
        "quote_span": [idx, idx + len(q_norm)],
        "nullified_reason": None,
    }
