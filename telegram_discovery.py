"""Autonomous Telegram channel discovery (Snowball graph) and poll_hours sharding.

Solves recall across hundreds of university, corporate, accelerator, and community
Telegram channels without manual per-channel curation or t.me/s/ rate-limit spikes:
  1. Shards polling across runs using persistent per-channel state (poll_hours).
  2. Automatically harvests newly referenced channels from ForwardProvenance.origin_chan
     and t.me/<handle> links inside accepted competition posts (Snowball expansion).
  3. Cools down silent snowball channels to weekly (168h) after 60 days / 12 empty polls,
     and warms them back to 24h whenever they emit a relevant event.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

HANDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
TG_LINK_RE = re.compile(
    r"(?:https?://)?(?:t\.me|telegram\.me)/(?:s/)?([A-Za-z][A-Za-z0-9_]{3,31})(?:[/?#\s]|$)",
    re.IGNORECASE,
)

RESERVED_HANDLES = frozenset(
    {
        "s",
        "c",
        "iv",
        "joinchat",
        "addlist",
        "addstickers",
        "addemoji",
        "addtheme",
        "share",
        "proxy",
        "socks",
        "setlanguage",
        "bg",
        "boost",
        "giftcode",
        "invoice",
        "login",
        "contact",
        "telegram",
        "durov",
        "premiumbot",
        "botfather",
    }
)

DEFAULT_SNOWBALL_QUERIES = ["хакатон", "чемпионат"]
COOLDOWN_DAYS = 60
COOLDOWN_EMPTY_POLLS = 12
COOLDOWN_POLL_HOURS = 168


def normalize_handle(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    h = raw.strip().lstrip("@").strip("/")
    if not h or h.startswith("+"):
        return None
    if not HANDLE_RE.match(h):
        return None
    low = h.lower()
    if low in RESERVED_HANDLES or low.endswith("bot"):
        return None
    return h


def extract_handle_from_url(url_str: str | None) -> str | None:
    if not url_str or not isinstance(url_str, str):
        return None
    try:
        u = urlparse(url_str)
    except Exception:
        return None
    host = (u.hostname or "").lower()
    if host not in ("t.me", "telegram.me", "www.t.me"):
        return None
    parts = [p for p in u.path.split("/") if p]
    if not parts:
        return None
    cand = parts[1] if parts[0].lower() == "s" and len(parts) >= 2 else parts[0]
    return normalize_handle(cand)


def _parse_iso_utc(raw: str | None) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        s = raw.replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def load_json_dict(path: Path, default_key: str | None = None) -> dict[str, Any]:
    if not path.exists():
        return {"version": 1, default_key: {}} if default_key else {"version": 1}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"version": 1, default_key: {}} if default_key else {"version": 1}


def load_channel_state(path: Path) -> dict[str, Any]:
    data = load_json_dict(path, "channels")
    if not isinstance(data.get("channels"), dict):
        data["channels"] = {}
    return data


def load_discovered_channels(path: Path) -> dict[str, Any]:
    data = load_json_dict(path, "channels")
    if not isinstance(data.get("channels"), dict):
        data["channels"] = {}
    return data


def _effective_poll_hours(ch: dict[str, Any], st: dict[str, Any] | None, now_utc: dt.datetime) -> float:
    base_hours = float(ch.get("poll_hours") or 24)
    if ch.get("source") != "snowball" or not st:
        return base_hours
    empty_streak = int(st.get("consecutive_empty") or 0)
    last_hit = _parse_iso_utc(st.get("last_hit_at"))
    discovered_at = _parse_iso_utc(ch.get("discovered_at"))
    ref_dt = last_hit or discovered_at
    if empty_streak >= COOLDOWN_EMPTY_POLLS:
        return max(base_hours, float(COOLDOWN_POLL_HOURS))
    if ref_dt is not None and (now_utc - ref_dt).days >= COOLDOWN_DAYS and int(st.get("total_hits") or 0) == 0:
        return max(base_hours, float(COOLDOWN_POLL_HOURS))
    return base_hours


def select_due_channels(
    seed_channels: list[dict[str, Any]],
    discovered_channels: dict[str, Any] | None,
    channel_state: dict[str, Any] | None,
    *,
    now_utc: dt.datetime | None = None,
    max_per_run: int = 80,
    include_disabled: bool = False,
) -> list[dict[str, Any]]:
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    state_map = (channel_state or {}).get("channels") or {}
    disc_map = (discovered_channels or {}).get("channels") or {}

    combined: list[dict[str, Any]] = []
    seen_lower: set[str] = set()

    for ch in seed_channels or []:
        if ch.get("enabled") is False and not include_disabled:
            continue
        h = normalize_handle(ch.get("handle"))
        if not h or h.lower() in seen_lower:
            continue
        seen_lower.add(h.lower())
        item = dict(ch)
        item["handle"] = h
        item.setdefault("source", "seed")
        combined.append(item)

    for raw_h, meta in disc_map.items():
        if not isinstance(meta, dict) or meta.get("enabled") is False:
            continue
        h = normalize_handle(meta.get("handle") or raw_h)
        if not h or h.lower() in seen_lower:
            continue
        seen_lower.add(h.lower())
        item = {
            "handle": h,
            "tier": int(meta.get("tier") or 3),
            "category": meta.get("category") or "snowball",
            "mode": meta.get("mode") or "query",
            "queries": meta.get("queries") or list(DEFAULT_SNOWBALL_QUERIES),
            "poll_hours": int(meta.get("poll_hours") or 24),
            "max_pages": int(meta.get("max_pages") or 1),
            "trust": float(meta.get("trust") or 0.72),
            "source": "snowball",
            "discovered_at": meta.get("discovered_at"),
        }
        combined.append(item)

    tier1_due: list[tuple[float, dict[str, Any]]] = []
    other_due: list[tuple[int, float, dict[str, Any]]] = []

    for ch in combined:
        st = state_map.get(ch["handle"].lower())
        eff_hours = _effective_poll_hours(ch, st, now)
        last_polled = _parse_iso_utc(st.get("last_polled_at")) if isinstance(st, dict) else None

        if last_polled is None:
            overdue_ratio = 1e9
            is_due = True
        else:
            elapsed_hours = (now - last_polled).total_seconds() / 3600.0
            is_due = elapsed_hours >= eff_hours
            overdue_ratio = elapsed_hours / max(eff_hours, 1.0)

        if not is_due:
            continue

        tier = int(ch.get("tier") or 3)
        if tier == 1 and ch.get("source") == "seed":
            tier1_due.append((overdue_ratio, ch))
        else:
            other_due.append((tier, -overdue_ratio, ch))

    tier1_due.sort(key=lambda x: -x[0])
    other_due.sort(key=lambda x: (x[0], x[1]))

    selected = [x[1] for x in tier1_due]
    remaining_slots = max(0, max_per_run - len(selected))
    selected.extend(x[2] for x in other_due[:remaining_slots])
    return selected


def harvest_snowball_channels(
    candidates: dict[str, dict[str, Any]],
    seed_handles: set[str],
    discovered_channels: dict[str, Any],
    *,
    now_iso: str,
    max_discovered: int = 300,
) -> list[str]:
    disc_map = discovered_channels.setdefault("channels", {})
    seed_lower = {h.lower() for h in seed_handles if h}
    existing_lower = {k.lower() for k in disc_map.keys()}
    newly_added: list[str] = []

    def register(handle: str | None, origin_post: str, via: str) -> None:
        h = normalize_handle(handle)
        if not h:
            return
        low = h.lower()
        if low in seed_lower or low in existing_lower:
            return
        existing_lower.add(low)
        disc_map[low] = {
            "handle": h,
            "tier": 3,
            "category": "snowball",
            "mode": "query",
            "queries": list(DEFAULT_SNOWBALL_QUERIES),
            "poll_hours": 24,
            "max_pages": 1,
            "trust": 0.72,
            "discovered_at": now_iso,
            "discovered_via": via,
            "origin_post": origin_post,
            "enabled": True,
        }
        newly_added.append(h)

    for url_key, item in (candidates or {}).items():
        if not isinstance(item, dict):
            continue
        sources = item.get("sources") or []
        is_tg = "telegram" in sources or "t.me/" in url_key
        if not is_tg:
            continue

        fwd = item.get("forward") or item.get("forwarded_from")
        if isinstance(fwd, dict):
            register(fwd.get("origin_chan"), url_key, "forward_origin_chan")
            if fwd.get("origin_url"):
                register(extract_handle_from_url(fwd.get("origin_url")), url_key, "forward_origin_url")

        for link in item.get("outbound_links") or []:
            register(extract_handle_from_url(link), url_key, "outbound_link")

        ctx = item.get("context") or ""
        if ctx:
            for m in TG_LINK_RE.finditer(ctx):
                register(m.group(1), url_key, "context_link")

    if len(disc_map) > max_discovered:
        ordered = sorted(
            disc_map.items(),
            key=lambda kv: (kv[1].get("discovered_at") or ""),
            reverse=True,
        )
        discovered_channels["channels"] = dict(ordered[:max_discovered])

    discovered_channels["updated_at"] = now_iso
    return newly_added


def update_channel_state(
    channel_state: dict[str, Any],
    checks: list[dict[str, Any]],
    *,
    now_iso: str,
) -> dict[str, Any]:
    state_map = channel_state.setdefault("channels", {})
    per_chan_hits: dict[str, int] = {}
    per_chan_ok: dict[str, bool] = {}

    for chk in checks or []:
        if chk.get("kind") != "telegram":
            continue
        h = extract_handle_from_url(chk.get("url"))
        if not h:
            continue
        low = h.lower()
        per_chan_hits[low] = per_chan_hits.get(low, 0) + int(chk.get("count") or 0)
        if not chk.get("error"):
            per_chan_ok[low] = True
        else:
            per_chan_ok.setdefault(low, False)

    for low, hits in per_chan_hits.items():
        if not per_chan_ok.get(low, False):
            continue
        prev = state_map.get(low) if isinstance(state_map.get(low), dict) else {}
        total_hits = int(prev.get("total_hits") or 0) + hits
        if hits > 0:
            consecutive_empty = 0
            last_hit_at = now_iso
        else:
            consecutive_empty = int(prev.get("consecutive_empty") or 0) + 1
            last_hit_at = prev.get("last_hit_at")
        state_map[low] = {
            "last_polled_at": now_iso,
            "last_hit_at": last_hit_at,
            "total_hits": total_hits,
            "consecutive_empty": consecutive_empty,
            "last_run_hits": hits,
        }

    channel_state["updated_at"] = now_iso
    return channel_state
