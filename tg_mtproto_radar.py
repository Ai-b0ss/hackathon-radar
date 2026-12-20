r"""Optional local Telegram MTProto global discovery via isolated TelegramBridge (:39087).

Uses the dedicated second-account radar profile (K:\AgentInfra\TelegramBridge\state_radar)
so the owner's primary personal Telegram account (:39085) is never used for bulk search.
Gracefully degrades to a no-op if the radar bridge is offline or awaiting authorization.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import urllib.request
from pathlib import Path
from typing import Any

import telegram_discovery

DEFAULT_RADAR_BRIDGE_URL = "http://127.0.0.1:39087"
DEFAULT_RADAR_STATE_DIR = Path(r"K:\AgentInfra\TelegramBridge\state_radar")
DEFAULT_QUERIES = [
    "хакатон регистрация",
    "хакатон студенты призовой",
    "вайбатон",
    "вайбкодинг хакатон",
    "геймтон регистрация",
    "ml cup регистрация",
]
DEFAULT_CHANNEL_SEARCH_QUERIES = [
    "хакатон",
    "hackathon",
    "вайбатон",
    "геймтон",
    "дататон",
    "ml cup",
    "ctf",
]

TOPIC_RE = re.compile(
    r"хакатон|hackathon|вайбатон|vibe[- ]?a?thon|вайб[- ]?кодинг|vibecoding|геймтон|геймджем|game\s*jam|ml\s*cup|дататон|кейс[- ]чемпионат|хак[- ]контест|\bctf\b",
    re.IGNORECASE,
)
SPAM_HANDLE_RE = re.compile(
    r"cupon|купон|skidk|скидк|promokod|промокод|aliexpress|mercadolibre|casino|stavki|betting",
    re.IGNORECASE,
)


def _load_bridge_token(state_dir: Path) -> str | None:
    env_tok = os.environ.get("TG_RADAR_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    tok_file = state_dir / "bridge_token.txt"
    if tok_file.exists():
        tok = tok_file.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    return None


def _rpc(base_url: str, token: str, op: str, args: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
    body = json.dumps({"op": op, "args": args or {}}).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/rpc",
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "hackathon-radar-mtproto/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def normalize_mtproto_matches(
    matches: list[dict[str, Any]],
    *,
    now_iso: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Converts TelegramBridge search_live matches into radar overlay entries + discovered handles."""
    entries: list[dict[str, Any]] = []
    handles: list[str] = []
    seen_urls: set[str] = set()
    seen_handles: set[str] = set()

    for m in matches or []:
        if not isinstance(m, dict):
            continue
        text = str(m.get("text") or m.get("message") or "").strip()
        if not text or not TOPIC_RE.search(text):
            continue

        username = telegram_discovery.normalize_handle(
            m.get("chat_username") or m.get("username") or m.get("channel_username")
        )
        msg_id = m.get("msg_id") or m.get("id")
        if username and username.lower() not in seen_handles:
            seen_handles.add(username.lower())
            handles.append(username)

        if not username or not msg_id:
            continue
        post_url = f"https://t.me/{username}/{msg_id}"
        if post_url in seen_urls:
            continue
        seen_urls.add(post_url)

        first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), text[:120])
        pub_raw = str(m.get("date") or m.get("date_iso") or "")
        pub = pub_raw[:10] if len(pub_raw) >= 10 and pub_raw[4:5] == "-" else None

        entries.append(
            {
                "url": post_url,
                "title": first_line[:220],
                "context": text[:2500],
                "published": pub,
                "canonical_channel": username,
                "source_kind": "telegram_mtproto",
                "discovered_at": now_iso,
            }
        )
    return entries, handles


def extract_channels_from_contacts_search(
    chats: list[dict[str, Any]],
    *,
    min_participants: int = 30,
) -> list[str]:
    """Filters global MTProto contacts.SearchRequest chats to relevant public channels."""
    handles: list[str] = []
    seen: set[str] = set()
    for ch in chats or []:
        if not isinstance(ch, dict):
            continue
        handle = telegram_discovery.normalize_handle(ch.get("username"))
        if not handle or handle.lower() in seen:
            continue
        title = str(ch.get("title") or "")
        participants = ch.get("participants_count")
        if isinstance(participants, int) and participants < min_participants:
            continue
        if SPAM_HANDLE_RE.search(f"{title} {handle}"):
            continue
        if not TOPIC_RE.search(f"{title} {handle}"):
            continue
        seen.add(handle.lower())
        handles.append(handle)
    return handles


def collect_mtproto_overlay(
    output_dir: Path,
    seed_handles: set[str],
    *,
    bridge_url: str | None = None,
    state_dir: Path | None = None,
    queries: list[str] | None = None,
    channel_queries: list[str] | None = None,
    limit_per_query: int = 30,
) -> dict[str, Any]:
    """Queries the isolated radar TelegramBridge (:39087) and writes ru_local_overlay.json + discovered_channels.json."""
    url = (bridge_url or os.environ.get("TG_RADAR_BRIDGE_URL") or DEFAULT_RADAR_BRIDGE_URL).rstrip("/")
    sdir = state_dir or Path(os.environ.get("TG_RADAR_STATE_DIR") or str(DEFAULT_RADAR_STATE_DIR))
    token = _load_bridge_token(sdir)
    if not token:
        return {"status": "skipped", "reason": "radar_bridge_token_missing", "entries": 0, "new_channels": 0}

    try:
        st_resp = _rpc(url, token, "status", {}, timeout=5.0)
    except Exception as e:
        return {"status": "offline", "reason": f"{type(e).__name__}: {e}", "entries": 0, "new_channels": 0}

    st_res = st_resp.get("result") or {}
    if not st_res.get("authorized"):
        return {"status": "awaiting_qr_auth", "reason": "radar_account_not_authorized", "entries": 0, "new_channels": 0}

    now_iso = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    all_matches: list[dict[str, Any]] = []
    global_chats: list[dict[str, Any]] = []
    errors: list[str] = []

    for q in queries or DEFAULT_QUERIES:
        try:
            resp = _rpc(url, token, "search_live", {"query": q, "limit": limit_per_query}, timeout=20.0)
            if resp.get("ok"):
                all_matches.extend((resp.get("result") or {}).get("matches") or [])
            else:
                errors.append(f"search_live:{q}: {resp.get('error')}")
        except Exception as e:
            errors.append(f"search_live:{q}: {type(e).__name__}")

    for cq in channel_queries or DEFAULT_CHANNEL_SEARCH_QUERIES:
        try:
            resp = _rpc(
                url,
                token,
                "mtproto_call",
                {"method": "contacts.SearchRequest", "params": {"q": cq, "limit": 20}},
                timeout=20.0,
            )
            if resp.get("ok"):
                inner = (resp.get("result") or {}).get("response") or {}
                global_chats.extend(inner.get("chats") or [])
            else:
                errors.append(f"contacts.Search:{cq}: {resp.get('error')}")
        except Exception as e:
            errors.append(f"contacts.Search:{cq}: {type(e).__name__}")

    entries, found_handles = normalize_mtproto_matches(all_matches, now_iso=now_iso)
    global_handles = extract_channels_from_contacts_search(global_chats)

    # Merge discovered channels from both search_live and global contacts.Search into docs/discovered_channels.json
    disc_path = output_dir / "discovered_channels.json"
    disc_data = telegram_discovery.load_discovered_channels(disc_path)
    fake_cands: dict[str, dict[str, Any]] = {
        e["url"]: {"sources": ["telegram"], "forward": {"origin_chan": e["canonical_channel"]}, "context": e["context"]}
        for e in entries
    }
    for gh in global_handles:
        fake_cands[f"https://t.me/{gh}/1"] = {
            "sources": ["telegram"],
            "forward": {"origin_chan": gh},
            "context": f"https://t.me/{gh}",
        }
    newly_added = telegram_discovery.harvest_snowball_channels(
        fake_cands, seed_handles, disc_data, now_iso=now_iso
    )
    disc_path.parent.mkdir(parents=True, exist_ok=True)
    disc_path.write_text(json.dumps(disc_data, ensure_ascii=False, indent=2), encoding="utf-8")

    # Write ru_local_overlay.json compatible with radar.py --overlay
    overlay_path = output_dir / "ru_local_overlay.json"
    overlay_payload = {
        "generated_at": now_iso,
        "source": "telegram_mtproto_radar_39087",
        "entries": entries,
        "discovered_global_channels": global_handles,
    }
    overlay_path.write_text(json.dumps(overlay_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "status": "ok",
        "entries": len(entries),
        "found_handles": len(found_handles),
        "global_channels": len(global_handles),
        "global_sample": global_handles[:15],
        "new_channels": len(newly_added),
        "newly_added": newly_added[:20],
        "errors": errors,
        "overlay_path": str(overlay_path),
    }
