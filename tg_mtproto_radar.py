r"""Optional local Telegram MTProto global discovery via local TelegramBridge.

Prefers the dedicated second-account radar profile (TG_RADAR_BRIDGE_URL / state_radar) when online,
and falls back to the primary local TelegramBridge (TG_PRIMARY_BRIDGE_URL / state) in strictly read-only
mode (status / search_live / contacts.SearchRequest) when the radar daemon is offline.
Gracefully degrades to a no-op if no bridge is reachable or authorized.
"""
from __future__ import annotations

import datetime as dt
import http.client
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import telegram_discovery

_ROOT = Path(__file__).resolve().parent


def _load_dotenv_defaults() -> None:
    env_file = _ROOT / ".env"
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

_DEFAULT_BRIDGE_ROOT = Path(os.environ.get("TG_BRIDGE_ROOT", str(Path.home() / "AgentInfra" / "TelegramBridge")))
DEFAULT_RADAR_BRIDGE_URL = os.environ.get("TG_RADAR_BRIDGE_URL", "http://127.0.0.1:18087").strip()
DEFAULT_RADAR_STATE_DIR = Path(os.environ.get("TG_RADAR_STATE_DIR", str(_DEFAULT_BRIDGE_ROOT / "state_radar")))
DEFAULT_PRIMARY_BRIDGE_URL = os.environ.get("TG_PRIMARY_BRIDGE_URL", "http://127.0.0.1:18085").strip()
DEFAULT_PRIMARY_STATE_DIR = Path(os.environ.get("TG_PRIMARY_STATE_DIR", str(_DEFAULT_BRIDGE_ROOT / "state")))
DEFAULT_BRIDGE_CANDIDATES: tuple[tuple[str, Path], ...] = (
    (DEFAULT_RADAR_BRIDGE_URL, DEFAULT_RADAR_STATE_DIR),
    (DEFAULT_PRIMARY_BRIDGE_URL, DEFAULT_PRIMARY_STATE_DIR),
)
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
    parsed = urlsplit(base_url.rstrip("/"))
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path_prefix = parsed.path.rstrip("/")
    body = json.dumps({"op": op, "args": args or {}}).encode("utf-8")
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            f"{path_prefix}/rpc",
            body=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "User-Agent": "hackathon-radar-mtproto/1.0",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status}: {raw[:160]}")
        return json.loads(raw)
    finally:
        conn.close()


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


def _resolve_live_bridge(
    *,
    bridge_url: str | None = None,
    state_dir: Path | None = None,
) -> tuple[str | None, str | None, dict[str, Any]]:
    """Probe configured TelegramBridge endpoints and return (url, token, status_info)."""
    env_url = os.environ.get("TG_RADAR_BRIDGE_URL", "").strip()
    env_sdir = os.environ.get("TG_RADAR_STATE_DIR", "").strip()

    candidates: list[tuple[str, Path]] = []
    if bridge_url or state_dir is not None:
        u = (bridge_url or env_url or DEFAULT_RADAR_BRIDGE_URL).rstrip("/")
        if state_dir is not None:
            sd = state_dir
        elif env_sdir:
            sd = Path(env_sdir)
        elif u == DEFAULT_PRIMARY_BRIDGE_URL.rstrip("/"):
            sd = DEFAULT_PRIMARY_STATE_DIR
        else:
            sd = DEFAULT_RADAR_STATE_DIR
        candidates.append((u, sd))
    else:
        for u, sd in DEFAULT_BRIDGE_CANDIDATES:
            candidates.append((u.rstrip("/"), sd))

    attempts: list[str] = []
    saw_token = False
    for cand_url, cand_sdir in candidates:
        token = _load_bridge_token(cand_sdir)
        if not token:
            attempts.append(f"{cand_url}:token_missing")
            continue
        saw_token = True
        try:
            st_resp = _rpc(cand_url, token, "status", {}, timeout=5.0)
        except Exception as e:
            attempts.append(f"{cand_url}:{type(e).__name__}:{e}")
            continue
        st_res = st_resp.get("result") or {}
        if st_res.get("authorized"):
            return cand_url, token, {"status": "ok", "bridge_url": cand_url}
        attempts.append(f"{cand_url}:not_authorized")

    if not saw_token:
        return None, None, {"status": "skipped", "reason": "radar_bridge_token_missing", "attempts": attempts}
    if any(a.endswith(":not_authorized") for a in attempts) and not any("Error" in a for a in attempts):
        return None, None, {"status": "awaiting_qr_auth", "reason": "radar_account_not_authorized", "attempts": attempts}
    return None, None, {"status": "offline", "reason": "; ".join(attempts) or "bridge_unreachable", "attempts": attempts}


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
    """Queries live local TelegramBridge (radar profile preferred, primary bridge fallback) and writes overlay + discovered channels."""
    url, token, probe = _resolve_live_bridge(bridge_url=bridge_url, state_dir=state_dir)
    if not url or not token:
        return {
            "status": probe.get("status", "offline"),
            "reason": probe.get("reason", "bridge_unreachable"),
            "entries": 0,
            "new_channels": 0,
        }

    port = urlsplit(url).port or 18085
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
        "source": f"telegram_mtproto_radar_{port}",
        "bridge_url": url,
        "entries": entries,
        "discovered_global_channels": global_handles,
    }
    overlay_path.write_text(json.dumps(overlay_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    return {
        "status": "ok",
        "bridge_url": url,
        "entries": len(entries),
        "found_handles": len(found_handles),
        "global_channels": len(global_handles),
        "global_sample": global_handles[:15],
        "new_channels": len(newly_added),
        "newly_added": newly_added[:20],
        "errors": errors,
        "overlay_path": str(overlay_path),
    }
