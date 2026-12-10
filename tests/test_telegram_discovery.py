"""Unit tests for Telegram Discovery v3: hybrid mode, poll_hours sharding, and Snowball graph."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import radar
import telegram_discovery as td


def test_normalize_and_extract_handle():
    assert td.normalize_handle("@fcs_hse") == "fcs_hse"
    assert td.normalize_handle("Young_and_Yandex") == "Young_and_Yandex"
    assert td.normalize_handle("hackathons4u_bot") is None
    assert td.normalize_handle("+AbCdEf123") is None
    assert td.normalize_handle("joinchat") is None
    assert td.extract_handle_from_url("https://t.me/s/fcs_hse?q=%D1%85%D0%B0%D0%BA%D0%B0%D1%82%D0%BE%D0%BD") == "fcs_hse"
    assert td.extract_handle_from_url("https://t.me/vse_v_shad/1234") == "vse_v_shad"
    assert td.extract_handle_from_url("https://t.me/my_reg_bot") is None


def test_hybrid_mode_emits_stream_and_query_jobs():
    cfg = {
        "telegram_channels": [
            {"handle": "fcs_hse", "tier": 1, "mode": "hybrid", "max_pages": 3, "queries": ["хакатон", "конкурс"]},
        ]
    }
    jobs = radar.build_discovery_jobs(cfg, dt.date(2026, 12, 9))
    tg_jobs = [j for j in jobs if j["kind"] == "telegram"]
    urls = [j["url"] for j in tg_jobs]
    assert len(tg_jobs) == 3
    assert "https://t.me/s/fcs_hse" in urls
    assert any("?q=" in u for u in urls)
    stream_job = [j for j in tg_jobs if j["url"] == "https://t.me/s/fcs_hse"][0]
    query_jobs = [j for j in tg_jobs if "?q=" in j["url"]]
    assert stream_job["max_pages"] == 3
    assert all(j["max_pages"] == 1 for j in query_jobs)


def test_sharding_respects_poll_hours_and_tier1_priority():
    now = dt.datetime(2026, 12, 9, 12, 0, tzinfo=dt.timezone.utc)
    seed = [
        {"handle": "tier1_due", "tier": 1, "mode": "stream", "poll_hours": 6},
        {"handle": "tier1_fresh", "tier": 1, "mode": "stream", "poll_hours": 6},
        {"handle": "tier2_due", "tier": 2, "mode": "query", "poll_hours": 24},
        {"handle": "tier3_due", "tier": 3, "mode": "query", "poll_hours": 48},
    ]
    state = {
        "channels": {
            "tier1_due": {"last_polled_at": "2026-12-09T04:00:00Z", "total_hits": 5, "consecutive_empty": 0},
            "tier1_fresh": {"last_polled_at": "2026-12-09T10:00:00Z", "total_hits": 2, "consecutive_empty": 0},
            "tier2_due": {"last_polled_at": "2026-12-08T01:00:00Z", "total_hits": 1, "consecutive_empty": 0},
        }
    }
    selected = td.select_due_channels(seed, None, state, now_utc=now, max_per_run=2)
    handles = [c["handle"] for c in selected]
    assert "tier1_due" in handles
    assert "tier1_fresh" not in handles
    assert len(handles) == 2


def test_snowball_harvest_and_cooldown():
    candidates = {
        "https://t.me/fcs_hse/1001": {
            "sources": ["telegram"],
            "forward": {"origin_chan": "yandex_games_dev", "origin_url": "https://t.me/yandex_games_dev/55"},
            "outbound_links": ["https://t.me/shad_announcements/12", "https://t.me/reg_helper_bot"],
            "context": "Подробности в t.me/hse_hack_club и у @fcs_hse",
        }
    }
    discovered = {"version": 1, "channels": {}}
    added = td.harvest_snowball_channels(
        candidates,
        seed_handles={"fcs_hse"},
        discovered_channels=discovered,
        now_iso="2026-12-09T12:00:00Z",
    )
    assert set(added) == {"yandex_games_dev", "shad_announcements", "hse_hack_club"}
    assert "reg_helper_bot" not in discovered["channels"]
    assert "fcs_hse" not in discovered["channels"]

    now = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)
    state = {
        "channels": {
            "yandex_games_dev": {
                "last_polled_at": "2026-12-09T12:00:00Z",
                "total_hits": 0,
                "consecutive_empty": 12,
            }
        }
    }
    due = td.select_due_channels([], discovered, state, now_utc=now, max_per_run=50)
    due_handles = {c["handle"] for c in due}
    assert "yandex_games_dev" not in due_handles
    assert "shad_announcements" in due_handles


def test_update_channel_state_ignores_hard_errors():
    state = {"version": 1, "channels": {}}
    checks = [
        {"kind": "telegram", "url": "https://t.me/s/fcs_hse", "count": 2, "error": None},
        {"kind": "telegram", "url": "https://t.me/s/broken_chan", "count": 0, "error": "timeout"},
    ]
    td.update_channel_state(state, checks, now_iso="2026-12-09T12:00:00Z")
    assert state["channels"]["fcs_hse"]["total_hits"] == 2
    assert state["channels"]["fcs_hse"]["consecutive_empty"] == 0
    assert "broken_chan" not in state["channels"]


def test_sources_json_has_no_duplicate_telegram_handles_and_tme_ratelimit():
    src = json.loads(Path("sources.json").read_text(encoding="utf-8"))
    handles = [c["handle"].lstrip("@").lower() for c in src["telegram_channels"]]
    assert len(handles) == len(set(handles)), "Duplicate Telegram handles in sources.json"
    assert len(handles) >= 50
    assert src["domain_policies"]["per_host_delay_ms"].get("t.me", 0) >= 300
    fcs = [c for c in src["telegram_channels"] if c["handle"] == "fcs_hse"][0]
    assert fcs["mode"] == "hybrid"
