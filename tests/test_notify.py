import datetime as dt
import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import notify

ROOT = Path(__file__).resolve().parent.parent
TODAY = dt.date(2026, 12, 8)
NOW_UTC = dt.datetime(2026, 12, 8, 9, 0, tzinfo=dt.timezone.utc)


def make_v2_item(
    *,
    title: str = "AI Agents Cup 2026",
    url: str = "https://codenrock.com/contests/ai-agents-cup",
    cluster_id: str | None = "evt_ai_cup_001",
    state: str = "review",
    tier: str = "S",
    rank_score: float = 59.0,
    score_median: float = 63.5,
    score_ucb: float = 68.0,
    score_ci_low: float = 52.0,
    score_ci_high: float = 75.0,
    confidence: float = 0.84,
    v_gate: float = 0.87,
    deadline: str | None = "2026-12-12",
    rollover_risk: bool = False,
    has_conflict_ended: bool = False,
    prize_rub: int | None = 1_000_000,
    prize_display: str = "1 млн ₽",
    ev_risk_adj: float | None = 185.0,
    est_teams: float = 45.0,
    win_prob_top3: float = 0.18,
    registration_links: list[str] | None = None,
    tags: list[str] | None = None,
    summary_ru: str = "Высокий приоритет (S): ~185 ₽/ч, ~45 команд, шанс топ-3 ~18%.",
    sources: list[dict] | None = None,
) -> dict:
    return {
        "cluster_id": cluster_id,
        "url": url,
        "title": title,
        "state": state,
        "published": "2026-12-07",
        "first_seen": "2026-12-08",
        "deadline": deadline,
        "rollover_risk": rollover_risk,
        "has_conflict_ended": has_conflict_ended,
        "prize_rub": prize_rub,
        "prize_display": prize_display,
        "roi_score": int(round(rank_score)),
        "model_version": "hgb-lcb-v2.0",
        "rank_score": rank_score,
        "score_median": score_median,
        "score_ucb": score_ucb,
        "score_ci_low": score_ci_low,
        "score_ci_high": score_ci_high,
        "confidence": confidence,
        "tier": tier,
        "format_mode": "online",
        "tags": tags if tags is not None else ["AI/LLM", "Онлайн"],
        "registration_links": registration_links if registration_links is not None else ["https://codenrock.com/contests/ai-agents-cup/register"],
        "source_kinds": ["codenrock", "hacklist"],
        "independent_sources_count": len(sources) if sources else 2,
        "sources": sources
        or [
            {"url": url, "kind": "codenrock", "domain": "codenrock.com", "source_family": "codenrock.com"},
            {"url": "https://hacklist.ru/itevents/ai-agents-cup", "kind": "hacklist", "domain": "hacklist.ru", "source_family": "hacklist.ru"},
        ],
        "explanation": {
            "summary_ru": summary_ru,
            "gate": {"v_gate": v_gate, "p_event": 0.96, "p_active": 0.94, "p_fit": 0.96, "passed": v_gate >= 0.25},
            "pillars": {
                "econ": {"value": 0.55, "weight": 0.44, "sigma": 0.10},
                "act": {"value": 0.95, "weight": 0.30, "sigma": 0.05},
                "fit": {"value": 0.65, "weight": 0.26, "sigma": 0.05},
            },
            "economics": {
                "prize_raw_rub": prize_rub,
                "prize_kind": "cash",
                "cash_multiplier": 1.0,
                "n_tracks": 1,
                "prize_per_track_rub": prize_rub,
                "est_teams_per_track": est_teams,
                "teams_observed": False,
                "win_prob_top3": win_prob_top3,
                "ev_point_rub_per_hour": (ev_risk_adj or 0) * 1.3 if ev_risk_adj else None,
                "ev_risk_adj_rub_per_hour": ev_risk_adj,
            },
            "uncertainty": {"sigma_total": 0.08, "s_lognormal": 0.14, "corroborating_sources": 2, "missing_fields": []},
            "reasons": ["+ Сильный приз на трек"],
            "warnings": [],
        },
    }


class NotifyTest(unittest.TestCase):
    def test_noise_gate_blocks_filtered_and_low_vgate(self):
        records = [
            make_v2_item(title="ETICON 22.5M Итоги", cluster_id="evt_n1", tier="filtered_noise", v_gate=0.02, rank_score=0.2),
            make_v2_item(title="Low v_gate event", cluster_id="evt_n2", tier="A", v_gate=0.40, rank_score=48.0),
            make_v2_item(title="Conflict ended", cluster_id="evt_n3", tier="S", v_gate=0.80, has_conflict_ended=True),
            make_v2_item(title="Closed state", cluster_id="evt_n4", state="closed", tier="S", v_gate=0.90),
            make_v2_item(title="Expired yesterday", cluster_id="evt_n5", deadline="2026-12-07", tier="S", v_gate=0.90),
        ]
        items = [notify.normalize_alert_item(r, TODAY) for r in records]
        res = notify.evaluate_alerts(items, {"version": 2, "events": {}}, NOW_UTC)
        self.assertEqual(res["selected"], [])
        self.assertEqual(sum(res["suppressed"].values()), 5)

    def test_bucket_subsumption_prevents_same_day_double_send(self):
        raw = make_v2_item(title="AvitoTech ML CUP", cluster_id="evt_avito", deadline="2026-12-08", tier="A", rank_score=46.3)
        item = notify.normalize_alert_item(raw, TODAY)

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "notify_state.json"
            state = notify.load_state(state_path)
            res1 = notify.evaluate_alerts([item], state, NOW_UTC)
            self.assertEqual(len(res1["selected"]), 1)
            self.assertEqual(res1["selected"][0]["bucket"], "dl_24h")

            committed = notify.commit_state_atomic(state_path, state, res1["selected"], NOW_UTC)
            self.assertEqual(
                set(committed["events"]["cluster:evt_avito"]["sent_buckets"]),
                {"dl_24h", "dl_72h", "initial_high_roi"},
            )

            # Re-run 5 hours later: 0 alerts (subsumption + cooldown)
            later = NOW_UTC + dt.timedelta(hours=5)
            res2 = notify.evaluate_alerts([item], committed, later)
            self.assertEqual(res2["selected"], [])

            # Even 25 hours later, initial_high_roi must remain subsumed
            item_no_dl = notify.normalize_alert_item(
                make_v2_item(title="AvitoTech ML CUP", cluster_id="evt_avito", deadline=None, tier="A", rank_score=46.3),
                TODAY + dt.timedelta(days=1),
            )
            res3 = notify.evaluate_alerts([item_no_dl], committed, NOW_UTC + dt.timedelta(hours=25))
            self.assertEqual(res3["selected"], [])

    def test_20h_global_cooldown(self):
        # Sent dl_72h at 09:00; 10 hours later deadline hits <=1d, must be blocked by 20h cooldown;
        # at 21 hours later, dl_24h fires.
        raw_d0 = make_v2_item(title="Fast Sprint", cluster_id="evt_cd", deadline="2026-12-10", tier="A", rank_score=45.0)
        item_d0 = notify.normalize_alert_item(raw_d0, TODAY)
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            r1 = notify.evaluate_alerts([item_d0], {"version": 2, "events": {}}, NOW_UTC)
            self.assertEqual(r1["selected"][0]["bucket"], "dl_72h")
            st = notify.commit_state_atomic(sp, {"version": 2, "events": {}}, r1["selected"], NOW_UTC)

            # Pretend deadline moved closer to 1 day left after only 10h
            raw_urgent = make_v2_item(title="Fast Sprint", cluster_id="evt_cd", deadline="2026-12-09", tier="A", rank_score=45.0)
            item_urgent = notify.normalize_alert_item(raw_urgent, TODAY)
            r_blocked = notify.evaluate_alerts([item_urgent], st, NOW_UTC + dt.timedelta(hours=10))
            self.assertEqual(r_blocked["selected"], [])
            self.assertEqual(r_blocked["suppressed"].get("cooldown"), 1)

            r_allowed = notify.evaluate_alerts([item_urgent], st, NOW_UTC + dt.timedelta(hours=21))
            self.assertEqual(len(r_allowed["selected"]), 1)
            self.assertEqual(r_allowed["selected"][0]["bucket"], "dl_24h")

    def test_cluster_dedup_across_mirror_urls(self):
        raw1 = make_v2_item(
            title="DatsEscape GameThon",
            url="https://t.me/hackathons/960",
            cluster_id="evt_dats",
            deadline="2026-12-15",
            tier="S",
            rank_score=59.0,
        )
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            it1 = notify.normalize_alert_item(raw1, TODAY)
            r1 = notify.evaluate_alerts([it1], {"version": 2, "events": {}}, NOW_UTC)
            self.assertEqual(len(r1["selected"]), 1)
            st = notify.commit_state_atomic(sp, {"version": 2, "events": {}}, r1["selected"], NOW_UTC)

            # Mirror 1: different URL, same cluster_id
            raw2 = make_v2_item(
                title="Геймтон DatsEscape (зеркало)",
                url="https://hacklist.ru/itevents/datsescape/",
                cluster_id="evt_dats",
                deadline="2026-12-15",
                tier="S",
                rank_score=59.5,
            )
            it2 = notify.normalize_alert_item(raw2, TODAY + dt.timedelta(days=2))
            r2 = notify.evaluate_alerts([it2], st, NOW_UTC + dt.timedelta(days=2))
            self.assertEqual(r2["selected"], [])

            # Mirror 2: missing cluster_id, new URL, same core title + deadline signature
            raw3 = make_v2_item(
                title="DatsEscape GameThon 2026",
                url="https://example.org/repost/datsescape",
                cluster_id=None,
                deadline="2026-12-15",
                tier="S",
                rank_score=59.0,
            )
            it3 = notify.normalize_alert_item(raw3, TODAY + dt.timedelta(days=2))
            r3 = notify.evaluate_alerts([it3], st, NOW_UTC + dt.timedelta(days=2))
            self.assertEqual(r3["selected"], [])

    def test_deadline_progression_72h_to_24h(self):
        raw = make_v2_item(
            title="Физтех Решение",
            cluster_id="evt_mipt",
            deadline="2026-12-14",
            tier="B",
            rank_score=37.0,
            prize_rub=200_000,
            ev_risk_adj=110.0,
            confidence=0.72,
        )
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            st = {"version": 2, "events": {}}

            # Day 0 (6 days left): Tier B <500k -> 0 alerts
            d0 = notify.normalize_alert_item(raw, dt.date(2026, 12, 8))
            self.assertEqual(notify.evaluate_alerts([d0], st, NOW_UTC)["selected"], [])

            # Day 3 (3 days left): triggers dl_72h
            t3 = NOW_UTC + dt.timedelta(days=3)
            d3 = notify.normalize_alert_item(raw, dt.date(2026, 12, 11))
            r3 = notify.evaluate_alerts([d3], st, t3)
            self.assertEqual([a["bucket"] for a in r3["selected"]], ["dl_72h"])
            st = notify.commit_state_atomic(sp, st, r3["selected"], t3)

            # Day 4 (2 days left): dl_72h already sent -> 0 alerts
            t4 = NOW_UTC + dt.timedelta(days=4)
            d4 = notify.normalize_alert_item(raw, dt.date(2026, 12, 12))
            self.assertEqual(notify.evaluate_alerts([d4], st, t4)["selected"], [])

            # Day 5 (1 day left): escalates to dl_24h
            t5 = NOW_UTC + dt.timedelta(days=5)
            d5 = notify.normalize_alert_item(raw, dt.date(2026, 12, 13))
            r5 = notify.evaluate_alerts([d5], st, t5)
            self.assertEqual([a["bucket"] for a in r5["selected"]], ["dl_24h"])

    def test_rollover_deadline_never_triggers_urgent(self):
        raw = make_v2_item(
            title="Т1 Код Март",
            cluster_id="evt_rollover",
            deadline="2026-12-09",
            rollover_risk=True,
            tier="B",
            rank_score=30.0,
            prize_rub=100_000,
            ev_risk_adj=80.0,
        )
        item = notify.normalize_alert_item(raw, TODAY)
        res = notify.evaluate_alerts([item], {"version": 2, "events": {}}, NOW_UTC)
        self.assertEqual(res["selected"], [])

        # Also test inferred 2027 rollover without explicit flag
        raw_inferred = make_v2_item(title="Весенний Хакатон без года", deadline="2027-04-20", rollover_risk=False)
        del raw_inferred["rollover_risk"]
        it_inf = notify.normalize_alert_item(raw_inferred, TODAY)
        self.assertTrue(it_inf["rollover_risk"])

    def test_material_upgrade_vs_minor_edit(self):
        base = make_v2_item(
            title="Lenta Tech Hack",
            cluster_id="evt_lenta",
            deadline=None,
            tier="A",
            rank_score=42.0,
            prize_rub=500_000,
        )
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state.json"
            it0 = notify.normalize_alert_item(base, TODAY)
            r0 = notify.evaluate_alerts([it0], {"version": 2, "events": {}}, NOW_UTC)
            self.assertEqual([a["bucket"] for a in r0["selected"]], ["initial_high_roi"])
            st = notify.commit_state_atomic(sp, {"version": 2, "events": {}}, r0["selected"], NOW_UTC)

            # Minor edit +3 days later -> 0 alerts
            minor = make_v2_item(
                title="Lenta Tech Hack (обновлён текст)",
                cluster_id="evt_lenta",
                deadline=None,
                tier="A",
                rank_score=43.5,
                prize_rub=500_000,
            )
            r_minor = notify.evaluate_alerts(
                [notify.normalize_alert_item(minor, TODAY + dt.timedelta(days=3))],
                st,
                NOW_UTC + dt.timedelta(days=3),
            )
            self.assertEqual(r_minor["selected"], [])

            # Material upgrade (+12 score and 2x prize) after only 24h -> blocked by 48h upgrade cooldown
            major = make_v2_item(
                title="Lenta Tech Hack",
                cluster_id="evt_lenta",
                deadline="2026-12-25",
                tier="S",
                rank_score=56.0,
                prize_rub=1_000_000,
            )
            r_early = notify.evaluate_alerts(
                [notify.normalize_alert_item(major, TODAY + dt.timedelta(days=1))],
                st,
                NOW_UTC + dt.timedelta(hours=24),
            )
            self.assertEqual(r_early["selected"], [])
            self.assertEqual(r_early["suppressed"].get("cooldown"), 1)

            # Material upgrade after 50h -> fires material_upgrade
            r_ok = notify.evaluate_alerts(
                [notify.normalize_alert_item(major, TODAY + dt.timedelta(days=2))],
                st,
                NOW_UTC + dt.timedelta(hours=50),
            )
            self.assertEqual([a["bucket"] for a in r_ok["selected"]], ["material_upgrade"])

    def test_dry_run_no_network_and_no_state_mutation(self):
        cat = {
            "date": "2026-12-08",
            "status": "ok",
            "checks": [{"kind": "codenrock", "url": "https://codenrock.com/", "count": 5, "error": None}],
            "keenable": {"status": "disabled"},
            "changes": [make_v2_item()],
            "review": [make_v2_item()],
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cat_p = td_path / "catalog.json"
            dig_p = td_path / "digest.md"
            st_p = td_path / "notify_state.json"
            cat_p.write_text(json.dumps(cat, ensure_ascii=False), encoding="utf-8")

            env_patch = {"TELEGRAM_BOT_TOKEN": "123456:FAKE_TOKEN_DRYRUN", "TELEGRAM_CHAT_ID": "999999"}
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(notify.requests.Session, "post", side_effect=AssertionError("HTTP forbidden in dry-run")),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = notify.main(
                        [
                            "--dry-run",
                            "--json-summary",
                            "--catalog",
                            str(cat_p),
                            "--health",
                            str(td_path / "missing_health.json"),
                            "--digest",
                            str(dig_p),
                            "--state",
                            str(st_p),
                        ],
                        now=NOW_UTC,
                    )
            self.assertEqual(rc, 0)
            self.assertFalse(st_p.exists())
            self.assertTrue(dig_p.exists())
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["mode"], "dry_run")
            self.assertEqual(summary["selected_count"], 1)
            self.assertEqual(summary["delivery_status"], "dry_run")

    def test_digest_md_generated_without_secrets(self):
        cat = {
            "date": "2026-12-08",
            "status": "partial",
            "checks": [
                {"kind": "codenrock", "url": "https://codenrock.com/", "count": 10, "error": None},
                {"kind": "links", "url": "https://news.itmo.ru/ru/", "count": 0, "error": "RemoteDisconnected"},
            ],
            "keenable": {"status": "disabled"},
            "changes": [
                make_v2_item(title="Новый Топ Хакатон", cluster_id="evt_new1", deadline="2026-12-10"),
                make_v2_item(title="Шумная новость", cluster_id="evt_noise1", tier="filtered_noise", v_gate=0.05),
            ],
            "review": [
                make_v2_item(title="Новый Топ Хакатон", cluster_id="evt_new1", deadline="2026-12-10"),
                make_v2_item(title="Шумная новость", cluster_id="evt_noise1", tier="filtered_noise", v_gate=0.05),
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cat_p = td_path / "catalog.json"
            dig_p = td_path / "digest.md"
            st_p = td_path / "state.json"
            cat_p.write_text(json.dumps(cat, ensure_ascii=False), encoding="utf-8")

            clean_env = {k: v for k, v in os.environ.items() if k not in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID")}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with redirect_stdout(io.StringIO()):
                    rc1 = notify.main(
                        ["--catalog", str(cat_p), "--health", str(td_path / "no.json"), "--digest", str(dig_p), "--state", str(st_p)],
                        now=NOW_UTC,
                    )
                    first_md = dig_p.read_text(encoding="utf-8")
                    rc2 = notify.main(
                        ["--catalog", str(cat_p), "--health", str(td_path / "no.json"), "--digest", str(dig_p), "--state", str(st_p)],
                        now=NOW_UTC + dt.timedelta(hours=5),
                    )
                    second_md = dig_p.read_text(encoding="utf-8")

            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            # Deterministic output: identical markdown on identical catalog
            self.assertEqual(first_md, second_md)
            self.assertIn("Срочные дедлайны (≤ 7 дней)", first_md)
            self.assertIn("TOP-10 по риск-скорректированному ROI", first_md)
            self.assertIn("Новый Топ Хакатон", first_md)
            self.assertNotIn("Шумная новость", first_md)
            self.assertIn("news.itmo.ru", first_md)

    def test_telegram_html_escaping_and_unsafe_url(self):
        evil = make_v2_item(
            title='Hack <script>alert("xss")</script> & Partners',
            url="javascript:alert(1)",
            registration_links=["javascript:void(0)", "data:text/html,evil", "https://safe.example.com/reg?a=1&b=2"],
            summary_ru='Приз > 500k & "быстрый старт" <tag>',
        )
        item = notify.normalize_alert_item(evil, TODAY)
        self.assertEqual(item["url"], "")
        self.assertEqual(item["registration_links"], ["https://safe.example.com/reg?a=1&b=2"])

        chunks = notify.format_telegram_html_chunks(
            [{"bucket": "initial_high_roi", "priority": 2, "state_key": item["event_key"], "item": item}],
            "2026-12-08",
        )
        self.assertEqual(len(chunks), 1)
        txt = chunks[0]["text"]
        self.assertNotIn("<script>", txt)
        self.assertNotIn("javascript:", txt)
        self.assertNotIn("data:text/html", txt)
        self.assertIn("&lt;script&gt;", txt)
        self.assertIn("https://safe.example.com/reg?a=1&amp;b=2", txt)

    def test_utf16_chunking_with_emojis_and_long_titles(self):
        alerts = []
        for i in range(15):
            raw = make_v2_item(
                title=f"🚀🔥💎 Супер-хакатон #{i} " + ("Очень длинное название IT/AI конкурса с <тегами> & эмодзи 🎯 " * 4),
                url=f"https://example.org/events/super-hack-{i}",
                cluster_id=f"evt_long_{i}",
                deadline="2026-12-10",
                summary_ru="🔥 " + ("Подробное аналитическое описание экономики и условий участия " * 4),
            )
            item = notify.normalize_alert_item(raw, TODAY)
            alerts.append({"bucket": "dl_72h", "priority": 1, "state_key": item["event_key"], "item": item})

        chunks = notify.format_telegram_html_chunks(alerts, "2026-12-08", overflow_count=4)
        self.assertGreaterEqual(len(chunks), 2)
        total_alerts = 0
        for ch in chunks:
            self.assertLessEqual(notify.utf16_len(ch["text"]), notify.TELEGRAM_UTF16_LIMIT)
            self.assertEqual(ch["utf16_len"], notify.utf16_len(ch["text"]))
            # Verify balanced HTML tags in every chunk
            for tag in ("b", "i", "a"):
                opens = len(re.findall(rf"<{tag}(?:\s[^>]*)?>", ch["text"]))
                closes = len(re.findall(rf"</{tag}>", ch["text"]))
                self.assertEqual(opens, closes, f"Unbalanced <{tag}> in chunk")
            total_alerts += len(ch["alerts"])
        self.assertEqual(total_alerts, 15)
        self.assertIn("полном дайджесте", chunks[-1]["text"])

    def test_token_redacted_on_delivery_failure_and_429_retry(self):
        secret_token = "987654321:AAH_SUPER_SECRET_TOKEN_DO_NOT_LEAK"
        item = notify.normalize_alert_item(make_v2_item(), TODAY)
        chunks = notify.format_telegram_html_chunks(
            [{"bucket": "initial_high_roi", "priority": 2, "state_key": item["event_key"], "item": item}],
            "2026-12-08",
        )

        # Case 1: network exception containing full URL with token
        class FailingSession:
            trust_env = True

            def post(self, url, **kwargs):
                raise notify.requests.ConnectionError(f"Failed connecting to {url}")

            def close(self):
                pass

        delivered, err = notify.send_telegram_chunks(
            secret_token, "12345", chunks, session=FailingSession(), sleep_fn=lambda _: None
        )
        self.assertEqual(delivered, [])
        self.assertIsNotNone(err)
        self.assertNotIn(secret_token, err)
        self.assertIn("bot<REDACTED>", err)

        # Case 2: HTTP 429 Retry-After then 200 OK
        class RetrySession:
            trust_env = True

            def __init__(self):
                self.calls = 0

            def post(self, url, **kwargs):
                self.calls += 1
                resp = mock.Mock()
                if self.calls == 1:
                    resp.status_code = 429
                    resp.ok = False
                    resp.json.return_value = {"ok": False, "parameters": {"retry_after": 2}}
                else:
                    resp.status_code = 200
                    resp.ok = True
                    resp.json.return_value = {"ok": True, "result": {"message_id": 77}}
                return resp

            def close(self):
                pass

        sleeps: list[float] = []
        rs = RetrySession()
        delivered2, err2 = notify.send_telegram_chunks(
            secret_token, "12345", chunks, session=rs, sleep_fn=sleeps.append
        )
        self.assertIsNone(err2)
        self.assertEqual(len(delivered2), 1)
        self.assertEqual(rs.calls, 2)
        self.assertEqual(sleeps, [2.0])

        # Case 3: end-to-end live failure must NOT commit state and must redact stderr
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            cat_p = td_p / "catalog.json"
            dig_p = td_p / "digest.md"
            st_p = td_p / "notify_state.json"
            cat_p.write_text(
                json.dumps({"date": "2026-12-08", "status": "ok", "checks": [], "changes": [], "review": [make_v2_item()]}),
                encoding="utf-8",
            )
            env_patch = {"TELEGRAM_BOT_TOKEN": secret_token, "TELEGRAM_CHAT_ID": "12345"}
            err_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(
                    notify.requests.Session,
                    "post",
                    side_effect=notify.requests.ConnectionError(f"boom https://api.telegram.org/bot{secret_token}/sendMessage"),
                ),
                mock.patch.object(notify.time, "sleep", lambda _: None),
                redirect_stdout(io.StringIO()),
                redirect_stderr(err_buf),
            ):
                rc = notify.main(
                    ["--catalog", str(cat_p), "--health", str(td_p / "x.json"), "--digest", str(dig_p), "--state", str(st_p)],
                    now=NOW_UTC,
                )
            self.assertEqual(rc, 1)
            self.assertFalse(st_p.exists())
            self.assertNotIn(secret_token, err_buf.getvalue())

    def test_legacy_v1_catalog_compatibility(self):
        # 1. Verify backward-compatible handling of legacy v1 catalog schema (without model_version / explanation)
        v1_cat = {
            "date": "2026-12-08",
            "status": "partial",
            "checks": [{"kind": "codenrock", "url": "https://codenrock.com/", "count": 2, "error": None}],
            "keenable": {"status": "disabled"},
            "changes": [],
            "review": [
                {
                    "url": "https://codenrock.com/contests/v1-open-hack",
                    "title": "Legacy Open AI Hack 2026",
                    "state": "review",
                    "deadline": "2026-12-10",
                    "prize_rub": 600_000,
                    "prize_display": "600 тыс. ₽",
                    "roi_score": 52,
                    "profit_score": 65,
                    "competition_score": 40,
                    "source_kinds": ["codenrock"],
                    "registration_links": ["https://codenrock.com/contests/v1-open-hack"],
                    "evidence_excerpt": "Открыта регистрация до 10 декабря 2026.",
                    "detail_error": None,
                },
                {
                    "url": "https://sbi.tusur.ru/eticon_grandfinal",
                    "title": "ETICON 22.5M: подводим итоги гранд-финала",
                    "state": "review",
                    "deadline": None,
                    "prize_rub": 22_500_000,
                    "roi_score": 50,
                    "source_kinds": ["keenable"],
                    "registration_links": [],
                    "evidence_excerpt": "Прошла церемония награждения победителей, решения вышли на проектную мощность.",
                    "detail_error": None,
                },
                {
                    "url": "https://example.ru/news/energy-ai",
                    "title": "ИИ-ассистенты для энергетики: хакатон завершился",
                    "state": "review",
                    "deadline": None,
                    "roi_score": 49,
                    "source_kinds": ["keenable"],
                    "registration_links": [],
                    "evidence_excerpt": "Финал состоялся, стали победителями студенты.",
                    "detail_error": None,
                },
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            v1_p = td_p / "v1_catalog.json"
            dig_v1 = td_p / "v1_digest.md"
            st_v1 = td_p / "v1_state.json"
            v1_p.write_text(json.dumps(v1_cat, ensure_ascii=False), encoding="utf-8")
            out_v1 = io.StringIO()
            with redirect_stdout(out_v1):
                rc_v1 = notify.main(
                    ["--dry-run", "--json-summary", "--catalog", str(v1_p), "--health", str(td_p / "missing.json"), "--digest", str(dig_v1), "--state", str(st_v1)],
                    now=NOW_UTC,
                )
            self.assertEqual(rc_v1, 0)
            self.assertFalse(st_v1.exists())
            sum_v1 = json.loads(out_v1.getvalue())
            self.assertEqual(sum_v1["selected_count"], 1)
            self.assertEqual(sum_v1["suppressed"].get("filtered_noise"), 2)
            dig_v1_txt = dig_v1.read_text(encoding="utf-8")
            self.assertIn("Legacy Open AI Hack 2026", dig_v1_txt)
            self.assertNotIn("ETICON", dig_v1_txt)
            self.assertNotIn("ИИ-ассистенты для энергетики", dig_v1_txt)

        # 2. Verify live merged docs/catalog.json (v2 HGB-LCB + EventCluster) end-to-end
        real_cat = ROOT / "docs" / "catalog.json"
        self.assertTrue(real_cat.exists())
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            dig_p = td_p / "digest.md"
            st_p = td_p / "state.json"
            out_buf = io.StringIO()
            with redirect_stdout(out_buf):
                rc = notify.main(
                    [
                        "--dry-run",
                        "--json-summary",
                        "--catalog",
                        str(real_cat),
                        "--health",
                        str(ROOT / "docs" / "health.json"),
                        "--digest",
                        str(dig_p),
                        "--state",
                        str(st_p),
                    ],
                    now=NOW_UTC,
                )
            self.assertEqual(rc, 0)
            self.assertFalse(st_p.exists())
            summary = json.loads(out_buf.getvalue())
            self.assertGreater(summary["total_candidates"], 0)
            self.assertLessEqual(summary["selected_count"], notify.DEFAULT_MAX_ALERTS)
            digest_text = dig_p.read_text(encoding="utf-8")
            self.assertNotIn("ETICON", digest_text)
            self.assertNotIn("ИИ-ассистенты для энергетики", digest_text)

    def test_state_gc_prunes_entries_older_than_90d(self):
        old_state = {
            "version": 2,
            "events": {
                "cluster:expired_old": {
                    "sig": "sig:old",
                    "sent_buckets": ["initial_high_roi"],
                    "last_sent_at": "2026-08-01T06:00:00Z",
                },
                "cluster:recent_keep": {
                    "sig": "sig:recent",
                    "sent_buckets": ["initial_high_roi"],
                    "last_sent_at": "2026-11-20T06:00:00Z",
                },
            },
        }
        item = notify.normalize_alert_item(make_v2_item(cluster_id="evt_fresh"), TODAY)
        alert = {"bucket": "initial_high_roi", "priority": 2, "state_key": "cluster:evt_fresh", "item": item}

        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "state" / "notify_state.json"
            saved = notify.commit_state_atomic(sp, old_state, [alert], NOW_UTC, ttl_days=90)
            self.assertNotIn("cluster:expired_old", saved["events"])
            self.assertIn("cluster:recent_keep", saved["events"])
            self.assertIn("cluster:evt_fresh", saved["events"])
            self.assertTrue(sp.exists())
            self.assertFalse(sp.with_suffix(".json.tmp").exists())

    def test_index_html_static_security_and_contract(self):
        html_path = ROOT / "docs" / "index.html"
        content = html_path.read_text(encoding="utf-8")

        # Strict zero-innerHTML XSS invariants
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            self.assertNotIn(forbidden, content, f"Forbidden DOM sink found: {forbidden}")

        # Zero external CDN scripts or stylesheets
        self.assertIsNone(re.search(r'<script[^>]+src=["\']https?://', content, re.I))
        self.assertIsNone(re.search(r'<link[^>]+href=["\']https?://', content, re.I))

        # Required CSP, color-scheme, quadrant SVG, filters, breakdown, health panel, .ics export
        self.assertIn("Content-Security-Policy", content)
        self.assertIn('<meta name="color-scheme" content="light dark">', content)
        for required_id in (
            'id="quadChart"',
            'id="q"',
            'id="dlFilter"',
            'id="compFilter"',
            'id="confRange"',
            'id="fmtFilter"',
            'id="prizeFilter"',
            'id="tagCloud"',
            'id="mainTabs"',
            'id="results"',
            'id="healthPanel"',
            'id="batchIcsBtn"',
            'id="themeToggle"',
        ):
            self.assertIn(required_id, content)

        # Ensure breakdown hydration and cluster provenance are present
        self.assertIn("hydrateBreakdown", content)
        self.assertIn("classifyQuadrant", content)
        self.assertIn("separatePoints", content)
        self.assertIn("buildIcsContent", content)

    def test_workflow_radar_yml_contract(self):
        wf = (ROOT / ".github" / "workflows" / "radar.yml").read_text(encoding="utf-8")
        self.assertIn("actions/setup-go@v5", wf)
        self.assertIn("go test ./...", wf)
        self.assertIn("'*.py'", wf)
        self.assertIn("'docs/index.html'", wf)
        self.assertIn("'go/**'", wf)
        self.assertIn("docs/digest.md", wf)
        self.assertIn("state/notify_state.json", wf)
        # notify.py MUST run before git commit/push and upload-pages-artifact
        pos_notify = wf.index("python notify.py")
        pos_publish = wf.index("git add docs/catalog.json")
        pos_pages = wf.index("actions/upload-pages-artifact@v3")
        self.assertLess(pos_notify, pos_publish)
        self.assertLess(pos_publish, pos_pages)

    def test_undated_annual_editions_do_not_collide_in_sig(self):
        raw_2026 = make_v2_item(
            title="DevNetwork [API + Cloud + AI] Hackathon 2026",
            url="https://api-cloud-ai-hackathon-2026.devpost.com/",
            cluster_id="evt_dn2026",
            deadline=None,
            tier="C",
            rank_score=14.6,
        )
        raw_2027 = make_v2_item(
            title="DevNetwork [API + Cloud + AI] Hackathon 2027",
            url="https://devnetwork-api-hackathon-2027.devpost.com/",
            cluster_id="evt_dn2027",
            deadline=None,
            tier="C",
            rank_score=10.9,
        )
        it_2026 = notify.normalize_alert_item(raw_2026, TODAY)
        it_2027 = notify.normalize_alert_item(raw_2027, TODAY)
        self.assertNotEqual(it_2026["sig"], it_2027["sig"])
        deduped = notify._dedupe_normalized_items([it_2026, it_2027])
        self.assertEqual(len(deduped), 2)


if __name__ == "__main__":
    unittest.main()
