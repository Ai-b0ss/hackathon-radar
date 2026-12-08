"""End-to-end Wave 3 integration tests verifying all M01 seams across I01 (Go/providers), I02 (extractor/dedup/HGB-LCB), and I03 (UI/notify/CI)."""
from __future__ import annotations

import datetime as dt
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import dedup
import notify
import radar
import scoring

TODAY = dt.date(2026, 12, 8)
NOW_UTC = dt.datetime(2026, 12, 8, 9, 0, tzinfo=dt.timezone.utc)


class M01IntegrationSeamsTest(unittest.TestCase):
    def test_competition_metrics_flows_through_dedup_into_hgb_lcb_scoring(self):
        # Low-competition live API counter (20 active_teams) vs high-competition (400 active_teams)
        base = {
            "url": "https://codenrock.com/contests/ai-cup-live",
            "title": "AI Cup Live 2026",
            "context": "Онлайн хакатон по AI и LLM, призовой фонд 1 000 000 ₽. Регистрация открыта до 18 декабря 2026.",
            "published": "2026-12-06",
            "sources": {"codenrock_api"},
        }
        low_rec = radar._finalize_detail_record(
            {**base, "competition_metrics": {"registered_users": 60, "active_teams": 20, "count_scope": "exact_teams"}},
            TODAY,
            base["title"],
            base["context"],
            ["https://codenrock.com/contests/ai-cup-live/register"],
            None,
            tier_used="tier1_direct_go",
        )
        high_rec = radar._finalize_detail_record(
            {**base, "competition_metrics": {"registered_users": 1200, "active_teams": 400, "count_scope": "exact_teams"}},
            TODAY,
            base["title"],
            base["context"],
            ["https://codenrock.com/contests/ai-cup-live/register"],
            None,
            tier_used="tier1_direct_go",
        )
        # Codenrock remote zero-trap guard: count_scope=="unavailable" must NOT be treated as 0 observed teams
        unavail_rec = radar._finalize_detail_record(
            {**base, "competition_metrics": {"count_scope": "unavailable"}},
            TODAY,
            base["title"],
            base["context"],
            ["https://codenrock.com/contests/ai-cup-live/register"],
            None,
            tier_used="tier1_direct_go",
        )

        self.assertTrue(low_rec["explanation"]["economics"]["teams_observed"])
        self.assertEqual(low_rec["roi_breakdown"]["data_origin"]["teams"], "api_observed")
        self.assertGreater(low_rec["rank_score"], high_rec["rank_score"])
        self.assertFalse(unavail_rec["explanation"]["economics"]["teams_observed"])
        self.assertEqual(unavail_rec["roi_breakdown"]["data_origin"]["teams"], "hybrid_equilibrium_prior")

        # Cluster fusion preserves exact_teams metric over unavailable sibling & feeds HGB-LCB v2.0
        sibling = {
            **unavail_rec,
            "url": "https://hacklist.ru/itevents/ai-cup-live",
            "source_kinds": ["hacklist"],
            "tier_used": "tier1_direct_python",
        }
        clusters = dedup.cluster_events([low_rec, sibling], TODAY)
        self.assertEqual(len(clusters), 1)
        cl = clusters[0]
        self.assertEqual(cl["competition_metrics"]["active_teams"], 20)
        self.assertEqual(cl["tier_used"], "tier1_direct_go")
        rescored = scoring.score_item_v2(cl, TODAY)
        self.assertTrue(rescored["explanation"]["economics"]["teams_observed"])
        self.assertEqual(rescored["roi_breakdown"]["data_origin"]["teams"], "api_observed")

    def test_go_detail_payload_and_go_reg_check_enrich_item_for_notify(self):
        cand = {
            "url": "https://t.me/hackathons/1001",
            "title": "ML Sprint 2026",
            "context": "ML Sprint 2026: онлайн-хакатон по машинному обучению.",
            "published": "2026-12-07",
            "sources": {"telegram"},
            "ics_metadata": {
                "source_url": "https://cal.example.org/ml-sprint.ics",
                "dtstart": "2026-12-19",
                "dtend": "2026-12-20",
                "event_url": "https://ml-sprint.example.org/register",
            },
        }
        go_det = {
            "final_url": "https://t.me/hackathons/1001",
            "tier_used": "tier1_direct_go",
            "error_class": "ok",
            "content_quality": "ok",
            "detail": {
                "title": "ML Sprint 2026",
                "meta_description": "Онлайн-хакатон по AI и ML.",
                "evidence_blocks": ["Команды до 4 человек, онлайн формат."],
                "full_text": "ML Sprint 2026 — онлайн-хакатон по машинному обучению для студентов и разработчиков.",
                "registration_links": ["https://ml-sprint.example.org/register"],
                "json_ld_events": [
                    {
                        "@type": "Event",
                        "startDate": "2026-12-19T10:00:00Z",
                        "endDate": "2026-12-20T18:00:00Z",
                        "eventAttendanceMode": "https://schema.org/OnlineEventAttendanceMode",
                    }
                ],
            },
        }
        item = radar.detail(cand, TODAY, go_result=go_det)
        self.assertIsNone(item["deadline"])
        self.assertEqual(item["event_start"], "2026-12-19")
        self.assertEqual(item["event_end"], "2026-12-20")
        self.assertEqual(item["format_mode"], "online")
        self.assertEqual(item["ics_metadata"]["source_url"], "https://cal.example.org/ml-sprint.ics")

        # Stage-3 Go reg_check enriches missing deadline & prize from registration page!
        go_reg = {
            "final_url": "https://ml-sprint.example.org/register",
            "detail": {
                "title": "ML Sprint Registration",
                "evidence_blocks": ["Регистрация открыта до 15 декабря 2026 г. Призовой фонд 800 000 ₽."],
                "full_text": "Регистрация открыта до 15 декабря 2026 г. Призовой фонд 800 000 ₽.",
            },
        }
        radar.check_registration(item, TODAY, go_result=go_reg)
        self.assertEqual(item["deadline"], "2026-12-15")
        self.assertEqual(item["prize_rub"], 800_000)

        # Cluster + score + notify pipeline produces valid alert
        state, _ = radar.merge({}, [item], TODAY)
        review, noise, stats = radar.build_catalog_clusters(state, TODAY)
        self.assertEqual(len(review), 1)
        self.assertEqual(len(noise), 0)
        self.assertEqual(stats["review_clusters"], 1)
        norm_alert = notify.normalize_alert_item(review[0], TODAY)
        self.assertTrue(norm_alert["is_v2"])
        self.assertEqual(norm_alert["deadline"], "2026-12-15")
        self.assertEqual(norm_alert["prize_rub"], 800_000)
        eval_res = notify.evaluate_alerts([norm_alert], {"version": 2, "events": {}}, NOW_UTC)
        self.assertEqual(len(eval_res["selected"]), 1)

    def test_school_only_audience_tag_filtered_in_detail_and_scoring(self):
        cand = {
            "url": "https://t.me/school_olymp/42",
            "title": "AI Хакатон Юниор",
            "context": "Онлайн-хакатон по ИИ, регистрация открыта до 20 декабря 2026.",
            "published": "2026-12-07",
            "sources": {"telegram"},
            "audience_tag": "school_only",
        }
        rec = radar._finalize_detail_record(cand, TODAY, cand["title"], cand["context"], [], None)
        self.assertEqual(rec["state"], "restricted")
        self.assertEqual(rec["tier"], "filtered_noise")
        self.assertLess(rec["explanation"]["gate"]["p_fit"], 0.25)

    def test_replay_history_to_notify_dry_run_end_to_end(self):
        with TemporaryDirectory() as td:
            out_dir = Path(td)
            hist_path = out_dir / "history.json"
            hist_data = {
                "https://codenrock.com/contests/demo-ai": {
                    "url": "https://codenrock.com/contests/demo-ai",
                    "title": "Demo AI Hackathon 2026",
                    "state": "review",
                    "published": "2026-12-06",
                    "deadline": "2026-12-14",
                    "prize_rub": 1_000_000,
                    "source_kinds": ["codenrock"],
                    "registration_links": ["https://codenrock.com/contests/demo-ai"],
                    "evidence_excerpt": "Открыта регистрация до 14 декабря 2026. Призовой фонд 1 000 000 ₽. Онлайн AI LLM хакатон.",
                    "detail_error": None,
                    "first_seen": "2026-12-08",
                    "last_seen": "2026-12-08",
                },
                "https://sbi.tusur.ru/eticon": {
                    "url": "https://sbi.tusur.ru/eticon",
                    "title": "ETICON 22.5M: подведены итоги гранд-финала",
                    "state": "review",
                    "published": None,
                    "deadline": None,
                    "prize_rub": 22_500_000,
                    "source_kinds": ["keenable"],
                    "registration_links": [],
                    "evidence_excerpt": "Прошла церемония награждения победителей, команды разделили 22,5 млн рублей.",
                    "detail_error": None,
                    "first_seen": "2026-12-08",
                    "last_seen": "2026-12-08",
                },
            }
            hist_path.write_text(json.dumps(hist_data, ensure_ascii=False), encoding="utf-8")
            rep = radar.replay_history(hist_path, out_dir, TODAY)
            self.assertEqual(rep["schema_version"], "2.0")
            self.assertEqual(rep["model_version"], "hgb-lcb-v2.0")
            self.assertEqual(rep["review_count"], 1)

            dig_path = out_dir / "digest.md"
            st_path = out_dir / "notify_state.json"
            rc = notify.main(
                [
                    "--dry-run",
                    "--catalog",
                    str(out_dir / "catalog.json"),
                    "--health",
                    str(out_dir / "health.json"),
                    "--digest",
                    str(dig_path),
                    "--state",
                    str(st_path),
                ],
                now=NOW_UTC,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(st_path.exists())
            md = dig_path.read_text(encoding="utf-8")
            self.assertIn("HGB-LCB v2.0", md)
            self.assertIn("EventCluster v2", md)
            self.assertIn("Demo AI Hackathon 2026", md)
            self.assertNotIn("ETICON", md)


if __name__ == "__main__":
    unittest.main()
