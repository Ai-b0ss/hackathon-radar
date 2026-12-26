import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

import llm_judge
import scoring


class TestBorderlineLLMGate(unittest.TestCase):
    def test_standalone_hackathon_root_domain_not_killed_by_bare_home(self):
        today = dt.date(2026, 12, 20)
        res = scoring.score_item_v2(
            {
                "title": "Вайбатон - ИИ-хакатон для бизнеса",
                "url": "https://vibeathon.ru/",
                "evidence": "ИИ-хакатон в феврале 2027 года в НИТУ МИСИС. Идёт набор авторов кейсов.",
                "source_kinds": ["keenable"],
            },
            today,
        )
        self.assertGreaterEqual(res["explanation"]["gate"]["p_event"], 0.68)
        self.assertNotEqual(res["tier"], "filtered_noise")

    def test_generic_company_homepage_still_filtered_as_bare_home(self):
        today = dt.date(2026, 12, 20)
        res = scoring.score_item_v2(
            {
                "title": "ООО Рога и Копыта — цифровая трансформация",
                "url": "https://example-corp.ru/",
                "evidence": "Корпоративный сайт компании без мероприятий и дат.",
                "source_kinds": ["keenable"],
            },
            today,
        )
        self.assertEqual(res["explanation"]["gate"]["p_event"], 0.06)
        self.assertEqual(res["tier"], "filtered_noise")

    def test_llm_judge_rescues_borderline_noise_from_cache(self):
        today = dt.date(2026, 12, 20)
        borderline = {
            "title": "Вайбатон - ИИ-хакатон для бизнеса",
            "url": "https://vibeathon.ru/",
            "canonical_key": "https://vibeathon.ru/",
            "state": "filtered_noise",
            "tier": "filtered_noise",
            "rank_score": 0.33,
            "ru_payout_eligible": True,
            "evidence_excerpt": "ИИ-хакатон в феврале 2027 года в МИСИС.",
            "explanation": {
                "gate": {"v_gate": 0.023, "p_event": 0.06, "p_active": 0.40, "p_fit": 0.96, "passed": False},
                "warnings": ["Низкая вероятность реального конкурса (похоже на B2B/дайджест/блог)"],
            },
        }
        closed_noise = {
            "title": "Прошедший хакатон 2025",
            "url": "https://old-hack.ru/",
            "canonical_key": "https://old-hack.ru/",
            "state": "closed",
            "tier": "filtered_noise",
            "ru_payout_eligible": True,
            "explanation": {"gate": {"v_gate": 0.03, "p_event": 0.90, "p_active": 0.05, "p_fit": 0.96, "passed": False}},
        }
        self.assertTrue(llm_judge._is_borderline_noise_candidate(borderline))
        self.assertFalse(llm_judge._is_borderline_noise_candidate(closed_noise))

        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "llm_cache.json"
            cache_path.write_text(
                json.dumps(
                    {
                        "https://vibeathon.ru/": {
                            "content_hash": llm_judge.content_hash(borderline),
                            "judged_at": today.isoformat(),
                            "model": "test-model",
                            "verdict": {
                                "i": 0,
                                "clean_title": "Вайбатон — ИИ-хакатон Friflex x МИСИС",
                                "is_it_hackathon": True,
                                "reject_reason": None,
                                "eligibility_quote": None,
                                "reg_status": "announced",
                                "reg_deadline": None,
                                "event_start": "2027-02-01",
                                "prize_rub": None,
                                "prize_type": "none",
                                "format": "offline",
                                "city": "Москва",
                                "ai_allowed": "yes",
                            },
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cat = {"review": [], "filtered_noise": [borderline, closed_noise]}
            out = llm_judge.curate_catalog(cat, today=today, live=False, cache_path=cache_path)
            self.assertEqual(out["review_count"], 1)
            self.assertEqual(out["llm_judge"]["rescued_from_noise"], 1)
            rescued = out["review"][0]
            self.assertTrue(rescued["llm_rescued"])
            self.assertEqual(rescued["state"], "review")
            self.assertEqual(rescued["tier"], "C")
            self.assertEqual(rescued["event_start"], "2027-02-01")
            self.assertTrue(rescued["explanation"]["gate"]["passed"])
            self.assertEqual(out["filtered_noise_count"], 1)

    def test_llm_judge_keeps_rejected_borderline_in_noise(self):
        today = dt.date(2026, 12, 20)
        b2b = {
            "title": "История успеха",
            "url": "https://omgtu.ru/success",
            "canonical_key": "https://omgtu.ru/success",
            "state": "filtered_noise",
            "tier": "filtered_noise",
            "ru_payout_eligible": True,
            "explanation": {"gate": {"v_gate": 0.02, "p_event": 0.06, "p_active": 0.40, "p_fit": 0.85, "passed": False}},
        }
        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "llm_cache.json"
            cache_path.write_text(
                json.dumps(
                    {
                        "https://omgtu.ru/success": {
                            "content_hash": llm_judge.content_hash(b2b),
                            "judged_at": today.isoformat(),
                            "model": "test-model",
                            "verdict": {
                                "i": 0,
                                "clean_title": "История успеха",
                                "is_it_hackathon": False,
                                "reject_reason": "article_not_hackathon",
                                "eligibility_quote": None,
                                "reg_status": "unknown",
                                "reg_deadline": None,
                                "event_start": None,
                                "prize_rub": None,
                                "prize_type": "none",
                                "format": "unknown",
                                "city": None,
                                "ai_allowed": "unknown",
                            },
                        }
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            cat = {"review": [], "filtered_noise": [b2b]}
            out = llm_judge.curate_catalog(cat, today=today, live=False, cache_path=cache_path)
            self.assertEqual(out["review_count"], 0)
            self.assertEqual(out["llm_judge"]["rescued_from_noise"], 0)
            self.assertTrue(out["filtered_noise"][0]["llm_rejected"])

    def test_no_prior_score_cap_preserves_quantile_monotonicity(self):
        today = dt.date(2026, 12, 26)
        scored = scoring.score_item_v2(
            {
                "title": "Siam ML Hack",
                "url": "https://siamml.example/hack",
                "evidence": "Открыта регистрация на онлайн хакатон по AI и ML. Дедлайн 15 января 2027.",
                "deadline": "2027-01-15",
                "published": "2026-12-20",
                "source_kinds": ["codenrock"],
                "registration_links": ["https://siamml.example/reg"],
            },
            today,
        )
        item = dict(scored)
        item.update(
            {
                "title": "Siam ML Hack",
                "url": "https://siamml.example/hack",
                "canonical_key": "siamml.example/hack",
                "deadline": "2027-01-15",
                "rank_score": 63.0,
                "score_ci_low": 56.66,
                "score_median": 71.87,
                "score_ucb": 77.25,
                "score_ci_high": 91.16,
            }
        )
        item["roi_breakdown"]["quantiles"] = {
            "ci_low_05": 56.66,
            "rank_lcb": 63.0,
            "median_50": 71.87,
            "ucb": 77.25,
            "ci_high_95": 91.16,
        }
        llm_judge._apply_honest_no_prior_economics(
            item,
            {"prize_rub": None, "prize_type": "none", "reg_status": "open"},
        )
        self.assertEqual(item["rank_score"], 26.0)
        self.assertEqual(item["tier"], "C")
        self.assertLessEqual(item["score_ci_low"], item["rank_score"])
        self.assertLessEqual(item["rank_score"], item["score_median"])
        self.assertLessEqual(item["score_median"], item["score_ucb"])
        self.assertLessEqual(item["score_ucb"], item["score_ci_high"])
        q = item["roi_breakdown"]["quantiles"]
        self.assertEqual(q["ci_low_05"], item["score_ci_low"])
        self.assertEqual(q["rank_lcb"], item["rank_score"])
        self.assertEqual(q["median_50"], item["score_median"])
        self.assertEqual(q["ucb"], item["score_ucb"])
        self.assertEqual(q["ci_high_95"], item["score_ci_high"])

        # Also verify undated unknown-status 19.0 cap keeps quantiles monotonic
        item2 = dict(item)
        item2["deadline"] = None
        item2["rank_score"] = 48.0
        item2["score_ci_low"] = 41.0
        item2["score_median"] = 56.0
        item2["score_ucb"] = 61.0
        item2["score_ci_high"] = 74.0
        item2["roi_breakdown"] = {"tier": "A", "quantiles": {"ci_low_05": 41.0, "rank_lcb": 48.0, "median_50": 56.0, "ucb": 61.0, "ci_high_95": 74.0}}
        llm_judge._apply_honest_no_prior_economics(
            item2,
            {"prize_rub": 500_000, "prize_type": "cash", "reg_status": "unknown"},
        )
        self.assertEqual(item2["rank_score"], 19.0)
        self.assertEqual(item2["tier"], "C")
        self.assertLessEqual(item2["score_ci_low"], item2["rank_score"])
        self.assertLessEqual(item2["rank_score"], item2["score_median"])
        self.assertLessEqual(item2["score_median"], item2["score_ucb"])
        self.assertLessEqual(item2["score_ucb"], item2["score_ci_high"])
        self.assertEqual(item2["roi_breakdown"]["tier"], "C")
        self.assertEqual(item2["roi_breakdown"]["quantiles"]["rank_lcb"], 19.0)


if __name__ == "__main__":
    unittest.main()
