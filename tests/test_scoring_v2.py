"""Comprehensive unit tests for HGB-LCB v2.0 mathematical ranking engine (R06 T1-T12 + Theorems 1-4 + R11)."""
from __future__ import annotations

import datetime as dt
import unittest

import scoring as S

TODAY = dt.date(2026, 12, 8)


def _mk(
    title: str,
    ev: str,
    url: str = "https://example.org/event/test",
    deadline: str | None = "2026-12-16",
    published: str | None = "2026-12-05",
    reg: list[str] | None = None,
    sources: list[str] | None = None,
    **extra,
) -> dict:
    item = {
        "url": url,
        "title": title,
        "evidence_excerpt": ev,
        "deadline": deadline,
        "published": published,
        "registration_links": reg if reg is not None else ["https://example.org/reg"],
        "source_kinds": sources if sources is not None else ["keenable"],
    }
    item.update(extra)
    return S.score_item_v2(item, TODAY)


class ScoringV2AxiomaticTests(unittest.TestCase):
    def test_T1_strict_prize_monotonicity(self):
        r100 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, 48 часов. Призовой фонд 100 000 ₽. Открыта регистрация.")
        r500 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, 48 часов. Призовой фонд 500 000 ₽. Открыта регистрация.")
        r1500 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, 48 часов. Призовой фонд 1 500 000 ₽. Открыта регистрация.")
        r3000 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, 48 часов. Призовой фонд 3 000 000 ₽. Открыта регистрация.")
        self.assertLess(r100["rank_score"], r500["rank_score"])
        self.assertLess(r500["rank_score"], r1500["rank_score"])
        self.assertLess(r1500["rank_score"], r3000["rank_score"])

    def test_T2_strict_competition_antimonotonicity(self):
        n20 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, призовой фонд 1 млн ₽. Участвуют 20 команд.")
        n80 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, призовой фонд 1 млн ₽. Участвуют 80 команд.")
        n300 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, призовой фонд 1 млн ₽. Участвуют 300 команд.")
        n1500 = _mk("AI-хакатон Тест", "Онлайн хакатон по AI и LLM, призовой фонд 1 млн ₽. Участвуют 1500 команд.")
        self.assertGreater(n20["rank_score"], n80["rank_score"])
        self.assertGreater(n80["rank_score"], n300["rank_score"])
        self.assertGreater(n300["rank_score"], n1500["rank_score"])

    def test_T3_outlier_immunity_22m_and_100m_news(self):
        act = _mk("AI-хакатон Код", "Приглашаем на хакатон по AI и LLM, призовой фонд 300 000 ₽, открыта регистрация.")
        news_22m = _mk(
            "Команда стала победителем гранд-финала",
            "Прошла церемония награждения победителей конкурса. Команды разделили общий призовой фонд 22,5 млн рублей. В финал вышли 1 249 специалистов.",
            url="https://sbi.tusur.ru/eticon_grandfinal",
            deadline=None,
            published=None,
            reg=[],
        )
        news_100m = _mk(
            "Итоги конкурса: победители награждены",
            "Завершился всероссийский конкурс, победители разделили 100 млн рублей.",
            url="https://news.example.ru/itogi",
            deadline=None,
            published=None,
            reg=[],
        )
        self.assertGreater(act["rank_score"], 2.5 * news_22m["rank_score"])
        self.assertGreater(act["rank_score"], 2.5 * news_100m["rank_score"])
        self.assertEqual(news_22m["tier"], "filtered_noise")
        self.assertEqual(news_100m["tier"], "filtered_noise")
        self.assertLess(news_22m["rank_score"], 5.0)

    def test_T4_multitrack_dilution(self):
        t1 = _mk("AI-хакатон Альфа", "Онлайн хакатон по AI, призовой фонд 1 500 000 ₽, открыта регистрация.")
        t20 = _mk("Всероссийский хакатон Мега", "Онлайн хакатон по AI, 20 треков, призовой фонд 20 млн ₽, открыта регистрация.")
        self.assertGreater(t1["rank_score"], t20["rank_score"])
        self.assertEqual(t20["explanation"]["economics"]["n_tracks"], 20)

    def test_T5_cash_vs_trading_credit(self):
        cash_1m = _mk("FinTech AI-хакатон", "Онлайн хакатон по AI, призовой фонд 1 млн ₽, открыта регистрация.")
        credit_10m = _mk(
            "FinTech AI-хакатон",
            "Онлайн хакатон по AI, главный приз 10 млн ₽ покупательской способности на реальном биржевом счете, открыта регистрация.",
        )
        self.assertGreater(cash_1m["rank_score"], credit_10m["rank_score"])
        self.assertEqual(credit_10m["explanation"]["economics"]["prize_kind"], "trading_credit")
        self.assertAlmostEqual(credit_10m["explanation"]["economics"]["cash_multiplier"], 0.08)

    def test_T6_republisher_domain_invariance(self):
        orig = _mk(
            "Всероссийский AI-хакатон Сбер",
            "Онлайн хакатон от Сбера по AI и ML, призовой фонд 1,5 млн ₽, открыта регистрация.",
            url="https://codenrock.com/contests/sber-ai",
        )
        repub = _mk(
            "Всероссийский AI-хакатон Сбер",
            "Онлайн хакатон от Сбера по AI и ML, призовой фонд 1,5 млн ₽, открыта регистрация.",
            url="https://media.kpfu.ru/news/sber-ai",
        )
        self.assertLessEqual(abs(orig["rank_score"] - repub["rank_score"]), 3.5)

    def test_T7_missing_data_pessimism_and_null_not_zero(self):
        known = _mk(
            "AI-хакатон Верифицированный",
            "Онлайн хакатон по AI и LLM, призовой фонд 500 000 ₽, открыта регистрация.",
            deadline="2026-12-16",
            published="2026-12-06",
        )
        missing = _mk(
            "AI-хакатон БезДанных",
            "Онлайн хакатон по AI и LLM, открыта регистрация.",
            deadline=None,
            published=None,
            reg=[],
        )
        self.assertGreater(known["rank_score"], missing["rank_score"] + 8.0)
        self.assertGreater(known["confidence"], missing["confidence"])
        # Missing prize MUST remain None, never 0 (R11 §5.2 invariant)
        self.assertIsNone(missing["prize_rub"])
        self.assertEqual(missing["roi_breakdown"]["data_origin"]["prize"], "prior_unobserved")
        self.assertIn("prize_rub", missing["explanation"]["uncertainty"]["missing_fields"])
        self.assertIn("deadline", missing["explanation"]["uncertainty"]["missing_fields"])

    def test_T8_timing_hump_shape(self):
        t_exp = _mk("ML Cup Тест", "Онлайн соревнование по машинному обучению ML Cup, призовой фонд 1 млн ₽.", deadline="2026-12-05")
        t_today = _mk("ML Cup Тест", "Онлайн соревнование по машинному обучению ML Cup, призовой фонд 1 млн ₽.", deadline="2026-12-08")
        t_prime = _mk("ML Cup Тест", "Онлайн соревнование по машинному обучению ML Cup, призовой фонд 1 млн ₽.", deadline="2026-12-15")
        t_roll = _mk("ML Cup Тест", "Онлайн соревнование по машинному обучению ML Cup, призовой фонд 1 млн ₽.", deadline="2027-04-28")
        self.assertLess(t_exp["rank_score"], t_today["rank_score"])
        self.assertLess(t_today["rank_score"], t_prime["rank_score"])
        self.assertGreater(t_prime["rank_score"], t_roll["rank_score"])
        self.assertTrue(t_roll["rollover_risk"])

    def test_T9_zero_rank_reversal_iia(self):
        """Pointwise independence: adding extreme outliers causes ZERO score/rank change."""
        base_items = [
            {"url": "https://a.ru/1", "title": "AI Hack 1", "evidence_excerpt": "AI LLM 500 000 ₽ открыта регистрация", "deadline": "2026-12-15", "published": "2026-12-05", "source_kinds": ["hacklist"], "registration_links": ["https://a.ru/reg"]},
            {"url": "https://b.ru/2", "title": "CTF Hack 2", "evidence_excerpt": "CTF очный 300 000 ₽ открыта регистрация", "deadline": "2026-12-18", "published": "2026-12-06", "source_kinds": ["telegram"], "registration_links": []},
            {"url": "https://c.ru/3", "title": "ML Cup 3", "evidence_excerpt": "ML Cup 1 500 000 ₽ онлайн открыта регистрация", "deadline": "2026-12-08", "published": "2026-12-07", "source_kinds": ["codenrock"], "registration_links": []},
        ]
        s_before = [S.score_item_v2(x, TODAY)["rank_score"] for x in base_items]
        # Score the same items alongside extreme synthetic 100M outliers
        _ = S.score_item_v2({"url": "https://x.ru/9", "title": "Мега 100 млн", "evidence_excerpt": "Призовой фонд 100 млн ₽ 1 команда", "deadline": "2026-12-15"}, TODAY)
        s_after = [S.score_item_v2(x, TODAY)["rank_score"] for x in base_items]
        self.assertEqual(s_before, s_after)

    def test_T10_effort_per_hour_sensitivity(self):
        sprint = _mk("AI-хакатон Спринт", "Онлайн хакатон по AI и LLM за 24 часа, призовой фонд 500 000 ₽, открыта регистрация.")
        marathon = _mk("AI-хакатон Марафон", "Онлайн хакатон по AI и LLM на 10 дней, призовой фонд 500 000 ₽, открыта регистрация.")
        self.assertGreater(sprint["rank_score"], marathon["rank_score"])

    def test_T11_offline_friction_alpha(self):
        off = _mk("Региональный AI-хакатон", "Очный региональный хакатон по AI и LLM, призовой фонд 300 000 ₽, открыта регистрация.")
        on = _mk("Всероссийский AI-хакатон", "Всероссийский онлайн хакатон по AI и LLM, призовой фонд 300 000 ₽, открыта регистрация.")
        self.assertGreater(off["rank_score"], on["rank_score"])

    def test_T12_multisource_corroboration_lift(self):
        s1 = _mk(
            "AI-хакатон Мульти",
            "Онлайн хакатон по AI и LLM, призовой фонд 800 000 ₽, открыта регистрация.",
            deadline=None,
            published="2026-12-05",
            sources=["keenable"],
            independent_sources_count=1,
        )
        s3 = _mk(
            "AI-хакатон Мульти",
            "Онлайн хакатон по AI и LLM, призовой фонд 800 000 ₽, открыта регистрация.",
            deadline=None,
            published="2026-12-05",
            sources=["keenable", "hacklist", "telegram"],
            independent_sources_count=3,
            effective_sources=2.45,
            multisource_hype_score=70,
        )
        self.assertGreater(s3["rank_score"], s1["rank_score"])
        self.assertGreater(s3["confidence"], s1["confidence"])
        self.assertLess(s3["explanation"]["uncertainty"]["sigma_total"], s1["explanation"]["uncertainty"]["sigma_total"])

    def test_theorem2_quantile_ordering_and_exact_breakdown_reconciliation(self):
        res = _mk(
            "Геймтон DatsEscape от DatsTeam 11-12 декабря!",
            "Геймтон онлайн 24 часа, команды до 3 человек. Призы каждому: PS5 Slim, наушники Sony, Kindle Paperwhite, Keychron, JBL Flip 7.",
            url="https://t.me/hackathons/960",
            deadline="2026-12-12",
            published="2026-12-03",
            reg=["https://gamethon.datsteam.dev/datsescape/"],
            sources=["telegram"],
        )
        # Strict quantile ordering (Theorem 2)
        self.assertLess(0.0, res["score_ci_low"])
        self.assertLess(res["score_ci_low"], res["rank_score"])
        self.assertLess(res["rank_score"], res["score_median"])
        self.assertLess(res["score_median"], res["score_ucb"])
        self.assertLessEqual(res["score_ucb"], res["score_ci_high"])
        self.assertLessEqual(res["score_ci_high"], 100.0)
        self.assertTrue(res["has_prize"])
        self.assertEqual(res["explanation"]["economics"]["prize_kind"], "in_kind_gadgets")

        # Exact mathematical reconciliation of roi_breakdown (R11 §5.2)
        rb = res["roi_breakdown"]
        pw = rb["pillars_weighted"]
        self.assertAlmostEqual(pw["econ"] + pw["act"] + pw["fit"], rb["mu_core"], places=5)
        self.assertAlmostEqual(rb["v_gate"] * rb["mu_core"], rb["mu_z"], places=4)
        recomputed = S.lognormal_quantiles(
            rb["mu_z"], rb["sigma_z"], rb["lognormal"]["beta_lcb"], rb["lognormal"]["display_gamma"]
        )
        self.assertAlmostEqual(recomputed["rank_score"], res["rank_score"], delta=0.05)
        self.assertAlmostEqual(recomputed["score_median"], res["score_median"], delta=0.05)

    def test_conflict_ended_and_entry_fee_penalties(self):
        normal = _mk("AI-хакатон", "Онлайн хакатон по AI, 500 000 ₽, открыта регистрация.")
        conflicted = _mk("AI-хакатон", "Онлайн хакатон по AI, 500 000 ₽, открыта регистрация.", has_conflict_ended=True)
        paid = _mk("AI-хакатон", "Онлайн хакатон по AI, 500 000 ₽, открыта регистрация. Оргвзнос 15 000 ₽.", entry_fee_rub=15_000)
        self.assertEqual(conflicted["tier"], "filtered_noise")
        self.assertLess(conflicted["rank_score"], 10.0)
        self.assertTrue(any("Конфликт дат" in w for w in conflicted["explanation"]["warnings"]))
        self.assertLess(paid["rank_score"], normal["rank_score"])

    def test_inclusive_school_and_students_not_filtered_as_noise(self):
        res = _mk(
            "Приглашаем школьников и студентов на Первый хакатон «Код Кузбасса»",
            "Приглашаем школьников от 14 лет, студенты колледжей, техникумов и вузов на веб-хакатон, регистрация до 8 декабря.",
            url="https://kemerovo-news.net/society/2026/12/02/240715.html",
            deadline="2026-12-08",
            published="2026-12-02",
            reg=["https://academrosta.axked.ru/quiz/1"],
        )
        self.assertNotEqual(res["tier"], "filtered_noise")
        self.assertGreaterEqual(res["explanation"]["gate"]["v_gate"], 0.25)



    def test_ru_payout_eligibility_gates_kaggle_and_zindi(self):
        import scoring as _sc
        kag = _sc.score_item(
            "Google - Agent Harness",
            "Призовой фонд 38 млн ₽, дедлайн 29 января 2027",
            "https://kaggle.com/competitions/physical-engineerings-last-exam",
            "2027-01-29",
            "2026-12-08",
            ["kaggle_rpc"],
            [],
            TODAY,
        )
        ru = _sc.score_item(
            "Keep-Alive 12.12",
            "Призовой фонд 300 тыс. ₽, старт 12 декабря 2026",
            "https://hacklist.ru/itevents/keep-alive",
            "2026-12-12",
            "2026-12-08",
            ["hacklist"],
            ["https://hacklist.ru/reg"],
            TODAY,
        )
        self.assertFalse(kag["ru_payout_eligible"])
        self.assertEqual(kag["explanation"]["economics"]["cash_multiplier"], 0.0)
        self.assertTrue(ru["ru_payout_eligible"])
        self.assertGreater(ru["rank_score"], kag["rank_score"])

if __name__ == "__main__":
    unittest.main()
