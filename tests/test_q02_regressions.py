"""Regression test suite for all 8 Q01 QA defects (DEF-01 through DEF-08) fixed in Q02."""
from __future__ import annotations

import datetime as dt
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import requests

import dedup
import keenable_provider as keen
import radar
import scoring
from extractor import extract_event
from providers.router import ProviderRegistry
from providers.types import FetchRequest

TODAY = dt.date(2026, 12, 8)


def _rec(
    url: str,
    title: str,
    excerpt: str = "",
    *,
    state: str = "review",
    deadline: str | None = None,
    published: str | None = None,
    prize_rub: int | None = None,
    source_kinds: list[str] | None = None,
    registration_links: list[str] | None = None,
    registration_checks: list[dict] | None = None,
    **extra,
) -> dict:
    obj = {
        "url": url,
        "title": title,
        "evidence_excerpt": excerpt,
        "state": state,
        "deadline": deadline,
        "published": published,
        "prize_rub": prize_rub,
        "source_kinds": source_kinds or ["keenable"],
        "registration_links": registration_links or [],
        "detail_error": None,
        "first_seen": "2026-12-08",
        "last_seen": "2026-12-08",
    }
    if registration_checks is not None:
        obj["registration_checks"] = registration_checks
    obj.update(extra)
    return obj


class Q02DefectRegressionTests(unittest.TestCase):
    def test_def01_cuahack_not_merged_with_tender_hack_2025_and_cyrillic_robozon_closes(self):
        # DEF-01: CU@Hack body mentions past student wins at Tender Hack; Tender Hack URL has 28-02-2025.
        cu = _rec(
            "https://cu.ru/olympiad/cuahack",
            "Соревнование по разработке «CU@Hack» в Центральном университете",
            "Хакатон — это соревнование, где команды создают ИТ-решения. "
            "Tender Hack 1 место в кейсе «Разработка умного поиска». "
            "AI & Business | SPb 1 место в кейсе.",
            state="review",
            published=None,
        )
        tender = _rec(
            "https://networkly.app/event/tender-hack-28-02-2025_4765",
            "Tender Hack",
            "Первый в 2025 году Tender Hack пройдет в Иркутске! Портал Поставщиков объявляет об открытии регистрации.",
            state="old",
            published="2026-12-03",
        )
        self.assertIn("tender", dedup.COMMON_EN_WORDS)
        clusters = dedup.cluster_events([cu, tender], TODAY)
        self.assertEqual(len(clusters), 2)
        by_url = {c["url"]: c for c in clusters}
        cu_cl = by_url["https://cu.ru/olympiad/cuahack"]
        self.assertEqual(cu_cl["independent_sources_count"], 1)
        self.assertNotIn("Иркутске", cu_cl["evidence_excerpt"])
        self.assertEqual(by_url["https://networkly.app/event/4765"]["reconciled_state"], "old")

        # Also verify cross-lingual Cyrillic <-> Latin proper-brand dedup closes Robozon zombie (GT-11).
        robo_kpfu = _rec(
            "https://kpfu.ru/math/delimsya-vozmozhnostju-dlya-studentov-487283.html",
            "Делимся возможностью для студентов технических направлений",
            "Участвуйте в хакатоне Робозон от Ozon Tech с призовым фондом 15 000 000 рублей.",
            state="review",
            prize_rub=15_000_000,
        )
        robo_kod = _rec(
            "https://kod.ru/ozon-tech-hakaton-robozon",
            "Робозон: как Ozon Tech провел свой первый инженерный хакатон",
            "Состоялся финал хакатона Робозон, финалисты поделили призовой фонд 15 млн рублей.",
            state="closed",
            published="2026-10-28",
            prize_rub=15_000_000,
        )
        robo_clusters = dedup.cluster_events([robo_kpfu, robo_kod], TODAY)
        self.assertEqual(len(robo_clusters), 1)
        self.assertEqual(robo_clusters[0]["reconciled_state"], "closed")

    def test_def02_networkly_slug_date_extracted_before_canon_and_paid_workshop_gated(self):
        # DEF-02a: URL slug date 21-05-2026 must NOT be stripped by clean_display_url before temporal extraction.
        ev = extract_event(
            "https://networkly.app/en/event/ai-hackathon-v-peterburge-21-05-2026_6335",
            "AI Hackathon в Петербурге",
            "Вайб-кодинг изменил разработку. Практикуем на хакатоне 19:00-22:00. Участие от 3 000 ₽.",
            published="2026-12-03",
            today=TODAY,
        )
        self.assertEqual(ev.event_end, "2026-05-21")
        self.assertEqual(ev.lifecycle_state, "closed")
        self.assertEqual(ev.entry_fee_rub, 3000)

        # Even behind a vk.com/away.php redirect wrapper, slug date still survives!
        wrapped = "https://vk.com/away.php?to=https%3A%2F%2Fnetworkly.app%2Fen%2Fevent%2Fai-hackathon-v-peterburge-21-05-2026_6335"
        ev_w = extract_event(wrapped, "AI Hackathon", "Вайб-кодинг хакатон.", today=TODAY)
        self.assertEqual(ev_w.event_end, "2026-05-21")
        self.assertEqual(ev_w.lifecycle_state, "closed")

        # DEF-02b: Paid workshop with zero prize pool must be gated into filtered_noise.
        scored = scoring.score_item_v2(
            _rec(
                "https://example.org/workshop-1",
                "AI Hackathon в Петербурге",
                "Вайб-кодинг 19:00-22:00. Участие от 3 000 ₽. Открыта регистрация.",
                deadline="2026-12-15",
                published="2026-12-05",
                entry_fee_rub=3000,
                has_prize=False,
            ),
            TODAY,
        )
        self.assertEqual(scored["tier"], "filtered_noise")
        self.assertLess(scored["explanation"]["gate"]["v_gate"], 0.25)

    def test_def03_past_tense_news_and_non_competition_pages_filtered(self):
        closed_cases = [
            (
                "https://vologda.bezformata.com/listnews/hakaton-tcifrovoy/166577481",
                "Юных разработчиков со всей Вологодчины собрал сегодня хакатон «Цифровой код Русского Севера»",
                "На хакатоне, который проходит в Вологде, принимают участие студенты.",
                "2026-12-04",
            ),
            (
                "https://ifkst.spbstu.ru/print/news/v_troyke_luchshih.pdf",
                "В тройке лучших России по спортивному программированию!",
                "Мы попросили поделиться впечатлениями: «Это был по-своему интересный и насыщенный хакатон».",
                "2026-12-08",
            ),
            (
                "https://news.google.com/rss/articles/CBMiTest?oc=5",
                "Студенты НИЯУ МИФИ — среди лучших участников всероссийского Хакатона Альфа-Будущее",
                "Студенты НИЯУ МИФИ — среди лучших участников всероссийского Хакатона Альфа-Будущее.",
                "2026-12-08",
            ),
            (
                "https://appadmin.mipt.ru/news/view/13933",
                "Более 330 участников и 7 крупных партнеров объединил хакатон Цифровой кафедры МФТИ",
                "Хакатон в 2026 году собрал вместе студентов и представителей ИТ-индустрии.",
                "2026-11-19",
            ),
            (
                "https://kpfu.ru/computing-technology/ochnyj-final-hakatona-ai-proektov-ot-sber-v-476034.html",
                "Очный финал хакатона AI-проектов от СБЕР в партнерстве с КФУ прошел в IT-парке имени Башира Рамеева",
                "Сегодня в IT-парке проходит конференция, в рамках которой стартовал очный финал.",
                None,
            ),
            (
                "https://fem.ssau.ru/278",
                "Студенты ИЭУ приглашаются на кейс-чемпионат",
                "В этом году кейс-чемпионаты пройдут с мая по сентябрь в 7 городах России.",
                None,
            ),
        ]
        for url, title, text, pub in closed_cases:
            ev = extract_event(url, title, text, published=pub, today=TODAY)
            self.assertEqual(ev.lifecycle_state, "closed", f"Expected closed for {title}")

        non_comp_cases = [
            ("https://news.google.com/rss/articles/CBMiHub?oc=5", "Хакатоны || Hackathon list - Telegram Messenger", "Хакатоны || Hackathon list"),
            ("https://engineers.tusur.ru/bachelors", "Бакалаврам и специалистам - Передовая инженерная школа ТУСУР", "Уже во время обучения в бакалавриате..."),
            ("https://rea.ru/68120-vb-teh", "Карьерный трек, стипендии и хакатон: «ВБ Тех» встретилась со студентами программы ТОП-ИИ", "Знакомство студентов с компанией."),
            ("https://mai.ru/press/news/detail.php?ID=190053", "На «Орбите» инженерии: руководитель нового СКБ МАИ Алексей Ежов — о развитии молодёжи", "Сегодня в состав СКБ входят 15 человек."),
            ("https://olymp.mephi.ru/news/telegram-2026-1261", "Набор на программу по искусственному интеллекту и моделированию когнитивных процессов", "Студенты проходят связный трек."),
        ]
        for url, title, text in non_comp_cases:
            ev = extract_event(url, title, text, today=TODAY)
            self.assertEqual(ev.lifecycle_state, "not_competition", f"Expected not_competition for {title}")

        # Undated registration-closing calendar stub (GT-12) -> old; future dated closing stub -> active!
        ev_stub = extract_event(
            "https://ict.moscow/event/nornikel-ai-science-hack-okonchanie-registracii",
            "Норникель AI Science Hack. Окончание регистрации",
            "Хакатон по ИИ в материаловедении. Призовой фонд 1,5 млн руб.",
            published="2026-12-08",
            today=TODAY,
        )
        self.assertEqual(ev_stub.lifecycle_state, "old")

        ev_future_stub = extract_event(
            "https://ict.moscow/event/future-hack-okonchanie-registracii",
            "Future Hack. Окончание регистрации",
            "Регистрация до 20 декабря 2026 года. Призовой фонд 1 млн руб.",
            published="2026-12-08",
            today=TODAY,
        )
        self.assertEqual(ev_future_stub.lifecycle_state, "active")

    def test_def04_merge_registration_checks_and_deadline_hygiene(self):
        # 1. GT-08: cached non-container registration_checks closes VK Education via "регистрация до 13 ноября"
        vk_old = {
            "https://education.vk.company/news/vk-case-1m": _rec(
                "https://education.vk.company/news/vk-case-1m",
                "VK Education запускает кейс-чемпионат с призовым фондом 1 млн рублей",
                "Стартует регистрация на VK Case Champ. Призовой фонд — 1 млн рублей.",
                prize_rub=1_000_000,
                registration_checks=[
                    {
                        "url": "https://vk-case-champ.ru/",
                        "status": "read",
                        "title": "VK Case Champ",
                        "evidence": ["Реши кейс", "регистрация до 13 ноября"],
                    }
                ],
            )
        }
        st_vk, _ = radar.merge(vk_old, [], TODAY)
        self.assertEqual(st_vk["https://education.vk.company/news/vk-case-1m"]["state"], "closed")
        self.assertEqual(st_vk["https://education.vk.company/news/vk-case-1m"]["deadline"], "2026-11-13")

        # 2. Container registration_check homepage FAQ MUST NOT close an active event!
        active_with_container_rc = {
            "https://xn--80aa3anexr8c.xn--p1acf/tpost/demo-active": _rec(
                "https://xn--80aa3anexr8c.xn--p1acf/tpost/demo-active",
                "Demo Active Hack",
                "Прими участие в хакатоне 15-16 декабря 2026!",
                published="2026-12-07",
                registration_checks=[
                    {
                        "url": "https://www.xn--80aa3anexr8c.xn--p1acf/",
                        "status": "read",
                        "title": "Хакатоны рус",
                        "evidence": ["Или регистрация на них уже закрыта"],
                    }
                ],
            )
        }
        st_act, _ = radar.merge(active_with_container_rc, [], TODAY)
        self.assertEqual(st_act["https://xn--80aa3anexr8c.xn--p1acf/tpost/demo-active"]["state"], "review")

        # 3. GT-05: legacy event_end deadline (2026-12-12) shifts to future event_start (2026-12-11)
        dats = {
            "https://t.me/hackathons/960": _rec(
                "https://t.me/hackathons/960",
                "Геймтон DatsEscape от DatsTeam 11-12 декабря!",
                "Геймтон 11-12 декабря 2026! Призы: Sony PlayStation 5 Slim, Kindle Paperwhite.",
                deadline="2026-12-12",
                published="2026-12-03",
                source_kinds=["telegram"],
                registration_links=["https://gamethon.datsteam.dev/datsescape/"],
            )
        }
        st_dats, _ = radar.merge(dats, [], TODAY)
        rec_dats = st_dats["https://t.me/hackathons/960"]
        self.assertEqual(rec_dats["deadline"], "2026-12-11")
        self.assertEqual(rec_dats["event_start"], "2026-12-11")
        self.assertEqual(rec_dats["event_end"], "2026-12-12")
        self.assertIn("дедлайн через 3 дн.", rec_dats["explanation"]["summary_ru"])

        # 4. GT-24: unverified stale legacy deadline on undated record with no CTA is cleared & noise-gated
        mipt = {
            "https://inc.mipt.ru/championship": _rec(
                "https://inc.mipt.ru/championship",
                "Физтех. Решение",
                "Кейс-чемпионат «Физтех.Решение» — уникальная возможность прокачать hard и soft skills. Федеральный кейс-чемпионат в сфере технологического предпринимательства.",
                deadline="2026-12-14",
                published=None,
            )
        }
        st_mipt, _ = radar.merge(mipt, [], TODAY)
        self.assertIsNone(st_mipt["https://inc.mipt.ru/championship"]["deadline"])
        review_m, noise_m, _ = radar.build_catalog_clusters(st_mipt, TODAY)
        self.assertEqual(len(review_m), 0)
        self.assertEqual(len(noise_m), 1)

    def test_def05_deadline_and_summary_ru_strict_consistency(self):
        # Confirmed deadline -> "дедлайн через N дн."
        with_dl = scoring.score_item_v2(
            _rec(
                "https://t.me/hackathons/960",
                "Геймтон DatsEscape 11-12 декабря",
                "Геймтон 11-12 декабря 2026, онлайн, призы PS5 Slim.",
                deadline="2026-12-11",
                event_start="2026-12-11",
                event_end="2026-12-12",
                published="2026-12-03",
                source_kinds=["telegram"],
            ),
            TODAY,
        )
        self.assertIn("дедлайн через 3 дн.", with_dl["explanation"]["summary_ru"])

        # No confirmed deadline, future event range -> MUST say "старт через", NEVER "дедлайн через"!
        without_dl = scoring.score_item_v2(
            _rec(
                "https://xn--80aa3anexr8c.xn--p1acf/tpost/pxgoofdbk1-uralskii-kod",
                "УРАЛЬСКИЙ-КОД",
                "Прими участие в хакатоне 12-13 декабря в Екатеринбурге, приз 100 000 рублей!",
                deadline=None,
                event_start="2026-12-12",
                event_end="2026-12-13",
                published="2026-12-07",
            ),
            TODAY,
        )
        summary = without_dl["explanation"]["summary_ru"]
        self.assertNotIn("дедлайн через", summary)
        self.assertIn("старт через 4 дн. (дедлайн не указан)", summary)

    def test_def06_replay_history_always_syncs_existing_legacy_v1_health_json(self):
        with TemporaryDirectory() as td:
            out_dir = Path(td)
            # Write stale legacy v1 health.json (no schema_version, stale review_count=274)
            legacy_health = {
                "date": "2026-12-08",
                "status": "partial",
                "checks": [{"kind": "codenrock", "url": "https://codenrock.com/", "count": 5, "error": None}],
                "keenable": {"status": "disabled", "reason": "key_missing_or_mode_disabled"},
                "discovered": 98,
                "detail_attempted": 98,
                "detail_errors": 0,
                "registration_pages_checked": 5,
                "review_count": 274,
            }
            (out_dir / "health.json").write_text(json.dumps(legacy_health), encoding="utf-8")

            hist_path = out_dir / "history.json"
            hist_data = {
                "https://codenrock.com/contests/live-cup": _rec(
                    "https://codenrock.com/contests/live-cup",
                    "Live AI Cup 2026",
                    "Регистрация до 15 декабря 2026. Призовой фонд 1 000 000 ₽. Онлайн AI LLM.",
                    deadline="2026-12-15",
                    published="2026-12-06",
                    prize_rub=1_000_000,
                    source_kinds=["codenrock"],
                ),
            }
            hist_path.write_text(json.dumps(hist_data, ensure_ascii=False), encoding="utf-8")

            rep = radar.replay_history(hist_path, out_dir, TODAY)
            synced_health = json.loads((out_dir / "health.json").read_text(encoding="utf-8"))
            self.assertEqual(synced_health["schema_version"], "2.0")
            self.assertEqual(synced_health["model_version"], "hgb-lcb-v2.0")
            self.assertEqual(synced_health["review_count"], rep["review_count"])
            self.assertEqual(synced_health["review_count"], 1)
            self.assertIn("dedup_stats", synced_health)
            self.assertIn("filtered_noise_count", synced_health)
            self.assertEqual(len(synced_health["checks"]), 1)
            self.assertEqual(synced_health["discovered"], 98)

    def test_def07_single_unified_keenable_client_and_no_double_preflight(self):
        # Verify keen.collect() + ProviderRegistry share ONE Client, ONE DAILY_MAX budget, and ONE /billing+/usage call!
        billing_calls = {"n": 0}
        usage_calls = {"n": 0}
        post_calls = {"search": 0, "fetch": 0}

        utc_today = dt.datetime.now(dt.timezone.utc).date()
        start, _ = keen.period(utc_today)
        billing_payload = {
            "prices": [
                {"sku": sku, "unit_price": {"amount_decimal": p, "currency": "usd"}}
                for sku, p in [("search.pro", "0.004"), ("fetch", "0.004"), ("fetch.live", "0.004"), ("search.extra_result", "0")]
            ],
            "account": {"balance": {"available": {"amount_decimal": str(keen.UNIT * 100000), "currency": "usd"}}},
        }
        usage_payload = {"from": str(start), "to": str(utc_today), "keys": [{"credits_total": 0, "daily": []}]}

        def fake_resp(payload):
            r = MagicMock(spec=requests.Response)
            r.status_code = 200
            r.headers = {"Content-Type": "application/json"}
            r.json.return_value = payload
            return r

        def fake_get(url, **kw):
            if url.endswith("/billing"):
                billing_calls["n"] += 1
                return fake_resp(billing_payload)
            if url.endswith("/usage"):
                usage_calls["n"] += 1
                return fake_resp(usage_payload)
            raise AssertionError(f"Unexpected GET {url}")

        def fake_post(url, **kw):
            if url.endswith("/search"):
                post_calls["search"] += 1
                return fake_resp({
                    "results": [
                        {
                            "url": "https://example.org/hack-q02",
                            "title": "AI Хакатон Q02 2026",
                            "description": "Регистрация открыта до 20 декабря 2026, призовой фонд 500 000 ₽.",
                            "published_at": str(TODAY),
                        }
                    ],
                    "usage": {"paid": False, "credits": 1, "credits_remaining": 60000},
                })
            if url.endswith("/fetch"):
                post_calls["fetch"] += 1
                urls = kw["json"]["urls"]
                return fake_resp({
                    "results": [
                        {
                            "url": u,
                            "title": "Fetched Page",
                            "content": "Онлайн-хакатон по AI и LLM. Призовой фонд 500 000 ₽. Регистрация открыта до 20 декабря 2026. " * 3,
                            "usage": {"paid": False, "credits": 1, "credits_remaining": 59990},
                        }
                        for u in urls
                    ]
                })
            raise AssertionError(f"Unexpected POST {url}")

        def session_factory():
            s = MagicMock()
            s.__enter__.return_value = s
            s.get.side_effect = fake_get
            s.post.side_effect = fake_post
            return s

        with TemporaryDirectory() as td, patch.dict(
            "os.environ",
            {"KEENABLE_API_KEY": "mock-key-q02", "KEENABLE_MODE": "daily", "KEENABLE_DAILY_MAX": "3", "PROVIDER_MODE": "daily"},
            clear=False,
        ), patch("keenable_provider.requests.Session", side_effect=session_factory):
            sink: dict = {}
            _, stats, _ = keen.collect({"domains": []}, TODAY, "daily", lambda u: u, client_sink=sink)
            self.assertEqual(billing_calls["n"], 1)
            self.assertEqual(usage_calls["n"], 1)
            self.assertIsNotNone(sink["client"])
            # 1 search + 1 fetch = 2 units used out of budget=3 (1 unit left!)
            self.assertEqual(sink["client"].budget, 3)
            self.assertEqual(sink["client"].attempted, 2)

            reg = ProviderRegistry.from_env(quota_state_path=Path(td) / "quota.json", keenable_context=sink)
            reg.preflight_all(str(utc_today))
            # ZERO duplicate /billing or /usage calls!
            self.assertEqual(billing_calls["n"], 1)
            self.assertEqual(usage_calls["n"], 1)

            keen_fetch = next(p for p in reg.fetch_providers if p.name == "keenable")
            self.assertIs(keen_fetch.shared.client, sink["client"])

            # 3rd unit succeeds on the SAME shared client
            doc1 = keen_fetch.fetch_one(FetchRequest(url="https://example.org/fallback-1"))
            self.assertEqual(doc1.status, "ok")
            self.assertEqual(sink["client"].attempted, 3)

            # 4th unit MUST be blocked (strict single-run DAILY_MAX enforcement!)
            doc2 = keen_fetch.fetch_one(FetchRequest(url="https://example.org/fallback-2"))
            self.assertEqual(doc2.status, "budget_exhausted")
            self.assertEqual(sink["client"].attempted, 3)

            # Unified telemetry in health_report
            updated_stats = {**stats, **sink["client"].report()}
            hrep = reg.health_report(keenable_legacy_stats=updated_stats)
            self.assertEqual(hrep["search"]["keenable"]["attempted_units"], 3)
            self.assertEqual(hrep["fetch"]["keenable"]["attempted_units"], 3)

    def test_def08_merge_preserves_check_registration_enriched_non_cash_prize(self):
        # Main announcement has no prize mention; registration page reveals non-cash gadget prizes (PS5 Slim).
        item = _rec(
            "https://example.org/events/game-jam-2026",
            "Геймтон Winter Jam 2026",
            "Онлайн геймтон для студентов и разработчиков. Регистрация до 18 декабря 2026.",
            deadline="2026-12-18",
            published="2026-12-06",
            registration_links=["https://winterjam.example.org/register"],
            has_prize=False,
            prize_type="none",
        )
        go_reg = {
            "final_url": "https://winterjam.example.org/register",
            "detail": {
                "title": "Winter Jam Registration",
                "evidence_blocks": ["Призы победителям: Sony PlayStation 5 Slim и наушники Sony!"],
                "full_text": "Призы победителям: Sony PlayStation 5 Slim, наушники Sony, Kindle Paperwhite.",
            },
        }
        radar.check_registration(item, TODAY, go_result=go_reg)
        self.assertTrue(item["has_prize"])
        self.assertEqual(item["prize_type"], "non_cash_goods")

        # Now radar.merge() MUST preserve has_prize=True & prize_type="non_cash_goods" instead of resetting!
        state, _ = radar.merge({}, [item], TODAY)
        merged = state["https://example.org/events/game-jam-2026"]
        self.assertTrue(merged["has_prize"])
        self.assertEqual(merged["prize_type"], "non_cash_goods")




class SystemicFreshnessAndCityTests(unittest.TestCase):
    def test_smart_excerpt_preserves_tail_registration(self):
        filler = "Описание проекта и партнеров. " * 40
        full = filler + "\nВажные даты: 8–9 декабря — проверка отборочных заданий.\nРегистрация до 7 декабря."
        ex = radar._smart_excerpt(full, full)
        self.assertIn("Регистрация до 7 декабря", ex)

    def test_selection_review_stage_closes_event(self):
        from extractor import extract_event
        ev = extract_event(
            text="Хакатон Уральский-код 12–13 декабря в Екатеринбурге. Важные даты: 8–9 декабря — проверка отборочных заданий; 10 декабря — публикация списков.",
            title="УРАЛЬСКИЙ-КОД",
            url="https://example.ru/uralskii-kod",
            published="2026-12-04",
            today=dt.date(2026, 12, 8),
        )
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_offline_city_tag(self):
        res = scoring.score_item(
            "УРАЛЬСКИЙ-КОД",
            "Хакатон состоится очно в Технохабе Сбера, Екатеринбург. Призовой фонд 100 000 рублей.",
            "https://example.ru/uralskii-kod",
            "2026-12-12",
            "2026-12-07",
            ["keenable"],
            [],
            dt.date(2026, 12, 8),
        )
        self.assertIn("Очно: Екатеринбург", res["tags"])

    def test_tilda_badge_does_not_mask_past_reg_deadline(self):
        from extractor import extract_event
        txt = (
            "Регистрация открыта offline Для школьников DS/ML/AI Екатеринбург УРАЛЬСКИЙ-КОД "
            "Прими участие в хакатоне «Уральский-код» 12–13 декабря в Екатеринбурге!\n"
            "Важные даты:\n8–9 декабря\n— проверка отборочных заданий;\n12–13 декабря — проведение хакатона.\n"
            "Регистрация до 7 декабря: https://hackrus.ru/140801"
        )
        ev = extract_event(
            text=txt,
            title="УРАЛЬСКИЙ-КОД",
            url="https://xn--80aa3anexr8c.xn--p1acf/tpost/pxgoofdbk1-uralskii-kod",
            published="2026-12-04",
            today=dt.date(2026, 12, 8),
        )
        self.assertEqual(ev.registration_deadline, "2026-12-07")
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_telegram_widget_title_is_generic(self):
        import dedup
        self.assertTrue(bool(dedup.GENERIC_TITLE_RE.match("Telegram Widget")))
        self.assertFalse(bool(dedup.GENERIC_TITLE_RE.match("УРАЛЬСКИЙ-КОД")))


if __name__ == "__main__":
    unittest.main()
