import datetime as dt
import json
import unittest

import dedup
import keenable_provider as k
import source_parsers as sp


class PipelineAuditFixesTest(unittest.TestCase):
    def test_consent_walls_are_junk(self):
        self.assertTrue(k.junk_url("https://consent.google.com/m?continue=https://news.google.com/rss/articles/abc"))
        self.assertTrue(k.junk_url("https://consent.youtube.com/m?continue=https://www.youtube.com/"))
        self.assertFalse(k.junk_url("https://hacklist.ru/itevents/keep-alive-sorevnovanie-po-podderzhke-servisov"))

    def test_parse_ict_nextdata_extracts_only_visible_competitions(self):
        payload = {
            "props": {
                "pageProps": {
                    "events": {
                        "items": [
                            {
                                "date": "2026-12-12",
                                "items": [
                                    {
                                        "title": "AI Хакатон Москва 2026",
                                        "url": "https://ict.moscow/events/ai-hackathon-2026",
                                        "type": {"name": "Хакатон"},
                                        "short_description": "Командное соревнование по ИИ",
                                        "published": "2026-12-01T10:00:00+03:00",
                                        "date_range": {
                                            "start": "2026-12-12T09:00:00+03:00",
                                            "finish": "2026-12-14T20:00:00+03:00",
                                        },
                                        "organizer": {"name": "АИМ"},
                                        "source": {"url": "https://example.org/reg"},
                                        "is_hide": False,
                                    },
                                    {
                                        "title": "Вебинар про маркетинг",
                                        "url": "https://ict.moscow/events/webinar-mkt",
                                        "type": {"name": "Вебинар"},
                                        "short_description": "Обсуждаем продажи",
                                        "is_hide": False,
                                    },
                                    {
                                        "title": "Скрытый CTF",
                                        "url": "https://ict.moscow/events/hidden-ctf",
                                        "type": {"name": "CTF"},
                                        "is_hide": True,
                                    },
                                ],
                            }
                        ]
                    }
                }
            }
        }
        html = (
            '<html><body><script id="__NEXT_DATA__" type="application/json">'
            + json.dumps(payload, ensure_ascii=False)
            + "</script></body></html>"
        ).encode("utf-8")
        items = sp.parse_structured_source("ict_nextdata", "https://ict.moscow/events/", html)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["url"], "https://ict.moscow/events/ai-hackathon-2026")
        self.assertEqual(items[0]["event_start"], "2026-12-12")
        self.assertEqual(items[0]["event_end"], "2026-12-14")
        self.assertEqual(items[0]["registration_links"], ["https://example.org/reg"])

    def test_dedup_higher_tier_future_event_rescues_stale_repost_deadline(self):
        today = dt.date(2026, 12, 9)
        repost_closed = {
            "url": "https://infatium.ru/events/keep-alive-2026",
            "title": "KEEP-ALIVE — соревнование по поддержке сервисов",
            "state": "closed",
            "deadline": "2026-12-01",
            "event_start": "2026-12-12",
            "trust_tier": 1,
            "score": 55,
            "evidence": "Регистрация до 1 декабря",
        }
        directory_open = {
            "url": "https://hacklist.ru/itevents/keep-alive-sorevnovanie-po-podderzhke-servisov",
            "title": "KEEP-ALIVE — соревнование по поддержке сервисов",
            "state": "review",
            "deadline": None,
            "event_start": "2026-12-12",
            "trust_tier": 2,
            "score": 82,
            "evidence": "12 декабря, призовой фонд 300 000 ₽",
        }
        clusters = dedup.cluster_events([repost_closed, directory_open], today=today)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["state"], "review")
        self.assertIsNone(clusters[0].get("deadline"))

    def test_generic_event_calendar_hub_filtered_as_container(self):
        import scoring
        import url_canon

        url = "https://nikalimp.ru/events"
        title = "Календарь IT и маркетинг-мероприятий России и СНГ"
        self.assertTrue(url_canon.is_container_item(url, title, ""))
        res = scoring.score_item_v2(
            {
                "url": url,
                "title": title,
                "evidence": "Апрель 2027 True Tech Hack от 1 500 000 до 3 000 000 ₽",
                "source_kinds": ["keenable"],
            },
            dt.date(2026, 12, 26),
        )
        self.assertEqual(res["tier"], "filtered_noise")
        self.assertEqual(res["explanation"]["gate"]["p_event"], 0.06)

    def test_distinct_structured_platform_contests_never_merge(self):
        today = dt.date(2026, 12, 29)
        c1 = {
            "url": "https://codenrock.com/contests/1c-ai-startup-challenge",
            "title": "1C AI Startup Challenge",
            "state": "review",
            "deadline": "2027-01-24",
            "prize_rub": 10_000_000,
            "source_kinds": ["codenrock_api"],
            "evidence": "Акселерационная программа Сколково и 1С для разработчиков с ИИ-решениями.",
            "registration_links": ["https://1c-ai.sk.ru/"],
        }
        c2 = {
            "url": "https://codenrock.com/contests/olimpiada-po-iskusstvennomu-intellektu-im-a-a-markova-2027",
            "title": "Олимпиада по искусственному интеллекту им. А.А. Маркова",
            "state": "review",
            "deadline": "2027-02-18",
            "source_kinds": ["codenrock_api"],
            "evidence": "Школа Летово проводит олимпиаду по искусственному интеллекту для учеников 7-8 классов.",
            "registration_links": ["https://letovo.online/olympiads/club/markov-ai-olympiada"],
        }
        clusters = dedup.cluster_events([c1, c2], today=today)
        self.assertEqual(len(clusters), 2)
        urls = {c["url"] for c in clusters}
        self.assertIn("https://codenrock.com/contests/1c-ai-startup-challenge", urls)
        self.assertIn("https://codenrock.com/contests/olimpiada-po-iskusstvennomu-intellektu-im-a-a-markova-2027", urls)

    def test_telegram_forecast_promo_recap_filtered_and_bullet_title_clean(self):
        import scoring

        html = """
        <div class="tgme_widget_message" data-post="ctfnews/1733">
          <div class="tgme_widget_message_text">Трогайте траву. Прогнозы проверим через год<br>На вопрос о будущем CTF нам предсказали и похороны. Публикуем прогнозы CTF-сообщества на 2027 год.</div>
          <time datetime="2026-12-26T10:00:00Z"></time>
        </div>
        <div class="tgme_widget_message" data-post="codenrock/1627">
          <div class="tgme_widget_message_text">У нас появился ИИ-помощник для участников хакатонов!<br>Мы подключили к чатам хакатонов ИИ-помощника.</div>
          <time datetime="2026-12-25T10:00:00Z"></time>
        </div>
        <div class="tgme_widget_message" data-post="changellenge/9433">
          <div class="tgme_widget_message_text">Подписывайтесь на канал:<br>- анонсы хакатонов, олимпиад, ИТ-фестивалей</div>
          <time datetime="2026-12-25T10:00:00Z"></time>
        </div>
        <div class="tgme_widget_message" data-post="fcs_hse/6253">
          <div class="tgme_widget_message_text">Смешиваем хакатон и спортивное программирование<br>Команды двое суток создавали ИИ-агентов для поиска контртестов.</div>
          <time datetime="2026-12-23T10:00:00Z"></time>
        </div>
        <div class="tgme_widget_message" data-post="RussianHackers_Channel/1951">
          <div class="tgme_widget_message_text">Syntax Hacks 2026<br>• Описание: Онлайн-хакатон со свободной темой: месяц на проект.<br>• Призы: $9 420<br><a href="https://syntax-hacks-2026.devpost.com/">Devpost</a></div>
          <time datetime="2026-12-24T10:00:00Z"></time>
        </div>
        """.encode("utf-8")
        entries = sp.parse_telegram_v2(html)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["url"], "https://t.me/RussianHackers_Channel/1951")
        self.assertEqual(entries[0]["title"], "Syntax Hacks 2026")

        # Also verify scoring layer rejects cached copies of forecast/promo/listicle/admission/B2B noise
        today = dt.date(2026, 12, 29)
        noisy_cases = [
            ("https://t.me/ctfnews/1733", "На вопрос о будущем CTF нам предсказали похороны", "Публикуем прогнозы CTF-сообщества на 2027 год"),
            ("https://t.me/codenrock/1627", "У нас появился ИИ-помощник для участников хакатонов!", "Мы подключили к чатам хакатонов ИИ-помощника"),
            ("https://t.me/changellenge/9433", "- анонсы хакатонов, олимпиад, ИТ-фестивалей", "Подписывайтесь на канал"),
            ("https://eventnews.in/free-hackathons-in-india-2027", "18 Free Hackathons in India in 2027: No Entry Fee", "Eighteen hackathons in India"),
            ("https://news.itmo.ru/ru/news/14648", "Как поступить в магистратуру ИТМО без экзаменов в 2027 году", "3 рабочих способа поступления"),
            ("https://jams.shippedby.app/", "BuildJams: open AI hackathons and build jams", "100 events you can enter now or soon"),
            ("https://provod.ai/ru/solutions/ai-hackathons", "Хакатоны по ИИ для команд | provod.ai", "На инфраструктуре provod.ai организаторы хакатонов по искусственному интеллекту выдают"),
        ]
        for u, t, ev in noisy_cases:
            res = scoring.score_item_v2({"url": u, "title": t, "evidence": ev, "source_kinds": ["telegram"]}, today)
            self.assertEqual(res["tier"], "filtered_noise", f"Expected filtered_noise for {u}, got {res['tier']}")

    def test_devpost_registration_link_marks_ru_payout_ineligible(self):
        import scoring

        self.assertFalse(
            scoring.is_ru_payout_eligible(
                "https://t.me/russianhackers_channel/1951",
                "Syntax Hacks 2026 prize $9,420",
                ["telegram"],
                ["https://syntax-hacks-2026.devpost.com/"],
            )
        )
        self.assertTrue(
            scoring.is_ru_payout_eligible(
                "https://codenrock.com/contests/standoff-18",
                "Standoff 18",
                ["codenrock_api"],
                ["https://codenrock.com/contests/standoff-18"],
            )
        )

    def test_mtproto_bridge_fallback_and_offline(self):
        import tempfile
        from pathlib import Path
        from unittest import mock
        import tg_mtproto_radar

        with tempfile.TemporaryDirectory() as td:
            d_radar = Path(td) / "s_radar"
            d_primary = Path(td) / "s_primary"
            d_radar.mkdir()
            d_primary.mkdir()
            (d_radar / "bridge_token.txt").write_text("tok_radar", encoding="utf-8")
            (d_primary / "bridge_token.txt").write_text("tok_primary", encoding="utf-8")

            def fake_rpc(base_url, token, op, args=None, timeout=15.0):
                if base_url.endswith(":18087"):
                    raise TimeoutError("radar bridge offline")
                return {"ok": True, "result": {"authorized": True}}

            with mock.patch.object(
                tg_mtproto_radar,
                "DEFAULT_BRIDGE_CANDIDATES",
                (("http://127.0.0.1:18087", d_radar), ("http://127.0.0.1:18085", d_primary)),
            ), mock.patch.object(tg_mtproto_radar, "_rpc", side_effect=fake_rpc):
                url, tok, info = tg_mtproto_radar._resolve_live_bridge()
                self.assertEqual(url, "http://127.0.0.1:18085")
                self.assertEqual(tok, "tok_primary")
                self.assertEqual(info["status"], "ok")

            with mock.patch.object(
                tg_mtproto_radar,
                "DEFAULT_BRIDGE_CANDIDATES",
                (("http://127.0.0.1:18087", d_radar), ("http://127.0.0.1:18085", d_primary)),
            ), mock.patch.object(tg_mtproto_radar, "_rpc", side_effect=TimeoutError("all down")):
                rep = tg_mtproto_radar.collect_mtproto_overlay(Path(td), set())
                self.assertEqual(rep["status"], "offline")
                self.assertEqual(rep["entries"], 0)

    def test_local_llm_runner_token_fallback_chain(self):
        import os
        import subprocess
        from unittest import mock
        import run_local_llm_radar

        with mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_env_test_123"}, clear=False):
            self.assertEqual(run_local_llm_radar._resolve_github_token(), "ghp_env_test_123")

        def fake_run(cmd, **kwargs):
            if "gh" in str(cmd[0]).lower():
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not logged in")
            return subprocess.CompletedProcess(cmd, 0, stdout="protocol=https\nhost=github.com\npassword=gho_gcm_fallback\n", stderr="")

        with mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}, clear=False), \
             mock.patch.object(run_local_llm_radar.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(run_local_llm_radar.shutil, "which", side_effect=lambda b: f"C:\\fake\\{b}.exe"), \
             mock.patch.object(run_local_llm_radar.Path, "exists", return_value=True):
            self.assertEqual(run_local_llm_radar._resolve_github_token(), "gho_gcm_fallback")


if __name__ == "__main__":
    unittest.main()
