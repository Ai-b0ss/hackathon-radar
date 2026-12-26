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


if __name__ == "__main__":
    unittest.main()
