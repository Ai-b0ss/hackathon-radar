"""Unit tests for tg_mtproto_radar and workflow persistence of Discovery v3 state files."""
from __future__ import annotations

import unittest
from pathlib import Path
import tempfile

import tg_mtproto_radar as tmr


class TestTgMtprotoRadar(unittest.TestCase):
    def test_normalize_mtproto_matches_filters_non_hackathons_and_extracts_handles(self):
        matches = [
            {
                "chat_username": "yandex_games_dev",
                "msg_id": 123,
                "date": "2026-12-09T15:00:00+03:00",
                "text": "Хакатон ШАД x Яндекс Игры x ФКН\nРегистрация открыта до 11 декабря",
            },
            {
                "chat_username": "random_news",
                "msg_id": 456,
                "date": "2026-12-09T15:00:00+03:00",
                "text": "Погода в Москве сегодня солнечная",
            },
            {
                "chat_username": "helper_bot",
                "msg_id": 789,
                "text": "Хакатон от бота",
            },
        ]
        entries, handles = tmr.normalize_mtproto_matches(matches, now_iso="2026-12-10T12:00:00Z")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["url"], "https://t.me/yandex_games_dev/123")
        self.assertEqual(entries[0]["published"], "2026-12-09")
        self.assertEqual(handles, ["yandex_games_dev"])

    def test_collect_mtproto_overlay_graceful_when_token_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep = tmr.collect_mtproto_overlay(
                Path(tmp),
                seed_handles={"fcs_hse"},
                state_dir=Path(tmp) / "missing_state",
            )
            self.assertEqual(rep["status"], "skipped")
            self.assertEqual(rep["entries"], 0)

    def test_workflow_persists_discovery_v3_state_files(self):
        wf = Path(".github/workflows/radar.yml").read_text(encoding="utf-8")
        self.assertIn("docs/channel_state.json", wf)
        self.assertIn("docs/discovered_channels.json", wf)



    def test_extract_channels_from_contacts_search_filters_noise_and_small_chats(self):
        chats = [
            {"username": "hackathonhawk", "title": "Хоккейный хакатон DATA MATCH", "participants_count": 193},
            {"username": "tiny_chat", "title": "Хакатон мини", "participants_count": 5},
            {"username": "weather_msk", "title": "Погода в Москве", "participants_count": 50000},
            {"username": "hack_bot", "title": "Хакатон бот", "participants_count": 500},
        ]
        got = tmr.extract_channels_from_contacts_search(chats, min_participants=30)
        self.assertEqual(got, ["hackathonhawk"])

    def test_radar_never_overwrites_telegram_post_title_with_telegram_widget(self):
        import radar
        self.assertTrue(radar._is_generic_telegram_title("Telegram Widget"))
        self.assertTrue(radar._is_generic_telegram_title("Telegram: View @fcs_hse"))
        self.assertFalse(radar._is_generic_telegram_title("Хакатон ШАД x Яндекс Игры"))
        self.assertEqual(
            radar._pick_better_title("Хакатон ШАД x Яндекс Игры", "Telegram Widget", "Полный текст поста"),
            "Хакатон ШАД x Яндекс Игры",
        )
        self.assertEqual(
            radar._pick_better_title("Telegram Widget", "Telegram Widget", "Открыта регистрация на Хакатон МИСИС\nДетали внутри"),
            "Открыта регистрация на Хакатон МИСИС",
        )


if __name__ == "__main__":
    unittest.main()
