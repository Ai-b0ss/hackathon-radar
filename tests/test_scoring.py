import datetime as dt
import unittest
import scoring as s

TODAY = dt.date(2026, 12, 8)

class ScoringTest(unittest.TestCase):
    def test_prize_parsing(self):
        self.assertEqual(s.parse_prize_rub("Призовой фонд 2,5 млн рублей"), 2_500_000)
        self.assertEqual(s.parse_prize_rub("Разыгрываем 500 тыс. ₽ среди команд"), 500_000)
        self.assertEqual(s.parse_prize_rub("Награда 1 500 000 ₽"), 1_500_000)
        self.assertEqual(s.parse_prize_rub("Призы: $25 000"), 25_000 * s.USD_TO_RUB)
        # Should ignore non-prize large numbers (e.g., audience size)
        self.assertIsNone(s.parse_prize_rub("Выход на 10 млн пользователей аудитории"))

    def test_competition_and_roi(self):
        uni = s.score_item(
            "Студенческий AI-хакатон МИСИС",
            "Призовой фонд 1 млн ₽, AI-агенты и LLM, очный финал",
            "https://misis.ru/hack",
            "2026-12-15",
            "2026-12-07",
            ["keenable", "google_news"],
            ["https://misis.ru/reg"],
            TODAY,
        )
        giant = s.score_item(
            "Всероссийский онлайн хакатон Сбер и VK",
            "Призовой фонд 1 млн ₽, онлайн регистрация",
            "https://codenrock.com/contests/big",
            "2026-12-15",
            "2026-12-07",
            ["codenrock"],
            [],
            TODAY,
        )
        self.assertEqual(uni["competition_level"], "low")
        self.assertEqual(giant["competition_level"], "high")
        self.assertGreater(uni["roi_score"], giant["roi_score"])
        self.assertIn("AI/LLM", uni["tags"])
        self.assertEqual(uni["prize_display"], "1 млн ₽")

if __name__ == "__main__":
    unittest.main()
