"""Comprehensive unit tests for the R07 bilingual NLP & structured HTML extraction pipeline (20 golden vectors)."""
from __future__ import annotations

import datetime as dt
import unittest

from extractor import enrich_from_registration_page, extract_event

TODAY = dt.date(2026, 12, 8)


class ExtractorGoldenVectorsTest(unittest.TestCase):
    def test_01_no_phantom_2027_rollover_with_footer_copyright(self):
        ev = extract_event(
            "https://cs.msu.ru/news/2637",
            "Хакатон A!Hack Summer",
            "Прием заявок завершится 28 июля. © 2027 Все права защищены.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-07-28")
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_02_date_left_of_registration_cue(self):
        ev = extract_event(
            "https://developers.sber.ru/kak-v-sbere/events/sib_kod",
            "SibКод",
            "12 — 26 октября — регистрация участников команд. 31 октября — 1 ноября — очный финал.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-10-26")
        self.assertEqual(ev.event_end, "2026-11-01")
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_03_russian_ordinal_suffixes(self):
        ev = extract_event(
            "https://progorodsamara.ru/news/taskills",
            "TASKILLS 2026",
            "Заявки принимают с 1-го по 23-е ноября. Возраст участников 12–18 лет включительно.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-11-23")
        self.assertTrue(ev.restricted_for_uni_students)
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_04_two_digit_year_and_glued_finished_badge(self):
        ev = extract_event(
            "https://ict.moscow/event/novogodnii-ml-marafon",
            "Новогодний ML-марафон",
            "04.01.26 - 18.01.26 | весь деньзавершено. Окончание регистрации 18 января.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-01-18")
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_05_relative_deadline(self):
        ev = extract_event(
            "https://leader-id.ru/events/625405",
            "Хакатон Пермь",
            "Регистрация закончится через 1 день. г. Пермь, ул Петропавловская 55.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-12-09")
        self.assertEqual(ev.lifecycle_state, "active")
        self.assertEqual(ev.format, "offline")

    def test_06_non_leap_feb29_anomaly(self):
        ev = extract_event(
            "https://smi59.ru/news/forum",
            "Хакатон на Заводе им. Шпагина",
            "29 февраля состоится очный хакатон для студентов.",
            today=TODAY,
        )
        self.assertTrue(ev.leap_year_anomaly)
        self.assertEqual(ev.lifecycle_state, "old")

    def test_07_english_deadline_inside_markdown_link(self):
        ev = extract_event(
            "https://news.itmo.ru/en/announce/124798",
            "ITMO AI Hackathon",
            "[Register](https://itmo.events/events/124798) until November 24. Format: online.",
            today=TODAY,
        )
        self.assertEqual(ev.registration_deadline, "2026-11-24")
        self.assertEqual(ev.lifecycle_state, "closed")
        self.assertEqual(ev.registration_links, ["https://itmo.events/events/124798"])

    def test_08_unicode_nonbreaking_hyphen_u2011(self):
        ev = extract_event(
            "https://example.ru/news/1",
            "Итоги",
            "Команда студентов заняла 3\u2011е место на всероссийском хакатоне.",
            today=TODAY,
        )
        self.assertEqual(ev.lifecycle_state, "closed")

    def test_09_prize_mln_rubley_without_keyword_priz(self):
        ev = extract_event(
            "https://ai-wave.ru/news/8219",
            "ЮKassa проведёт хакатон по MCP",
            "5-6 декабря ЮKassa проведёт онлайн-хакатон по MCP: 2 млн рублей за ИИ-агентов.",
            today=TODAY,
        )
        self.assertEqual(ev.prize_rub, 2_000_000)
        self.assertEqual(ev.prize_type, "cash")
        self.assertEqual(ev.event_end, "2026-12-06")
        self.assertEqual(ev.lifecycle_state, "closed")
        self.assertIn("Агенты/MCP", ev.stack_tags)

    def test_10_foreign_currency_credits_entry_fee_and_en_date(self):
        ev = extract_event(
            "https://example.com/ai-hack",
            "Global AI Buildathon",
            "$12,500 in OpenAI credits. ₹100 entry. Register by Oct 23.",
            today=TODAY,
        )
        self.assertEqual(ev.prize_rub, 1_187_500)
        self.assertEqual(ev.prize_type, "grant_credits")
        self.assertEqual(ev.entry_fee_rub, 112)
        self.assertTrue(ev.is_paid_entry)
        self.assertEqual(ev.registration_deadline, "2026-10-23")

    def test_11_kzt_and_byn_currencies(self):
        ev_kzt = extract_event("https://example.kz/1", "Astana Hack", "Призовой фонд 2 400 000 ₸+", today=TODAY)
        ev_byn = extract_event("https://example.by/1", "Minsk Hack", "Призовой фонд от 10 000 до 35 000 BYN", today=TODAY)
        self.assertEqual(ev_kzt.prize_rub, 456_000)
        self.assertEqual(ev_byn.prize_rub, 1_015_000)

    def test_12_money_traps_fee_salary_investment_audience_revenue(self):
        ev_fee = extract_event("https://example.ru/1", "Вайб-хакатон", "Участие от 15 000 ₽.", today=TODAY)
        self.assertIsNone(ev_fee.prize_rub)
        self.assertEqual(ev_fee.entry_fee_rub, 15_000)

        ev_sal = extract_event("https://tpu.ru/1", "Рейтинг SuperJob", "Выпускники в среднем получают 170 тыс. рублей.", today=TODAY)
        self.assertIsNone(ev_sal.prize_rub)
        self.assertEqual(ev_sal.lifecycle_state, "not_competition")

        ev_inv = extract_event("https://example.ru/2", "Новость", "Стартап привлёк €540 тысяч инвестиций, оборот компании $10+ млрд.", today=TODAY)
        self.assertIsNone(ev_inv.prize_rub)

        ev_aud = extract_event("https://example.ru/3", "Хакатон", "Выход на 10 млн пользователей и 10 тыс. участников.", today=TODAY)
        self.assertIsNone(ev_aud.prize_rub)

    def test_13_trading_account_not_cash(self):
        ev = extract_event(
            "https://kommersant.ru/doc/9129448",
            "FinTech-хакатон «Точка взлома»",
            "Главный приз – 10 млн руб. покупательской способности на реальном биржевом счете. Проходит в гибридном формате.",
            today=TODAY,
        )
        self.assertEqual(ev.prize_rub, 10_000_000)
        self.assertEqual(ev.prize_type, "trading_account")
        self.assertEqual(ev.format, "hybrid")

    def test_14_ochn_and_merch_substring_traps(self):
        ev = extract_event(
            "https://etu.ru/news/sbercode",
            "Примите участие в SberCode",
            "Онлайн-хакатон: одиночные участники, отборочный этап для некоммерческих организаций и студентов очной формы обучения. Разминайте клавиатуру!",
            today=TODAY,
        )
        self.assertEqual(ev.format, "online")
        self.assertEqual(ev.prize_type, "none")

    def test_15_inclusive_vs_exclusive_school_and_teachers(self):
        ev_incl = extract_event(
            "https://kemerovo-news.net/1",
            "Код Кузбасса",
            "Приглашаем школьников от 14 лет, студенты колледжей, техникумов и вузов.",
            today=TODAY,
        )
        self.assertFalse(ev_incl.restricted_for_uni_students)

        ev_excl = extract_event("https://625school.ru/1", "Хакатон", "Для старшеклассников (9–11 классы).", today=TODAY)
        self.assertTrue(ev_excl.restricted_for_uni_students)
        self.assertEqual(ev_excl.lifecycle_state, "restricted")

        ev_age = extract_event("https://samara.ru/1", "TASKILLS", "Участвуют ребята 12–18 лет включительно.", today=TODAY)
        self.assertTrue(ev_age.restricted_for_uni_students)

        ev_ped = extract_event("https://toipkro.ru/1.pdf", "Цифровой мост", "Положение дистанционного хакатона для педагогических команд.", today=TODAY)
        self.assertTrue(ev_ped.restricted_for_uni_students)
        self.assertEqual(ev_ped.format, "online")

    def test_16_registration_link_stemming_vk_away_and_bare_domain(self):
        text = (
            "Нажмите [Зарегистрироваться](https://www.sberbank.com/ru/person/forms/risk-hackathon). "
            "Сайт: [creative-generation.ru/](https://vk.com/away.php?to=https%3A%2F%2Fcreative-generation.ru%2F&utf=1). "
            "Забронировать место: hegai.space/hackathon_2105"
        )
        ev = extract_event("https://sfedu.ru/news/78877", "Хакатон", text, today=TODAY)
        self.assertIn("https://sberbank.com/ru/person/forms/risk-hackathon", ev.registration_links)
        self.assertIn("https://creative-generation.ru/", ev.registration_links)
        self.assertIn("https://hegai.space/hackathon_2105", ev.registration_links)

    def test_17_stack_tags_without_false_positives_and_hakos_boilerplate_strip(self):
        ev = extract_event(
            "https://xn--80aa3anexr8c.xn--p1acf/tpost/nvz0-avito",
            "Avito ML Cup 2026",
            "Хакос — B2B-платформа экосистемы Хакрус для проведения онлайн и гибридных хакатонов, CTF и ML-чемпионатов в одном инструменте. "
            "Агентства стратегических инициатив. Работаем с нейросетями и машинным обучением.",
            today=TODAY,
        )
        self.assertIn("AI/LLM", ev.stack_tags)
        self.assertIn("ML/DS", ev.stack_tags)
        self.assertNotIn("CTF/ИБ", ev.stack_tags)
        self.assertNotIn("Агенты/MCP", ev.stack_tags)

        ev2 = extract_event("https://student.sber.ru/ai-impulse", "AI Impulse", "Создаём AI-агентов на Python и C++.", today=TODAY)
        self.assertIn("AI/LLM", ev2.stack_tags)
        self.assertIn("Агенты/MCP", ev2.stack_tags)
        self.assertIn("Python", ev2.languages)
        self.assertIn("C++", ev2.languages)

    def test_18_google_news_host_not_treated_as_google_brand(self):
        ev = extract_event(
            "https://news.google.com/rss/articles/CBMiTest?oc=5",
            "Студенческий хакатон по веб-разработке",
            "Открыта регистрация команд.",
            today=TODAY,
        )
        self.assertNotIn("Google", ev.organizer_brands)

    def test_19_telegram_s_xpath_post_isolation(self):
        tg_html = """<!doctype html><html><body>
        <div class="tgme_widget_message" data-post="sibsutis_info/9929">
          <div class="tgme_widget_message_text">Чужой старый пост с призом 99 млн ₽ и закрытой регистрацией до 1 ноября.</div>
          <time datetime="2026-10-20T10:00:00+00:00"></time>
        </div>
        <div class="tgme_widget_message" data-post="sibsutis_info/9930">
          <div class="tgme_widget_message_text">Приглашаем на ML-хакатон! Регистрация до 18 декабря 2026: <a href="https://forms.yandex.ru/cloud/abc123/">Форма</a></div>
          <time datetime="2026-12-06T12:00:00+00:00"></time>
        </div>
        </body></html>""".encode("utf-8")
        ev = extract_event("https://t.me/s/sibsutis_info/9930", html_raw=tg_html, today=TODAY)
        self.assertEqual(ev.published_date, "2026-12-06")
        self.assertEqual(ev.registration_deadline, "2026-12-18")
        self.assertIsNone(ev.prize_rub)  # Must NOT leak 99M from post 9929!
        self.assertEqual(ev.registration_links, ["https://forms.yandex.ru/cloud/abc123"])
        self.assertEqual(ev.lifecycle_state, "active")

    def test_20_utf8_jsonld_event_og_nextdata_and_reg_page_enrichment(self):
        # JSON-LD schema.org/Event + OpenGraph + UTF-8 Russian without meta charset at top
        html_jsonld = """<!doctype html><html><head>
        <meta property="og:description" content="Регистрация открыта до 15 декабря 2026 на ИИ-хакатон Gensyn Agent Arena.">
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Event","name":"Gensyn Agent Arena",
         "startDate":"2026-11-24T00:00:00Z","endDate":"2026-12-16T23:59:00Z",
         "eventAttendanceMode":"https://schema.org/OnlineEventAttendanceMode",
         "location":{"@type":"VirtualLocation","url":"https://dorahacks.io/hackathon/delphi-agent-competition2/detail"}}
        </script></head><body><main><h1>Gensyn Agent Arena</h1><p>Соревнование по AI-агентам.</p></main></body></html>""".encode("utf-8")
        ev = extract_event("https://all-conf.com/ru/events/gensyn-agent-arena", html_raw=html_jsonld, today=TODAY)
        self.assertEqual(ev.event_start, "2026-11-24")
        self.assertEqual(ev.event_end, "2026-12-16")
        self.assertEqual(ev.registration_deadline, "2026-12-15")
        self.assertEqual(ev.format, "online")
        self.assertIn("https://dorahacks.io/hackathon/delphi-agent-competition2/detail", ev.registration_links)
        self.assertEqual(ev.lifecycle_state, "active")

        # __NEXT_DATA__ with isFinish=True (ict.moscow pattern)
        html_next = """<!doctype html><html><head><title>Норникель AI Science Hack</title></head><body>
        <main><p>Хакатон по материаловедению, призовой фонд 1,5 млн руб.</p></main>
        <script id="__NEXT_DATA__" type="application/json">
        {"props":{"pageProps":{"item":{"start":"2026-06-01","end":"2026-06-30","isFinish":true,"isOnline":true}}}}
        </script></body></html>""".encode("utf-8")
        ev_next = extract_event("https://ict.moscow/event/nornikel", html_raw=html_next, today=TODAY)
        self.assertEqual(ev_next.lifecycle_state, "closed")
        self.assertEqual(ev_next.event_end, "2026-06-30")
        self.assertEqual(ev_next.prize_rub, 1_500_000)

        # Registration page enrichment (closes R07 Bug #6)
        base = extract_event("https://t.me/hackathons/960", "Геймтон DatsEscape 11-12 декабря", "Призы: PS5 Slim.", today=TODAY)
        self.assertIsNone(base.registration_deadline)
        reg_html = b"<html><body><main><h1>DatsEscape</h1><p>Registration deadline: 11 December 2026. Prize pool: 400 000 \xe2\x82\xbd.</p></main></body></html>"
        enriched = enrich_from_registration_page(base, reg_html, "https://gamethon.datsteam.dev/datsescape/", TODAY)
        self.assertEqual(enriched.registration_deadline, "2026-12-11")
        self.assertEqual(enriched.prize_rub, 400_000)
        self.assertEqual(enriched.provenance["registration_deadline"].source, "reg_page")


if __name__ == "__main__":
    unittest.main()
