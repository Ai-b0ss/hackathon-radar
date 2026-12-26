"""Comprehensive unit tests for URL canonicalization and EventCluster v2 dedup graph (R08 16 regression tests)."""
from __future__ import annotations

import datetime as dt
import unittest

import dedup
import radar
from extractor.normalize import repair_homoglyphs
from url_canon import canonicalize_url, clean_display_url, unwrap_redirect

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
) -> dict:
    return {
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


class DedupAndUrlCanonTests(unittest.TestCase):
    def test_01_url_canon_trailing_slash_scheme_www(self):
        u1 = "http://www.hacklist.ru/itevents/postcode-challenge-2-0/"
        u2 = "https://hacklist.ru/itevents/postcode-challenge-2-0"
        self.assertEqual(canonicalize_url(u1), canonicalize_url(u2))
        self.assertEqual(clean_display_url(u1), "https://hacklist.ru/itevents/postcode-challenge-2-0")

    def test_02_url_canon_ru_trackers_and_double_amp(self):
        raw = (
            "https://promo.yookassa.ru/mcphackaton?"
            "id=190058&amp;utm_source=telegram&amp;utm_medium=posev&yclid=12345&ysclid=abc&etext=999&erid=2Vtzq&ybaip=1&roistat_visit=2490192#top"
        )
        self.assertEqual(clean_display_url(raw), "https://promo.yookassa.ru/mcphackaton?id=190058")

    def test_03_url_canon_redirect_unwrapping_and_ssrf_guard(self):
        vk = "https://vk.com/away.php?to=https%3A%2F%2Fcreative-generation.ru%2F&utf=1"
        vc = "https://api.vc.ru/v2.8/redirect?to=https%3A%2F%2Funi.roseltorg.ru%2Fintensive%2Frltconf-2026&postId=3176838"
        self.assertEqual(clean_display_url(vk), "https://creative-generation.ru/")
        self.assertEqual(clean_display_url(vc), "https://uni.roseltorg.ru/intensive/rltconf-2026")
        # Non-public schemes/hosts MUST NOT be unwrapped
        bad = "https://vk.com/away.php?to=http%3A%2F%2F127.0.0.1%2Fadmin"
        self.assertIn("vk.com/away.php", unwrap_redirect(bad))

    def test_04_url_canon_telegram_and_networkly(self):
        self.assertEqual(
            canonicalize_url("https://t.me/s/Hackathonlist/960?embed=1&before=955"),
            canonicalize_url("https://t.me/hackathons/960"),
        )
        self.assertEqual(
            canonicalize_url("https://networkly.app/en/event/keep-alive-12-12-12-12-2026_7175"),
            canonicalize_url("https://networkly.app/event/7175"),
        )

    def test_05_homoglyph_repair_preserves_bilingual_hyphens(self):
        # Cyrillic К in Кeep-Alive, Latin X in Xакатон
        self.assertEqual(repair_homoglyphs("Кeep-Alive 12.12"), "Keep-Alive 12.12")
        self.assertEqual(repair_homoglyphs("Xакатон «Открой#Моспром»"), "Хакатон «Открой#Моспром»")
        # Bilingual hyphenated & whitelisted brands preserved untouched
        self.assertEqual(repair_homoglyphs("FinTech-хакатон и AI-Старт от ЮKassa"), "FinTech-хакатон и AI-Старт от ЮKassa")

    def test_06_avito_three_platform_cluster_and_restricted_rescue(self):
        recs = [
            _rec(
                "https://codenrock.com/contests/avitotech-ml-cup-2026",
                "AvitoTech ML CUP 2026 Онлайн-соревнование по машинному обучению от АвитоТех. Участникам предстоит построить модель ранжирования объявлений в рекомендательной ленте, предсказывая вероятность целевого действия пользователя",
                "Регистрация до 8 декабря 2026 г. Призовой фонд 1 500 000 ₽.",
                deadline="2026-12-08",
                prize_rub=1_500_000,
                source_kinds=["codenrock"],
            ),
            _rec(
                "https://hacklist.ru/itevents/osenniy-avito-ml-cup-ranzhirovanie-lenty-rekomendaciy/",
                "Осенний Avito ML Cup: ранжирование ленты рекомендаций",
                "Призовой фонд 1,5 млн ₽.",
                prize_rub=1_500_000,
                source_kinds=["hacklist"],
            ),
            _rec(
                "https://hacklist.ru/itevents/osenniy-avito-ml-cup-ranzhirovanie-lenty-rekomendaciy",
                "Осенний Avito ML Cup: ранжирование ленты рекомендаций",
                "Призовой фонд 1,5 млн ₽. [Для школьников](https://hacklist",
                state="restricted",
                prize_rub=1_500_000,
                source_kinds=["keenable"],
            ),
            _rec(
                "https://xn--80aa3anexr8c.xn--p1acf/tpost/nvz0vr4gg1-avito-ml-cup-2026",
                "Avito ML Cup 2026",
                "Прими участие в Avito ML Cup 2026, призовой фонд 1,5 млн рублей.",
                published="2026-12-08",
                prize_rub=1_500_000,
                source_kinds=["keenable"],
                registration_links=["https://www.xn--80aa3anexr8c.xn--p1acf/"],
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        c = clusters[0]
        self.assertEqual(c["url"], "https://codenrock.com/contests/avitotech-ml-cup-2026")
        self.assertEqual(c["reconciled_state"], "review")  # Rescued from poisoned hacklist restricted!
        self.assertEqual(c["deadline"], "2026-12-08")
        self.assertEqual(c["independent_sources_count"], 3)
        self.assertEqual(sorted(c["source_families"]), ["codenrock.com", "hackathonsrus", "hacklist.ru"])
        self.assertEqual(c["credibility_score"], 85)

    def test_07_postcode_organizer_prize_and_slug_fusion(self):
        recs = [
            _rec(
                "https://hacklist.ru/itevents/postcode-challenge-2-0",
                "PostCode Challenge 2.0 — хакатон по ИИ от Почтатеха и Иннополиса",
                "Хакатон по ИИ от Почтатеха и Университета Иннополис. Призовой фонд 1,8 млн ₽.",
                prize_rub=1_800_000,
                source_kinds=["keenable"],
            ),
            _rec(
                "https://hacklist.ru/itevents/postcode-challenge-2-0/",
                "PostCode Challenge 2.0 — хакатон по ИИ от Почтатеха и Иннополиса",
                "Хакатон по ИИ от Почтатеха и Университета Иннополис. Призовой фонд 1,8 млн ₽.",
                prize_rub=1_800_000,
                source_kinds=["hacklist"],
            ),
            _rec(
                "https://news.google.com/rss/articles/CBMiPostCode?oc=5",
                "Университет Иннополис и Почтатех открыли регистрацию на хакатон по ИИ с призовым фондом 1,8 млн рублей - Content-Review.com",
                "Университет Иннополис и Почтатех открыли регистрацию на хакатон по ИИ с призовым фондом 1,8 млн рублей.",
                published="2026-11-15",
                prize_rub=1_800_000,
                source_kinds=["google_news"],
            ),
            _rec(
                "https://top-ai.spbstu.ru/news/3-komandy-politeha-prinyali-uchastie-v-finale-hakatona-postcode-challenge",
                "Кросс-отраслевой центр ИИ СПбПУ: 3 команды Политеха в финале",
                "Три команды СПбПУ приняли участие в финале хакатона по ИИ от Почтатеха и Иннополиса.",
                source_kinds=["keenable"],
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["independent_sources_count"], 3)

    def test_08_datsescape_telegram_hacklist_enrichment(self):
        recs = [
            _rec(
                "https://t.me/hackathons/960",
                "Геймтон DatsEscape от DatsTeam 11-12 декабря!",
                "Геймтон DatsEscape от DatsTeam. Призы PS5 Slim, Kindle.",
                deadline="2026-12-12",
                published="2026-12-03",
                source_kinds=["telegram"],
                registration_links=["https://gamethon.datsteam.dev/datsescape/"],
            ),
            _rec(
                "https://hacklist.ru/itevents/geymton-datsecape-ot-datsteam/",
                "Геймтон DatsEscape от DatsTeam",
                "Игра для программистов от DatsTeam.",
                source_kinds=["hacklist"],
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        c = clusters[0]
        self.assertEqual(c["title"], "Геймтон DatsEscape от DatsTeam")
        self.assertEqual(c["deadline"], "2026-12-12")
        self.assertEqual(c["independent_sources_count"], 2)
        self.assertIn("https://gamethon.datsteam.dev/datsescape", c["registration_links"])

    def test_09_cross_lingual_en_ru_slug_match(self):
        recs = [
            _rec(
                "https://all-conf.com/en/events/hakaton-ai-agentov-2026-11",
                "AI Agents Hackathon",
                "SkyNet AI Agents Hackathon in Saint Petersburg, 27-29 November 2026. Prize 200 000 RUB.",
                prize_rub=200_000,
            ),
            _rec(
                "https://spbit.ru/meetings/Khakaton-AI-agentov-335752",
                "Хакатон AI-агентов",
                "SkyNet проводит хакатон AI-агентов в Санкт-Петербурге 27-29 ноября 2026. Призовой фонд 200 000 ₽.",
                prize_rub=200_000,
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["independent_sources_count"], 2)

    def test_10_syndication_anti_inflation(self):
        recs = [
            _rec("https://ict-online.ru/news/iikuznitsa-1", "Хакатон «ИИкузница» от Softline", "Стартовал хакатон ИИкузница"),
            _rec("https://ict-nn.ru/news/iikuznitsa-2", "Хакатон «ИИкузница» от Softline", "Стартовал хакатон ИИкузница"),
            _rec("https://ict-sib.ru/news/iikuznitsa-3", "Хакатон «ИИкузница» от Softline", "Стартовал хакатон ИИкузница"),
            _rec("https://spbit.ru/news/iikuznitsa-4", "Хакатон «ИИкузница» от Softline", "Стартовал хакатон ИИкузница"),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["independent_sources_count"], 1)
        self.assertEqual(clusters[0]["source_families"], ["syndication:ict-media"])
        self.assertLess(clusters[0]["credibility_score"], 25)

    def test_11_tbank_multitrack_collapse(self):
        recs = [
            _rec("https://tbank.ru/solutioncup", "IT's T-Bank Solution Cup - соревнования для разработчиков", "T-Bank Solution Cup"),
            _rec("https://tbank.ru/solutioncup/backend", "IT's T-Bank Solution Cup Backend", "T-Bank Solution Cup трек Backend"),
            _rec("https://tbank.ru/solutioncup/sre", "IT's T-Bank Solution Cup SRE", "T-Bank Solution Cup трек SRE"),
            _rec("https://tbank.ru/solutioncup/system-analytics", "IT's T-Bank Solution Cup Analytics", "T-Bank Solution Cup трек Analytics"),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["url"], "https://tbank.ru/solutioncup")
        self.assertEqual(clusters[0]["independent_sources_count"], 1)
        self.assertEqual(len(clusters[0]["registration_links"]), 4)

    def test_12_edition_and_prize_vetoes(self):
        # Cyber Garden 19th vs 18th vs Hardware vs Drone
        cg = [
            _rec("https://sfedu.ru/news/79150", "19-й хакатон Cyber Garden в ЮФУ", "Открыта регистрация на 19-й Cyber Garden."),
            _rec("https://sfedu.ru/news/76528", "18-й хакатон Cyber Garden в ЮФУ", "Прошёл 18-й Cyber Garden."),
            _rec("https://sfedu.ru/news/78640", "2-й марафон Cyber Garden Hardware", "Аппаратный марафон Hardware Cyber Garden."),
            _rec("https://sfedu.ru/news/75464", "1-й марафон Cyber Garden Drone", "Соревнование дронов Drone Cyber Garden."),
        ]
        self.assertEqual(len(dedup.cluster_events(cg, TODAY)), 4)

        # LCT VI (50M) vs LCT VIII (40M)
        lct = [
            _rec("https://media.kpfu.ru/anonse/171879", "VI хакатон «Лидеры цифровой трансформации»", "Призовой фонд 50 млн ₽", prize_rub=50_000_000),
            _rec("https://networkly.app/event/5360", "Восьмой хакатон «Лидеры цифровой трансформации»", "Призовой фонд 40 млн ₽", prize_rub=40_000_000),
        ]
        self.assertEqual(len(dedup.cluster_events(lct, TODAY)), 2)

        # VK Education 1M vs 2.6M vs 500k
        vk = [
            _rec("https://education.vk.company/news/case1", "VK Education запускает кейс-чемпионат", "Фонд 1 млн ₽", prize_rub=1_000_000),
            _rec("https://education.vk.company/news/game2", "VK Education и Учи.ру геймджем", "Фонд 2,6 млн ₽", prize_rub=2_600_000),
        ]
        self.assertEqual(len(dedup.cluster_events(vk, TODAY)), 2)

    def test_13_syntactic_quote_and_boilerplate_defense(self):
        recs = [
            _rec("https://a.ru/1", "О хакатоне:", "Партнёр мероприятия — Фонд «Сколково» и ПАО «Газпром нефть»."),
            _rec("https://b.ru/2", "О хакатоне:", "При поддержке Фонд «Сколково» и ПАО «Газпром нефть»."),
            _rec("https://cs.msu.ru/printmail/74", "Send by email", "Смотрите также https://cs.msu.ru/news/4501"),
            _rec("https://cs.msu.ru/printmail/2514", "Send by email", "Смотрите также https://cs.msu.ru/news/4501"),
            _rec("https://cs.msu.ru/news/4501", "Хакатон ВМК МГУ по алгоритмам", "Регистрация на хакатон ВМК МГУ."),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        # None of these unrelated / container pages should merge together
        self.assertEqual(len(clusters), 5)

    def test_14_cohesion_prevents_single_linkage_collapse(self):
        # A (2025) shares title with B (no year); B shares title with C (2026) -> All-pairs year veto prevents A-B-C merge!
        recs = [
            _rec("https://a.ru/2025", "Федеральный хакатон «Алгоритм Будущего» 2025", "Открыта регистрация 2025."),
            _rec("https://b.ru/mid", "Федеральный хакатон «Алгоритм Будущего»", "Открыта регистрация команд."),
            _rec("https://c.ru/2026", "Федеральный хакатон «Алгоритм Будущего» 2026", "Открыта регистрация 2026."),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertGreaterEqual(len(clusters), 2)
        for c in clusters:
            urls = set(c["member_urls"])
            self.assertFalse({"https://a.ru/2025", "https://c.ru/2026"}.issubset(urls))

    def test_15_cross_state_zombie_reconciliation(self):
        # Review leak without deadline + closed sibling with passed deadline -> entire cluster closed!
        mgts = [
            _rec("https://t.me/hackathons/948", "МГТС кейс-чемпионат «Код города»", "Фонд 600 000 ₽", state="review", prize_rub=600_000, source_kinds=["telegram"]),
            _rec("https://hacklist.ru/itevents/mgts-kod-goroda", "Кейс-чемпионат МГТС «Код города»", "Регистрация до 15 ноября", state="closed", deadline="2026-11-15", prize_rub=600_000, source_kinds=["hacklist"]),
        ]
        cl_mgts = dedup.cluster_events(mgts, TODAY)
        self.assertEqual(len(cl_mgts), 1)
        self.assertEqual(cl_mgts[0]["reconciled_state"], "closed")

        # Webinar «Хакатоны 2027»: 2 review + 2 not_competition -> not_competition!
        web = [
            _rec("https://ict.moscow/event/khakatony-2027", "Хакатоны 2027: что меняется, когда код пишут ИИ-агенты", "Обсуждение трендов", state="review"),
            _rec("https://t.me/hackathons/963", "Хакатоны 2027: что меняется, когда код пишут ИИ-агенты", "Вебинар об ИИ-агентах", state="review"),
            _rec("https://hacklist.ru/itevents/khakatony-2027", "Хакатоны 2027: что меняется, когда код пишут ИИ-агенты", "Вебинар для организаторов", state="not_competition"),
            _rec("https://t.me/codenrock/1607", "Хакатоны 2027: что меняется, когда код пишут ИИ-агенты", "Вебинар для HR и организаторов", state="not_competition"),
        ]
        cl_web = dedup.cluster_events(web, TODAY)
        self.assertEqual(len(cl_web), 1)
        self.assertEqual(cl_web[0]["reconciled_state"], "not_competition")

    def test_16_conflict_ended_flag(self):
        recs = [
            _rec("https://sfedu.ru/news/78877", "Всероссийский ИИ-хакатон «Креативное поколение»", "Регистрация до 09.12.", state="review", deadline="2026-12-09", published=None),
            _rec("https://habr.com/ru/news/901", "ИИ-хакатон «Креативное поколение» завершился в Москве", "Финал состоялся 30 ноября, подведены итоги.", state="closed", published="2026-12-02"),
            _rec("https://comnews.ru/news/902", "Итоги ИИ-хакатона «Креативное поколение»", "Завершился второй сезон хакатона «Креативное поколение».", state="closed", published="2026-12-01"),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertTrue(clusters[0]["has_conflict_ended"])
        self.assertEqual(clusters[0]["reconciled_state"], "closed")

    def test_17_radar_merge_preserves_sources_and_purges_phantom_2027(self):
        old = {
            "https://cs.msu.ru/news/2637": _rec(
                "https://cs.msu.ru/news/2637",
                "Хакатон A!Hack Summer",
                "Примите участие в хакатоне Альфа-банка.",
                deadline="2027-07-28",
                published="2026-12-07",  # Keenable crawl date!
                source_kinds=["keenable"],
            )
        }
        state, _ = radar.merge(old, [], TODAY)
        rec = state["https://cs.msu.ru/news/2637"]
        self.assertIsNone(rec["deadline"])
        self.assertEqual(rec["state"], "closed")

        # Source union across runs
        old2 = {
            "https://example.org/h1": {
                **_rec("https://example.org/h1", "AI Hack", "Регистрация до 15 декабря 2026", deadline="2026-12-15", source_kinds=["hacklist"]),
                "fingerprint": "fp1",
            }
        }
        new_item = {
            **_rec("https://example.org/h1/", "AI Hack", "Регистрация до 15 декабря 2026", deadline="2026-12-15", source_kinds=["telegram"]),
            "fingerprint": "fp2",
        }
        new_item["url"] = radar.canonical(new_item["url"])
        state2, _ = radar.merge(old2, [new_item], TODAY)
        self.assertEqual(state2["https://example.org/h1"]["source_kinds"], ["hacklist", "telegram"])

    def test_18_dead_cluster_never_resurrected_by_stale_deadline(self):
        recs = [
            _rec(
                "https://mospravda.ru/2026/11/06/80733",
                "Более 400 цифровых решений создали студенты на хакатоне платформы «Макс»",
                "Победителями стали 15 команд. Они разделили призовой фонд 5 млн рублей.",
                state="old",
                deadline="2026-12-13",
                published="2026-11-06",
            ),
            _rec(
                "https://rapsinews.ru/digital_law_news/20261030/312334022.html",
                "Более 400 цифровых решений создали студенты на хакатоне платформы «Макс»",
                "Подведены итоги хакатона «Макс».",
                state="closed",
                published="2026-10-30",
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 1)
        self.assertNotEqual(clusters[0]["reconciled_state"], "review")
        self.assertIsNone(clusters[0]["deadline"])

    def test_19_cloudflare_interstitial_titles_never_false_merge_unrelated_events(self):
        recs = [
            _rec(
                "https://cloud9.devpost.com/",
                "Just a moment...",
                "Devpost Hackathon (open). Organizer: Cloud9. # cloud9.devpost.com ## Performing security verification This website uses a security service to protect against malicious bots.",
                source_kinds=["devpost_api"],
            ),
            _rec(
                "https://hackrise-26.devpost.com/",
                "Just a moment...",
                "Devpost Hackathon (open). Organizer: Mulearn MBCCET. # hackrise-26.devpost.com ## Performing security verification This website uses a security service to protect against malicious bots.",
                source_kinds=["devpost_api"],
            ),
            _rec(
                "https://constructed-2026.devpost.com/",
                "Just a moment...",
                "Devpost Hackathon (open). Organizer: ConstructED. # constructed-2026.devpost.com ## Performing security verification This website uses a security service to protect against malicious bots.",
                source_kinds=["devpost_api"],
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 3)

    def test_20_english_heading_words_never_false_merge_unrelated_hackathons(self):
        recs = [
            _rec(
                "https://shehacks.ca/",
                "|Connect With Us",
                "MLH Hackathon. London, Ontario, CA. Applications open for beginners.",
                deadline="2027-01-08",
                source_kinds=["mlh_microdata"],
            ),
            _rec(
                "https://internshala.com/competitions/ai-vibecoding-hackathon",
                "AI Vibecoding Hackathon 2027 - Win US$5,000",
                "Applications open. Eligibility: students and developers. Details and Credits provided.",
                deadline="2027-02-21",
                source_kinds=["keenable"],
            ),
        ]
        clusters = dedup.cluster_events(recs, TODAY)
        self.assertEqual(len(clusters), 2)


if __name__ == "__main__":
    unittest.main()
