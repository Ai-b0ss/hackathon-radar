import datetime as dt
import unittest
from unittest.mock import patch
import keenable_provider as k

def fixture(used,today_spent=0,balance=None):
    b={"prices":[{"sku":sku,"unit_price":{"amount_decimal":p,"currency":"usd"}} for sku,p in
                 [("search.pro","0.004"),("fetch","0.004"),("fetch.live","0.004"),("search.extra_result","0")]],
       "account":{"balance":{"available":{"amount_decimal":str(k.UNIT*(100000-used if balance is None else balance)),"currency":"usd"}}}}
    u={"from":"2026-11-29","to":"2026-12-08","keys":[{"credits_total":used,"daily":[{"date":"2026-12-08","credits":{"search":today_spent}}]}]}
    return b,u
class BudgetTest(unittest.TestCase):
    today=dt.date(2026,12,8)
    def test_period(self):
        self.assertEqual(k.period(self.today),(dt.date(2026,11,29),dt.date(2026,12,29)))
        self.assertEqual(k.period(dt.date(2027,2,28)),(dt.date(2027,2,28),dt.date(2027,3,29)))
    def test_daily_budget(self):
        b,u=fixture(34)
        p=k.plan(b,u,self.today)
        self.assertEqual(p["daily_budget"],3808)
        self.assertEqual(p["reserve"],20000)
    def test_smoke(self):
        b,u=fixture(34)
        self.assertEqual(k.plan(b,u,self.today,"smoke")["daily_budget"],12)
    def test_already_spent_today(self):
        b,u=fixture(4200,4000)
        self.assertEqual(k.plan(b,u,self.today)["daily_budget"],0)
    def test_reserve(self):
        b,u=fixture(79950)
        self.assertEqual(k.plan(b,u,self.today)["daily_budget"],0)
    def test_prepaid_or_inconsistent(self):
        b,u=fixture(34,balance=110000)
        with self.assertRaises(ValueError):k.plan(b,u,self.today)
    def test_unexpected_price(self):
        b,u=fixture(34)
        b["prices"][0]["unit_price"]["amount_decimal"]="0.01"
        with self.assertRaises(ValueError):k.plan(b,u,self.today)
    def test_missing_key(self):
        with patch.dict("os.environ",{"KEENABLE_API_KEY":""}):
            self.assertEqual(k.collect({"domains":[]},self.today,"daily",lambda x:x)[1]["status"],"disabled")
    def test_jobs(self):
        j=k.jobs({"domains":["misis.ru"]},self.today)
        self.assertTrue(any(x.get("site")=="misis.ru" for x in j))
        self.assertTrue(any("published_after" not in x for x in j))
    def test_no_overrun(self):
        c=k.Client("dummy",1)
        self.assertIsNone(c.request("/fetch",{"urls":["https://a.com","https://b.com"]},2))
        self.assertEqual(c.attempted,0)
    def test_url_filter(self):
        self.assertFalse(k.public_url("http://127.0.0.1/"))
        self.assertFalse(k.public_url("https://user:pass@example.com/"))
        self.assertTrue(k.public_url("https://misis.ru/"))
    def test_junk_url_and_stale_year(self):
        self.assertTrue(k.junk_url("https://t.me/s/iteventsru?after=2360"))
        self.assertTrue(k.junk_url("https://t.me/s/iteventspb"))
        self.assertFalse(k.junk_url("https://t.me/s/iteventsru/2360"))
        self.assertFalse(k.junk_url("https://t.me/hackathons/123"))
        self.assertTrue(k.junk_url("https://t1.ru/media/foto-video/data-fusion-contest-2024"))
        self.assertTrue(k.junk_url("https://hacklist.ru/events/tags/ii-agenty"))
        self.assertFalse(k.junk_url("https://toipkro.ru/content/editor/POLOZHENIE-HAKATON-cifr-most-2026.pdf"))
        self.assertTrue(k.stale_year("VTB API hackathon 2023", self.today))
        self.assertFalse(k.stale_year("Хакатон 2026", self.today))

    def test_open_web_and_upcoming_year_discovery(self):
        dec_today = dt.date(2026, 12, 20)
        self.assertEqual(k.target_years(dec_today), (2026, 2027))
        self.assertEqual(k.target_years(dt.date(2026, 5, 1)), (2026,))
        j = k.jobs({"domains": ["misis.ru"]}, dec_today)
        # First jobs must be undated open-web queries (no site, no published_after)
        self.assertNotIn("site", j[0])
        self.assertNotIn("published_after", j[0])
        self.assertTrue(any("2027" in x["query"] and "site" not in x and "published_after" not in x for x in j[:20]))
        # Topic/signal & evergreen future-year guard for multi-season landings
        sample = "Вайбатон — ИИ-хакатон для бизнеса. Ближайший Вайбатон — февраль 2027. Заявка на участие"
        self.assertTrue(bool(k.TOPIC.search(sample)))
        self.assertTrue(bool(k.SIGNAL.search(sample)))
        self.assertTrue(k.has_future_year(sample, dec_today))
        self.assertFalse(k.has_future_year("Хакатон прошёл в апреле 2026", dec_today))
