"""Offline unit tests for $0 fail-closed multi-provider Search & Fetch cascade (R04 §8.2)."""
from __future__ import annotations

import datetime as dt
import json
import unittest
from decimal import Decimal
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import requests

import keenable_provider as keen
from providers.brave import BraveSearchProvider
from providers.crawl4ai import Crawl4AIRestProvider
from providers.exa import ExaContentsProvider, ExaSearchProvider, _ExaSharedState
from providers.firecrawl import FirecrawlScrapeProvider, _FirecrawlSharedState
from providers.jina import JinaAnonReaderProvider
from providers.quota import QuotaLedger, redact_secrets
from providers.router import FetchCascade, ProviderRegistry, fuse_search_hits_rrf
from providers.searxng import SearXNGSearchProvider
from providers.serper import SerperSearchProvider
from providers.tavily import TavilyExtractProvider, TavilySearchProvider, _TavilySharedState
from providers.types import FetchRequest, SearchHit, SearchQuery

TODAY = dt.date(2026, 12, 8)
TODAY_ISO = "2026-12-08"


def _mock_response(status_code: int, payload=None, text: str = "", headers: dict | None = None):
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.headers = headers or ({"Content-Type": "application/json"} if payload is not None else {"Content-Type": "text/plain"})
    if payload is not None:
        resp.json.return_value = payload
        resp.text = json.dumps(payload, ensure_ascii=False)
    else:
        resp.text = text
        resp.json.side_effect = ValueError("not json")
    return resp


def _session_factory_from_map(get_fn=None, post_fn=None):
    def factory():
        sess = MagicMock()
        sess.__enter__.return_value = sess
        sess.trust_env = True
        if get_fn is not None:
            sess.get.side_effect = get_fn
        if post_fn is not None:
            sess.post.side_effect = post_fn
        return sess
    return factory


class ProvidersTest(unittest.TestCase):
    def test_keenable_guard_invariants_and_fetch_batch_fixes(self):
        # Ziza reserve MUST remain immutable 20_000 and KEENABLE_DAILY_MAX can only lower cap.
        self.assertEqual(keen.FREE, 100_000)
        self.assertEqual(keen.TARGET, 80_000)
        self.assertEqual(keen.RESERVE, 20_000)
        self.assertEqual(keen.FETCH_BATCH_SIZE, 5)

        b = {
            "prices": [
                {"sku": sku, "unit_price": {"amount_decimal": p, "currency": "usd"}}
                for sku, p in [("search.pro", "0.004"), ("fetch", "0.004"), ("fetch.live", "0.004"), ("search.extra_result", "0")]
            ],
            "account": {"balance": {"available": {"amount_decimal": str(keen.UNIT * 100000), "currency": "usd"}}},
        }
        u = {"from": "2026-11-29", "to": "2026-12-08", "keys": [{"credits_total": 0, "daily": []}]}

        with patch.dict("os.environ", {"KEENABLE_DAILY_MAX": "999999"}):
            p = keen.plan(b, u, TODAY)
            self.assertLessEqual(p["daily_budget"], 4000)
            self.assertEqual(p["reserve"], 20_000)

        with patch.dict("os.environ", {"KEENABLE_DAILY_MAX": "500"}):
            p = keen.plan(b, u, TODAY)
            self.assertEqual(p["daily_budget"], 500)

        # Verify /fetch uses timeout=(5, 45), allow_redirects=False, trust_env=False, and counts len(billed).
        captured = {}

        def fake_post(url, **kwargs):
            captured["url"] = url
            captured["kwargs"] = kwargs
            return _mock_response(
                200,
                {
                    "results": [
                        {"url": "https://a.ru/1", "content": "text1", "usage": {"paid": False, "credits": 1, "credits_remaining": 50000}},
                        {"url": "https://a.ru/2", "content": "", "error": "timeout"},
                    ]
                },
            )

        with patch("keenable_provider.requests.Session", side_effect=_session_factory_from_map(post_fn=fake_post)):
            client = keen.Client("mock-keen-key", 10)
            client.fetch(["https://a.ru/1", "https://a.ru/2"])
            self.assertEqual(captured["kwargs"]["timeout"], (5, 45))
            self.assertFalse(captured["kwargs"]["allow_redirects"])
            self.assertEqual(client.attempted, 2)
            # Only 1 page actually had billed content/usage (fixes df3a7bf overcounting!)
            self.assertEqual(client.successful, 1)
            self.assertEqual(client.credits, 1)

    def test_tavily_and_firecrawl_fail_closed_on_paid_plan_and_usage_error(self):
        # Tavily paid plan (total_limit=4000 > 1000) MUST be blocked with 0 search calls.
        search_called = {"n": 0}

        def tav_get(url, **kw):
            return _mock_response(200, {"account": {"total_limit": 4000, "total_usage": 10}})

        def tav_post(url, **kw):
            search_called["n"] += 1
            return _mock_response(200, {"results": []})

        shared = _TavilySharedState(api_key="tvly-secret-test-key", session_factory=_session_factory_from_map(tav_get, tav_post))
        prov = TavilySearchProvider(shared=shared)
        snap = prov.preflight("daily", TODAY_ISO)
        self.assertEqual(snap.status, "blocked")
        self.assertEqual(snap.reason, "non_free_plan_detected")
        self.assertEqual(prov.search(SearchQuery(text="хакатон")), [])
        self.assertEqual(search_called["n"], 0)

        # Tavily HTTP 500 on /usage -> blocked fail-closed.
        shared_err = _TavilySharedState(api_key="tvly-secret-test-key", session_factory=_session_factory_from_map(lambda u, **kw: _mock_response(500)))
        self.assertEqual(shared_err.preflight("daily", TODAY_ISO).status, "blocked")

        # Tavily /extract checks failed_results[] and skips failed URLs.
        def tav_ok_get(url, **kw):
            return _mock_response(200, {"account": {"total_limit": 1000, "total_usage": 100}})

        def tav_extract_post(url, **kw):
            return _mock_response(
                200,
                {
                    "results": [{"url": "https://ok.ru/h", "raw_content": "Хакатон по ИИ с призовым фондом 1 000 000 рублей. " * 10}],
                    "failed_results": [{"url": "https://fail.ru/h", "error": "timeout"}],
                },
            )

        shared_ok = _TavilySharedState(api_key="tvly-ok-key", session_factory=_session_factory_from_map(tav_ok_get, tav_extract_post))
        ext = TavilyExtractProvider(shared=shared_ok)
        self.assertEqual(ext.preflight("daily", TODAY_ISO).status, "ready")
        docs = ext.fetch_batch([FetchRequest(url="https://ok.ru/h"), FetchRequest(url="https://fail.ru/h")])
        self.assertEqual(docs[0].status, "ok")
        self.assertEqual(docs[1].status, "empty")

        # Firecrawl paid plan (planCredits=5000 > 1000) MUST be blocked fail-closed.
        fc_shared = _FirecrawlSharedState(
            api_key="fc-secret-key",
            session_factory=_session_factory_from_map(lambda u, **kw: _mock_response(200, {"data": {"planCredits": 5000, "remainingCredits": 4900}})),
        )
        fc = FirecrawlScrapeProvider(shared=fc_shared)
        fc_snap = fc.preflight("daily", TODAY_ISO)
        self.assertEqual(fc_snap.status, "blocked")
        self.assertEqual(fc_snap.reason, "non_free_plan_detected")

    def test_exa_and_serper_ledger_fail_closed_and_pessimistic_debit(self):
        with TemporaryDirectory() as tmp:
            qpath = Path(tmp) / "quota_state.json"
            # Corrupt ledger MUST block Exa & Serper without making any network calls and without overwriting file!
            qpath.write_text("{corrupt json", encoding="utf-8")
            ledger = QuotaLedger(qpath)
            self.assertTrue(ledger.is_corrupt)

            exa_shared = _ExaSharedState(ledger=ledger, api_key="exa-secret-123")
            exa_snap = ExaSearchProvider(shared=exa_shared).preflight("daily", TODAY_ISO)
            self.assertEqual(exa_snap.status, "blocked")
            self.assertIn("quota_ledger_corrupt", exa_snap.reason or "")

            serp = SerperSearchProvider(ledger=ledger, api_key="serp-secret-123", allow_onetime=True)
            serp_snap = serp.preflight("daily", TODAY_ISO)
            self.assertEqual(serp_snap.status, "blocked")
            self.assertEqual(qpath.read_text(encoding="utf-8"), "{corrupt json")

        # Clean ledger: test Serper opt-in lock, num<=10 cap, pessimistic timeout debit, and 2400 lifetime cap.
        with TemporaryDirectory() as tmp:
            qpath = Path(tmp) / "quota_state.json"
            ledger = QuotaLedger(qpath)
            # Default allow_onetime=False -> disabled.
            serp_off = SerperSearchProvider(ledger=ledger, api_key="serp-key", allow_onetime=False)
            self.assertEqual(serp_off.preflight("daily", TODAY_ISO).status, "disabled")

            # Timeout still debits attempted pessimistically!
            def timeout_post(url, **kw):
                self.assertLessEqual(kw["json"]["num"], 10)
                raise requests.Timeout("timed out")

            serp_on = SerperSearchProvider(
                ledger=ledger,
                api_key="serp-key",
                allow_onetime=True,
                session_factory=_session_factory_from_map(post_fn=timeout_post),
            )
            self.assertEqual(serp_on.preflight("daily", TODAY_ISO).status, "ready")
            self.assertEqual(serp_on.search(SearchQuery(text="хакатон", max_results=20)), [])
            att, conf = ledger.get_usage("serper", "lifetime")
            self.assertEqual(att, Decimal("1"))
            self.assertEqual(conf, Decimal("0"))

            # At lifetime cap 2400 -> budget_exhausted.
            ledger.record("serper", "lifetime", "credits", Decimal("2400"), attempted_delta=Decimal("2399"))
            ledger.save()
            serp_cap = SerperSearchProvider(ledger=QuotaLedger(qpath), api_key="serp-key", allow_onetime=True)
            self.assertEqual(serp_cap.preflight("daily", TODAY_ISO).status, "budget_exhausted")

    def test_brave_card_backed_double_lock_and_header(self):
        with TemporaryDirectory() as tmp:
            qpath = Path(tmp) / "quota_state.json"
            ledger = QuotaLedger(qpath)

            # Without explicit card-backed opt-in -> MUST stay disabled even with key!
            br_locked = BraveSearchProvider(ledger=ledger, api_key="brave-secret", allow_card_backed=False)
            snap = br_locked.preflight("daily", TODAY_ISO)
            self.assertEqual(snap.status, "disabled")
            self.assertEqual(snap.reason, "card_backed_opt_in_required")

            # With opt-in=True -> verify X-Subscription-Token header (NOT Bearer).
            seen_headers = {}

            def brave_get(url, **kw):
                seen_headers.update(kw["headers"])
                return _mock_response(200, {"web": {"results": [{"url": "https://misis.ru/hack", "title": "Хакатон МИСИС", "description": "Регистрация открыта"}]}})

            br_open = BraveSearchProvider(
                ledger=ledger,
                api_key="brave-secret-token",
                allow_card_backed=True,
                session_factory=_session_factory_from_map(get_fn=brave_get),
            )
            self.assertEqual(br_open.preflight("daily", TODAY_ISO).status, "ready")
            hits = br_open.search(SearchQuery(text="хакатон"))
            self.assertEqual(len(hits), 1)
            self.assertEqual(seen_headers.get("X-Subscription-Token"), "brave-secret-token")
            self.assertNotIn("Authorization", seen_headers)

            # At 900 monthly requests -> budget_exhausted.
            ledger.record("brave", "2026-12", "requests", Decimal("900"), attempted_delta=Decimal("899"))
            ledger.save()
            br_cap = BraveSearchProvider(ledger=QuotaLedger(qpath), api_key="brave-secret-token", allow_card_backed=True)
            self.assertEqual(br_cap.preflight("daily", TODAY_ISO).status, "budget_exhausted")

    def test_jina_soft_block_advances_cascade_and_captcha_stops_cascade(self):
        # Case 1: r.jina.ai returns HTTP 200 with title="403 Forbidden" and 12 chars (exact leader-id.ru case from R04!).
        # Cascade MUST detect soft_blocked (retryable=True) and advance to Tier-3 TavilyExtract.
        jina_soft = JinaAnonReaderProvider(
            enabled=True,
            min_interval_sec=0.0,
            session_factory=_session_factory_from_map(
                get_fn=lambda u, **kw: _mock_response(200, {"data": {"url": "https://leader-id.ru/", "title": "403 Forbidden", "content": "Access Denied"}})
            ),
        )
        jina_soft.preflight("daily", TODAY_ISO)

        tav_shared = _TavilySharedState(
            api_key="tvly-test",
            session_factory=_session_factory_from_map(
                get_fn=lambda u, **kw: _mock_response(200, {"account": {"total_limit": 1000, "total_usage": 0}}),
                post_fn=lambda u, **kw: _mock_response(
                    200,
                    {"results": [{"url": "https://leader-id.ru/events/1", "raw_content": "Хакатон Leader-ID 2026. Открыта регистрация команд студентов до 25 декабря 2026. Призовой фонд 500 000 рублей. " * 3}]},
                ),
            ),
        )
        tav_ext = TavilyExtractProvider(shared=tav_shared)
        tav_ext.preflight("daily", TODAY_ISO)

        cascade = FetchCascade([jina_soft, tav_ext])
        doc = cascade.fetch_fallback(FetchRequest(url="https://leader-id.ru/events/1"))
        self.assertEqual(doc.status, "ok")
        self.assertEqual(doc.provider, "tavily_extract")

        # Case 2: Interactive SmartCaptcha -> MUST return captcha_blocked (retryable=False) and NEVER call next Tier!
        next_tier_called = {"n": 0}
        jina_cap = JinaAnonReaderProvider(
            enabled=True,
            min_interval_sec=0.0,
            session_factory=_session_factory_from_map(
                get_fn=lambda u, **kw: _mock_response(200, {"data": {"url": "https://cap.ru/h", "title": "SmartCaptcha", "content": "Подтвердите, что вы не робот"}})
            ),
        )
        jina_cap.preflight("daily", TODAY_ISO)

        class SpyFetchProvider:
            name = "spy_next_tier"
            billing_class = jina_cap.billing_class
            tier = 3
            supports_batch = False
            def preflight(self, mode, utc_today): ...
            def fetch_one(self, req):
                next_tier_called["n"] += 1
                raise AssertionError("Cascade must NOT call next tier after captcha_blocked!")
            def fetch_batch(self, reqs): return []
            def report(self): ...

        cascade2 = FetchCascade([jina_cap, SpyFetchProvider()])
        doc2 = cascade2.fetch_fallback(FetchRequest(url="https://cap.ru/h"))
        self.assertEqual(doc2.status, "captcha_blocked")
        self.assertFalse(doc2.retryable)
        self.assertEqual(next_tier_called["n"], 0)

    def test_rrf_fusion_secret_hygiene_and_searxng_ssrf_policy(self):
        hits = [
            SearchHit(url="https://misis.ru/hack-a?utm_source=k", title="Хакатон AI МИСИС 2026", snippet="Регистрация до 20 декабря 2026, приз 500 000 ₽", provider="keenable", rank=2, published="2026-12-07"),
            SearchHit(url="https://misis.ru/hack-a", title="Хакатон AI МИСИС 2026", snippet="Регистрация до 20 декабря 2026, призовой фонд 500 000 ₽ для студентов", provider="tavily", rank=1, published="2026-12-07"),
            SearchHit(url="https://only-one.ru/hack-b", title="Хакатон ML 2026", snippet="Регистрация команд до 18 декабря 2026", provider="keenable", rank=1, published="2026-12-07"),
        ]
        fused = fuse_search_hits_rrf(hits, lambda u: u.split("?")[0], TODAY)
        self.assertEqual(len(fused), 2)
        # Candidate confirmed by BOTH keenable + tavily MUST outrank single-provider rank-1 hit!
        self.assertEqual(fused[0]["url"], "https://misis.ru/hack-a")
        self.assertEqual(fused[0]["providers"], ["keenable", "tavily"])

        # Secret hygiene redaction test.
        secret_val = "sk_super_secret_token_987654"
        self.assertNotIn(secret_val, redact_secrets(f"Request failed with key={secret_val}", [secret_val]))

        # SearXNG SSRF policy: loopback allowed ONLY for SEARXNG_BASE_URL, public host blocked by default, private hit URLs rejected.
        sx_pub = SearXNGSearchProvider(base_url="https://searx.example.org")
        self.assertEqual(sx_pub.preflight("daily", TODAY_ISO).status, "blocked")

        sx_local = SearXNGSearchProvider(
            base_url="http://127.0.0.1:8080",
            session_factory=_session_factory_from_map(
                get_fn=lambda u, **kw: _mock_response(
                    200,
                    {
                        "results": [
                            {"url": "http://127.0.0.1:9000/internal", "title": "Secret", "content": "Хакатон"},
                            {"url": "https://itmo.ru/hack-2026", "title": "Хакатон ИТМО", "content": "Регистрация открыта"},
                        ]
                    },
                )
            ),
        )
        self.assertEqual(sx_local.preflight("daily", TODAY_ISO).status, "ready")
        sx_hits = sx_local.search(SearchQuery(text="хакатон"))
        self.assertEqual(len(sx_hits), 1)
        self.assertEqual(sx_hits[0].url, "https://itmo.ru/hack-2026")

        # Crawl4AI REST adapter smoke check.
        c4 = Crawl4AIRestProvider(
            base_url="http://127.0.0.1:11235",
            session_factory=_session_factory_from_map(
                post_fn=lambda u, **kw: _mock_response(
                    200,
                    {"results": [{"url": "https://t1.ru/hack", "success": True, "status_code": 200, "markdown": {"raw_markdown": "Хакатон T1 2026. Открыта регистрация до 25 декабря 2026, призовой фонд 1 000 000 рублей. " * 3}}]},
                )
            ),
        )
        self.assertEqual(c4.preflight("daily", TODAY_ISO).status, "ready")
        c4_doc = c4.fetch_one(FetchRequest(url="https://t1.ru/hack"))
        self.assertEqual(c4_doc.status, "ok")

    def test_quality_gate_rejects_cloudflare_performing_security_verification(self):
        from providers.quality import validate_fetched_document
        from providers.types import FetchDocument

        doc = FetchDocument(
            url="https://hackrise-26.devpost.com/",
            final_url="https://hackrise-26.devpost.com/",
            provider="jina_anon",
            status="ok",
            title="Just a moment...",
            content="# hackrise-26.devpost.com\n## Performing security verification\nThis website uses a security service to protect against malicious bots. " * 20,
        )
        out = validate_fetched_document(doc)
        self.assertEqual(out.status, "soft_blocked")
        self.assertTrue(out.retryable)


if __name__ == "__main__":
    unittest.main()
