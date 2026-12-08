"""Comprehensive offline unit tests for W01 anti-WAF fetch stack and registration verifier."""
from __future__ import annotations

import datetime as dt
import http.server
import os
import threading
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

import radar
import registration_verifier as rv
from providers.jina import JinaAnonReaderProvider
from providers.router import FetchCascade, ProviderRegistry
from providers.types import BillingClass, FetchDocument, FetchRequest
from providers.waf_fetch import (
    HAS_CURL_CFFI,
    BrowserWafFetchProvider,
    CurlCffiFetchProvider,
    WafFetchResult,
    classify_waf_response,
    detect_waf_vendor,
    fetch_with_browser,
    fetch_with_curl_cffi,
    get_ru_ca_bundle_path,
    normalize_redirect_location,
    redact_url,
    resolve_browser_waf_config,
    validate_public_url,
)

TODAY = dt.date(2026, 12, 8)
TODAY_ISO = "2026-12-08"


def _fake_cffi_response(
    status_code: int = 200,
    content: bytes = b"",
    headers: dict[str, str] | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.content = content
    resp.headers = headers if headers is not None else {"Content-Type": "text/html; charset=utf-8"}
    return resp


def _cffi_session_factory_from_seq(responses: list[MagicMock], captured: list[dict] | None = None):
    idx = {"i": 0}

    def factory(impersonate: str = "chrome136"):
        sess = MagicMock()
        sess.__enter__.return_value = sess

        def fake_get(url, **kwargs):
            if captured is not None:
                captured.append({"url": url, "impersonate": impersonate, **kwargs})
            cur_i = min(idx["i"], len(responses) - 1)
            idx["i"] += 1
            val = responses[cur_i]
            if isinstance(val, Exception):
                raise val
            return val

        sess.get.side_effect = fake_get
        return sess

    return factory


class WafFetchModuleTests(unittest.TestCase):
    def test_waf_vendor_detection_and_strict_captcha_fail_closed(self):
        self.assertEqual(detect_waf_vendor({"Server": "ddos-guard"}), "DDoS-Guard")
        self.assertEqual(detect_waf_vendor({"Set-Cookie": "__ddg1_=abc; Path=/"}), "DDoS-Guard")
        self.assertEqual(detect_waf_vendor({"Server": "QRATOR"}), "Qrator")
        self.assertEqual(detect_waf_vendor({"CF-Ray": "8f12345678-FRA"}), "Cloudflare")
        self.assertEqual(detect_waf_vendor({"Set-Cookie": "abt_data=xyz"}), "Ozon-Antibot")
        self.assertEqual(detect_waf_vendor({"Set-Cookie": "TS01abcd=1"}), "F5-BIG-IP")
        self.assertEqual(
            detect_waf_vendor({}, body_head="<title>SmartCaptcha</title><div>Подтвердите, что вы не робот</div>"),
            "Yandex-SmartCaptcha",
        )

        # Interactive CAPTCHA / anti-bot challenge gates MUST ALWAYS fail-closed (retryable=False).
        captcha_samples = [
            (200, {}, b"<title>SmartCaptcha</title><p>\xd0\x9f\xd0\xbe\xd0\xb4\xd1\x82\xd0\xb2\xd0\xb5\xd1\x80\xd0\xb4\xd0\xb8\xd1\x82\xd0\xb5, \xd1\x87\xd1\x82\xd0\xbe \xd0\xb2\xd1\x8b \xd0\xbd\xd0\xb5 \xd1\x80\xd0\xbe\xd0\xb1\xd0\xbe\xd1\x82</p>"),
            (403, {"Server": "cloudflare", "CF-Ray": "abc"}, b"<title>Attention Required! | Cloudflare</title><div>Sorry, you have been blocked</div>"),
            (403, {"Set-Cookie": "abt_data=123"}, (b"<title>Antibot Challenge Page</title>" + b"x" * 5000)),
            (200, {}, b'<div class="cf-turnstile"></div><p>Verify you are human</p>'),
        ]
        for code, hdrs, body in captcha_samples:
            cls = classify_waf_response(body, headers=hdrs, status_code=code)
            self.assertEqual(cls["status"], "captcha_blocked", f"Expected captcha_blocked for code={code}, hdrs={hdrs}")
            self.assertFalse(cls["retryable"])
            self.assertEqual(cls["error_class"], "waf_captcha_gate")

        # Empty SPA shell -> soft_blocked (retryable=True so browser/Jina can hydrate).
        spa_cls = classify_waf_response(
            b'<html><head><title>App</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>',
            status_code=200,
        )
        self.assertEqual(spa_cls["status"], "soft_blocked")
        self.assertEqual(spa_cls["error_class"], "soft_block_spa_shell")
        self.assertTrue(spa_cls["retryable"])

        # Definite HTTP 404 / 410 -> non-retryable http_error.
        for dead_code in (404, 410):
            dcls = classify_waf_response(b"<html><body>Not found</body></html>", status_code=dead_code)
            self.assertEqual(dcls["status"], "http_error")
            self.assertEqual(dcls["error_class"], f"http_{dead_code}")
            self.assertFalse(dcls["retryable"])

    def test_ssrf_idn_redirect_redaction_and_ru_ca_bundle(self):
        # SSRF blocks private/loopback/scheme/credentials
        for bad in (
            "http://127.0.0.1/admin",
            "http://localhost:8080/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/secret",
            "file:///etc/passwd",
            "https://user:pass@example.com/x",
            "https://example.com:8443/x",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                validate_public_url(bad, resolve_dns=False)

        # FakeIP (198.18.0.0/15) allowed ONLY when allow_tun_fakeip=True
        with self.assertRaises(ValueError):
            validate_public_url("https://198.18.0.5/test", allow_tun_fakeip=False, resolve_dns=False)
        self.assertEqual(validate_public_url("https://198.18.0.5/test", allow_tun_fakeip=True, resolve_dns=False), "198.18.0.5")

        # IDN Latin-1-mangled UTF-8 Location header (hackrus.ru -> www.хакатоны.рус)
        raw_utf8_as_latin1 = "https://www.хакатоны.рус/tpost/123".encode("utf-8").decode("latin-1")
        normed = normalize_redirect_location("https://hackrus.ru/1405", raw_utf8_as_latin1)
        self.assertEqual(normed, "https://www.xn--80aa3anexr8c.xn--p1acf/tpost/123")

        # Secret redaction
        redacted = redact_url("https://user:superpass@api.example.com/v1?api_key=sk_12345&id=7")
        self.assertNotIn("superpass", redacted)
        self.assertNotIn("sk_12345", redacted)
        self.assertIn("id=7", redacted)

        # Combined RU CA + GlobalSign PEM bundle built cleanly when certifi is present
        bundle = get_ru_ca_bundle_path()
        self.assertIsNotNone(bundle)
        assert bundle is not None
        pem_text = Path(bundle).read_text(encoding="utf-8", errors="ignore")
        self.assertIn("BEGIN CERTIFICATE", pem_text)
        self.assertIn("russian_trusted_root_ca.pem", pem_text)
        self.assertIn("globalsign_intermediates.pem", pem_text)

    def test_curl_cffi_redirects_meta_refresh_ozon_loop_pdf_and_graceful_degradation(self):
        # 1. Manual redirect + Referer stripped + meta-refresh + valid HTML extraction
        captured: list[dict] = []
        seq = [
            _fake_cffi_response(301, b"", {"Location": "https://www.example.org/step2", "Server": "QRATOR"}),
            _fake_cffi_response(
                200,
                b'<html><head><meta http-equiv="refresh" content="0;url=/final-hack"></head><body></body></html>',
                {"Content-Type": "text/html"},
            ),
            _fake_cffi_response(
                200,
                (
                    "<html><head><title>AI Hackathon 2026</title></head><body><main>"
                    "<h1>AI Hackathon 2026</h1><p>Открыта регистрация до 20 декабря 2026 года. "
                    "Призовой фонд 1 000 000 рублей для студенческих команд.</p></main></body></html>"
                ).encode("utf-8"),
                {"Content-Type": "text/html; charset=utf-8", "Server": "QRATOR"},
            ),
        ]
        res = fetch_with_curl_cffi(
            "https://example.org/start",
            session_factory=_cffi_session_factory_from_seq(seq, captured),
            resolve_dns=False,
        )
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.final_url, "https://www.example.org/final-hack")
        self.assertEqual(len(res.redirect_chain), 3)
        self.assertEqual(res.waf_vendor, "Qrator")
        self.assertIn("AI Hackathon 2026", res.title)
        # Referer must never be sent across redirect hops (spbstu.ru fix!)
        for call in captured:
            self.assertNotIn("Referer", call["headers"])
            self.assertFalse(call["allow_redirects"])
            self.assertTrue(bool(call["verify"]))

        # 2. Ozon ?__rr=1 redirect loop -> immediately fail-closed captcha_blocked!
        ozon_seq = [
            _fake_cffi_response(307, b"", {"Location": "https://ozon.tech/?__rr=1"}),
            _fake_cffi_response(307, b"", {"Location": "https://ozon.tech/?__rr=1&abt_att=1"}),
        ]
        oz_res = fetch_with_curl_cffi(
            "https://ozon.tech/",
            session_factory=_cffi_session_factory_from_seq(ozon_seq),
            resolve_dns=False,
        )
        self.assertEqual(oz_res.status, "captcha_blocked")
        self.assertFalse(oz_res.retryable)
        self.assertEqual(oz_res.waf_vendor, "Ozon-Antibot")

        # 3. Binary PDF rejected as non-retryable unsupported_content_type
        pdf_res = fetch_with_curl_cffi(
            "https://example.org/rules.pdf",
            session_factory=_cffi_session_factory_from_seq([
                _fake_cffi_response(200, b"%PDF-1.7...", {"Content-Type": "application/pdf"})
            ]),
            resolve_dns=False,
        )
        self.assertEqual(pdf_res.status, "http_error")
        self.assertEqual(pdf_res.error_class, "unsupported_content_type")
        self.assertFalse(pdf_res.retryable)

        # 4. Graceful degradation when curl_cffi is NOT installed
        with patch("providers.waf_fetch.HAS_CURL_CFFI", False):
            prov = CurlCffiFetchProvider()
            snap = prov.preflight("daily", TODAY_ISO)
            self.assertEqual(snap.status, "disabled")
            self.assertEqual(snap.reason, "curl_cffi_not_installed")
            doc = prov.fetch_one(FetchRequest(url="https://example.org/hack"))
            self.assertEqual(doc.status, "budget_exhausted")
            self.assertTrue(doc.retryable)

    def test_curl_cffi_real_local_http_server_redirect_offline(self):
        if not HAS_CURL_CFFI:
            self.skipTest("curl_cffi not installed")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/short":
                    self.send_response(302)
                    self.send_header("Location", "/event")
                    self.end_headers()
                else:
                    body = (
                        "<html><head><title>Local WAF Test Hack</title></head>"
                        "<body><main><h1>Local WAF Test Hack</h1>"
                        "<p>Регистрация открыта до 25 декабря 2026. Призовой фонд 500 000 ₽.</p>"
                        "<form action='/submit'><input name='fio'><input name='email' type='email'>"
                        "<button type='submit'>Подать заявку</button></form></main></body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Server", "ddos-guard")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            res = fetch_with_curl_cffi(
                f"http://127.0.0.1:{port}/short",
                allow_local_test=True,
                resolve_dns=False,
                timeout=8.0,
            )
            self.assertEqual(res.status, "ok")
            self.assertEqual(res.http_status, 200)
            self.assertEqual(res.waf_vendor, "DDoS-Guard")
            self.assertTrue(res.final_url.endswith("/event"))
            self.assertEqual(len(res.redirect_chain), 2)
            self.assertIn("Local WAF Test Hack", res.title)
        finally:
            server.shutdown()
            server.server_close()

    def test_browser_waf_config_ci_fallback_and_provider(self):
        # Explicit disable via env
        with patch.dict("os.environ", {"ENABLE_BROWSER_WAF_FALLBACK": "0"}, clear=False):
            en, _, reason = resolve_browser_waf_config()
            self.assertFalse(en)
            self.assertEqual(reason, "disabled_by_env")

        # CI auto-disabled cleanly when ENABLE_BROWSER_WAF_FALLBACK is unset/auto
        with patch.dict("os.environ", {"CI": "true", "ENABLE_BROWSER_WAF_FALLBACK": "auto"}, clear=False):
            en, _, reason = resolve_browser_waf_config()
            self.assertFalse(en)
            self.assertIn("ci_auto_disabled", reason or "")

        # Explicit enable without installed backends -> graceful disabled reason
        with (
            patch.dict("os.environ", {"ENABLE_BROWSER_WAF_FALLBACK": "1"}, clear=False),
            patch(
                "providers.waf_fetch.detect_browser_backends",
                return_value={"patchright": False, "playwright": False, "playwright_stealth": False, "crawl4ai": False},
            ),
        ):
            en, backend, reason = resolve_browser_waf_config()
            self.assertFalse(en)
            self.assertIsNone(backend)
            self.assertEqual(reason, "browser_backend_not_installed")

        # Provider with mocked browser runner renders SPA cleanly and halts on CAPTCHA
        def fake_runner(url: str, timeout_ms: int = 15000) -> WafFetchResult:
            if "captcha" in url:
                return WafFetchResult(
                    url=url,
                    final_url=url,
                    provider="browser_waf_patchright",
                    tier_used="tier2_5_browser_waf",
                    status="captcha_blocked",
                    http_status=403,
                    waf_vendor="Yandex-SmartCaptcha",
                    error_class="waf_captcha_gate",
                    error="captcha_gate_detected",
                    retryable=False,
                )
            html = (
                "<html><head><title>Rendered SPA Hack</title></head><body><main>"
                "<h1>Rendered SPA Hack</h1><p>Регистрация открыта до 22 декабря 2026 года, призовой фонд 700 000 ₽. "
                "Онлайн-хакатон по ИИ для студентов и разработчиков.</p></main></body></html>"
            ).encode("utf-8")
            return WafFetchResult(
                url=url,
                final_url=url,
                provider="browser_waf_patchright",
                tier_used="tier2_5_browser_waf",
                status="ok",
                http_status=200,
                raw_html=html,
                title="Rendered SPA Hack",
                text="Rendered SPA Hack. Регистрация открыта до 22 декабря 2026 года, призовой фонд 700 000 ₽. " * 3,
                retryable=False,
            )

        br_prov = BrowserWafFetchProvider(enabled=True, runner_override=fake_runner, resolve_dns=False)
        self.assertEqual(br_prov.preflight("daily", TODAY_ISO).status, "ready")
        ok_doc = br_prov.fetch_one(FetchRequest(url="https://spa.example.org/hack", prefer_js=True))
        self.assertEqual(ok_doc.status, "ok")
        self.assertEqual(ok_doc.tier_used, "tier2_5_browser_waf")
        self.assertIsNotNone(ok_doc.raw_html)

        cap_doc = br_prov.fetch_one(FetchRequest(url="https://captcha.example.org/hack"))
        self.assertEqual(cap_doc.status, "captcha_blocked")
        self.assertFalse(cap_doc.retryable)
        self.assertEqual(br_prov.telemetry_dict()["captcha_blocked"], 1)

    def test_fetch_cascade_orders_free_anti_waf_before_keenable_credits(self):
        # Verify default FETCH_CASCADE places curl_cffi & browser_waf BEFORE keenable!
        with TemporaryDirectory() as td, patch.dict(
            "os.environ", {"KEENABLE_MODE": "disabled", "PROVIDER_MODE": "disabled"}, clear=False
        ):
            reg = ProviderRegistry.from_env(quota_state_path=Path(td) / "quota.json")
            names = [p.name for p in reg.fetch_providers]
            self.assertIn("curl_cffi", names)
            self.assertIn("browser_waf", names)
            self.assertIn("keenable", names)
            self.assertLess(names.index("curl_cffi"), names.index("jina_anon"))
            self.assertLess(names.index("curl_cffi"), names.index("keenable"))
            self.assertLess(names.index("browser_waf"), names.index("keenable"))
            hrep = reg.health_report()
            self.assertIn("curl_cffi", hrep["fetch"])
            self.assertIn("browser_waf", hrep["fetch"])

        # Case A: curl_cffi succeeds -> Keenable MUST NOT be called (0 credits spent!).
        calls = {"jina": 0, "browser": 0, "keenable": 0}

        good_html = (
            "<html><head><title>ITMO Hack</title></head><body><main>"
            "<h1>Всероссийский хакатон ИТМО по искусственному интеллекту 2026</h1>"
            "<p>Открыта регистрация команд студентов и разработчиков до 25 декабря 2026 года. "
            "Общий призовой фонд составляет 500 000 рублей, формат проведения — онлайн с финалом.</p>"
            "</main></body></html>"
        ).encode("utf-8")
        cffi_ok = CurlCffiFetchProvider(
            enabled=True,
            min_delay_sec=0.0,
            session_factory=_cffi_session_factory_from_seq([_fake_cffi_response(200, good_html)]),
            resolve_dns=False,
        )
        cffi_ok.preflight("daily", TODAY_ISO)

        class SpyProvider:
            def __init__(self, name: str, tier: int, fail_status: str = "http_error"):
                self.name = name
                self.tier = tier
                self.billing_class = BillingClass.ZERO_COST_UNMETERED
                self.supports_batch = False
                self._fail_status = fail_status

            def preflight(self, mode, utc_today):
                return None

            def fetch_one(self, req):
                calls[self.name] = calls.get(self.name, 0) + 1
                return FetchDocument(
                    url=req.url,
                    final_url=req.url,
                    provider=self.name,
                    status=self._fail_status,
                    retryable=True,
                    error="mock_fail",
                )

            def fetch_batch(self, reqs):
                return [self.fetch_one(r) for r in reqs]

            def report(self):
                return None

        cascade = FetchCascade(
            [cffi_ok, SpyProvider("jina", 2), SpyProvider("browser", 2), SpyProvider("keenable", 3)],
            cascade_order=["curl_cffi", "jina", "browser", "keenable"],
        )
        doc = cascade.fetch_fallback(FetchRequest(url="https://news.itmo.ru/ru/hack"))
        self.assertEqual(doc.status, "ok")
        self.assertEqual(doc.provider, "curl_cffi")
        self.assertEqual(calls["jina"], 0)
        self.assertEqual(calls["browser"], 0)
        self.assertEqual(calls["keenable"], 0)

        # Case B: curl_cffi gets SPA shell -> jina fails -> browser_waf recovers -> keenable STILL 0!
        spa_html = b'<html><body><div id="root"></div><script src="/bundle.js"></script></body></html>'
        cffi_spa = CurlCffiFetchProvider(
            enabled=True,
            min_delay_sec=0.0,
            session_factory=_cffi_session_factory_from_seq([_fake_cffi_response(200, spa_html)]),
            resolve_dns=False,
        )
        cffi_spa.preflight("daily", TODAY_ISO)
        br_ok = BrowserWafFetchProvider(
            enabled=True,
            runner_override=lambda u, timeout_ms=15000: WafFetchResult(
                url=u,
                final_url=u,
                provider="browser_waf_patchright",
                tier_used="tier2_5_browser_waf",
                status="ok",
                http_status=200,
                raw_html=good_html,
                title="SPA Recovered",
                text="Хакатон SPA 2026: открыта регистрация до 25 декабря 2026, призовой фонд 500 000 ₽. " * 3,
            ),
            resolve_dns=False,
        )
        br_ok.preflight("daily", TODAY_ISO)
        cascade_spa = FetchCascade(
            [cffi_spa, SpyProvider("jina", 2), br_ok, SpyProvider("keenable", 3)],
            cascade_order=["curl_cffi", "jina", "browser_waf", "keenable"],
        )
        doc_spa = cascade_spa.fetch_fallback(FetchRequest(url="https://cups.online/hack", prefer_js=True))
        self.assertEqual(doc_spa.status, "ok")
        self.assertEqual(doc_spa.provider, "browser_waf_patchright")
        self.assertEqual(calls["jina"], 1)
        self.assertEqual(calls["keenable"], 0)

        # Case C: curl_cffi hits CAPTCHA -> cascade MUST halt immediately (0 downstream calls!).
        cap_html = b"<title>SmartCaptcha</title><p>\xd0\x9f\xd0\xbe\xd0\xb4\xd1\x82\xd0\xb2\xd0\xb5\xd1\x80\xd0\xb4\xd0\xb8\xd1\x82\xd0\xb5, \xd1\x87\xd1\x82\xd0\xbe \xd0\xb2\xd1\x8b \xd0\xbd\xd0\xb5 \xd1\x80\xd0\xbe\xd0\xb1\xd0\xbe\xd1\x82</p>"
        cffi_cap = CurlCffiFetchProvider(
            enabled=True,
            min_delay_sec=0.0,
            session_factory=_cffi_session_factory_from_seq([_fake_cffi_response(200, cap_html)]),
            resolve_dns=False,
        )
        cffi_cap.preflight("daily", TODAY_ISO)
        calls_cap = {"jina": 0, "keenable": 0}
        spy_k = SpyProvider("keenable", 3)
        spy_k.fetch_one = lambda req: calls_cap.__setitem__("keenable", 1) or FetchDocument(
            url=req.url, final_url=req.url, provider="keenable", status="ok"
        )
        cascade_cap = FetchCascade([cffi_cap, spy_k], cascade_order=["curl_cffi", "keenable"])
        doc_cap = cascade_cap.fetch_fallback(FetchRequest(url="https://cap.example.org/h"))
        self.assertEqual(doc_cap.status, "captcha_blocked")
        self.assertFalse(doc_cap.retryable)
        self.assertEqual(calls_cap["keenable"], 0)


class RegistrationVerifierTests(unittest.TestCase):
    def test_url_specificity_and_static_redirect_unwrapping(self):
        # Static unwrap vk.com/away.php, google.com/url, t.me/iv
        u1, ch1 = rv.unwrap_static_redirect("https://vk.com/away.php?to=https%3A%2F%2Fforms.yandex.ru%2Fcloud%2F123")
        self.assertTrue(ch1)
        self.assertEqual(u1, "https://forms.yandex.ru/cloud/123")

        u2, ch2 = rv.unwrap_static_redirect("https://t.me/iv?url=https%3A%2F%2Fcodenrock.com%2Fcontests%2Fai-2026")
        self.assertTrue(ch2)
        self.assertEqual(u2, "https://codenrock.com/contests/ai-2026")

        # Specificity taxonomy
        self.assertEqual(rv.classify_registration_url_specificity("https://vk.cc/cAbCdE")[0], "short_link")
        self.assertEqual(rv.classify_registration_url_specificity("https://clck.ru/3AbCd")[0], "short_link")
        self.assertEqual(rv.classify_registration_url_specificity("https://t.me/datshackathonsbot")[0], "telegram_bot")
        self.assertEqual(rv.classify_registration_url_specificity("https://t.me/hackathons/960")[0], "telegram_post")
        self.assertEqual(rv.classify_registration_url_specificity("https://t.me/hackathons")[0], "non_concrete_container")
        self.assertEqual(rv.classify_registration_url_specificity("https://www.xn--80aa3anexr8c.xn--p1acf/")[0], "non_concrete_container")
        self.assertEqual(rv.classify_registration_url_specificity("https://hacklist.ru/")[0], "non_concrete_container")
        self.assertEqual(rv.classify_registration_url_specificity("https://forms.yandex.ru/cloud/123")[0], "concrete_registration")
        self.assertEqual(rv.classify_registration_url_specificity("https://example.org/rules.pdf")[0], "invalid_url")
        self.assertEqual(rv.classify_registration_url_specificity("http://127.0.0.1/reg")[0], "invalid_url")

    def test_structural_dom_form_cta_faq_guard_and_open_vs_closed_detection(self):
        # 1. Open registration page with actual form + CTA + FAQ noise button + hypothetical FAQ sentence
        open_html = """
        <html><head><title>AI Winter Hack 2026 — Регистрация</title></head>
        <body><main>
            <h1>AI Winter Hack 2026</h1>
            <p>Регистрация открыта до 20 декабря 2026 года. Призовой фонд 1 200 000 ₽.</p>
            <form action="/search" role="search"><input type="search" name="q"></form>
            <form action="/register" method="post">
                <input type="text" name="fio" placeholder="ФИО">
                <input type="email" name="email" placeholder="Email">
                <input type="text" name="team" placeholder="Команда">
                <button type="submit">Подать заявку</button>
            </form>
            <button>Могу ли я участвовать, если мне нет 18 лет?</button>
            <p>FAQ: если регистрация закрыта, вы попадёте в лист ожидания.</p>
        </main></body></html>
        """.encode("utf-8")

        res_open = rv.analyze_registration_content(
            original_url="https://aihack.example.org/register",
            final_url="https://aihack.example.org/register",
            today=TODAY,
            raw_html=open_html,
            http_status=200,
        )
        self.assertEqual(res_open.liveness, "alive")
        self.assertEqual(res_open.registration_status, "open")
        self.assertTrue(res_open.has_registration_form)
        self.assertEqual(res_open.form_field_count, 3)
        self.assertEqual(res_open.cta_buttons, ["Подать заявку"])
        self.assertEqual(res_open.extracted_deadline, "2026-12-20")
        self.assertEqual(res_open.extracted_prize_rub, 1_200_000)

        # 2. Explicit closed registration banner + disabled CTA -> registration_status="closed"
        closed_html = """
        <html><head><title>Хакатон ПрокачAI</title></head>
        <body><main>
            <h1>Хакатон «ПрокачAI мышление»</h1>
            <div class="banner">Регистрация завершена</div>
            <p>Подача заявок: 5–20 ноября 2026 года.</p>
            <button disabled>Зарегистрироваться</button>
        </main></body></html>
        """.encode("utf-8")
        res_closed = rv.analyze_registration_content(
            original_url="https://developers.sber.ru/events/hack_rzn_2026",
            final_url="https://developers.sber.ru/events/hack_rzn_2026",
            today=TODAY,
            raw_html=closed_html,
            http_status=200,
        )
        self.assertEqual(res_closed.registration_status, "closed")
        self.assertEqual(res_closed.extracted_deadline, "2026-11-20")
        self.assertEqual(res_closed.disabled_cta_buttons, ["Зарегистрироваться"])

        # 3. Embedded Yandex Form iframe detected + outbound link captured
        iframe_html = """
        <html><head><title>Регистрация на ML Cup</title></head>
        <body><main>
            <h1>ML Cup 2026</h1>
            <iframe src="https://forms.yandex.ru/cloud/abcdef123456/?iframe=1"></iframe>
        </main></body></html>
        """.encode("utf-8")
        res_ifr = rv.analyze_registration_content(
            original_url="https://mlcup.example.org/reg",
            final_url="https://mlcup.example.org/reg",
            today=TODAY,
            raw_html=iframe_html,
            http_status=200,
        )
        self.assertTrue(res_ifr.has_registration_form)
        self.assertEqual(res_ifr.form_provider, "yandex_forms")
        self.assertEqual(res_ifr.registration_status, "open")
        self.assertIn("https://forms.yandex.ru/cloud/abcdef123456/?iframe=1", res_ifr.outbound_reg_links)

        # 4. Google Forms /closedform URL -> closed & has_registration_form=False
        gclosed_html = b"<html><head><title>Hack Form</title></head><body><div>Form closed</div></body></html>"
        res_gc = rv.analyze_registration_content(
            original_url="https://goo.gl/forms/abc123",
            final_url="https://docs.google.com/forms/d/e/1FAIpQLTest/closedform",
            today=TODAY,
            raw_html=gclosed_html,
            http_status=200,
            short_link_expanded=True,
        )
        self.assertEqual(res_gc.registration_status, "closed")
        self.assertFalse(res_gc.has_registration_form)
        self.assertEqual(res_gc.form_provider, "google_forms")

        # 5. Telegram registration bot (alive vs missing)
        tg_bot_ok = b"""
        <html><head><title>Telegram: Launch @hackregbot</title></head>
        <body><div class="tgme_page_title"><span>Hack Reg Bot</span></div>
        <a class="tgme_action_button_new" href="tg://resolve?domain=hackregbot">Start Bot</a></body></html>
        """
        res_bot = rv.analyze_registration_content(
            original_url="https://t.me/hackregbot",
            final_url="https://t.me/hackregbot",
            today=TODAY,
            raw_html=tg_bot_ok,
            http_status=200,
        )
        self.assertEqual(res_bot.specificity, "telegram_bot")
        self.assertEqual(res_bot.liveness, "alive")
        self.assertEqual(res_bot.registration_status, "open")
        self.assertEqual(res_bot.form_provider, "telegram_bot")

        tg_bot_dead = b"<html><body>If you have Telegram, you can contact @ghostbot right away.</body></html>"
        res_dead_bot = rv.analyze_registration_content(
            original_url="https://t.me/ghostbot",
            final_url="https://t.me/ghostbot",
            today=TODAY,
            raw_html=tg_bot_dead,
            http_status=200,
        )
        self.assertEqual(res_dead_bot.liveness, "dead")
        self.assertEqual(res_dead_bot.registration_status, "dead")

        # 6. Soft-404 deleted form -> liveness="dead"
        soft_404_html = "<html><head><title>404</title></head><body><h1>Форма не найдена</h1></body></html>".encode("utf-8")
        res_404 = rv.analyze_registration_content(
            original_url="https://forms.yandex.ru/cloud/deleted",
            final_url="https://forms.yandex.ru/cloud/deleted",
            today=TODAY,
            raw_html=soft_404_html,
            http_status=200,
        )
        self.assertEqual(res_404.liveness, "dead")
        self.assertEqual(res_404.registration_status, "dead")

    def test_short_link_expansion_and_sqlite_ttl_cache(self):
        expanded_html = (
            "<html><head><title>AI Cup Reg</title></head><body><main>"
            "<p>Регистрация открыта до 22 декабря 2026 года. Призовой фонд 600 000 ₽.</p>"
            "<form><input name='fio'><input name='email'><button>Зарегистрироваться</button></form>"
            "</main></body></html>"
        ).encode("utf-8")

        fake_waf = WafFetchResult(
            url="https://vk.cc/cHack26",
            final_url="https://aicup.example.org/register",
            provider="curl_cffi",
            tier_used="tier1_5_curl_cffi",
            status="ok",
            http_status=200,
            raw_html=expanded_html,
            title="AI Cup Reg",
            text="Регистрация открыта до 22 декабря 2026 года. Призовой фонд 600 000 ₽.",
            redirect_chain=["https://vk.cc/cHack26", "https://aicup.example.org/register"],
        )

        with TemporaryDirectory() as td:
            cache = rv.RegistrationCheckCache(Path(td) / "reg_cache.sqlite")
            with patch("registration_verifier.fetch_with_curl_cffi", return_value=fake_waf) as mock_cffi:
                res1 = rv.verify_registration_url("https://vk.cc/cHack26", TODAY, cache=cache, enable_browser=False)
                self.assertEqual(mock_cffi.call_count, 1)
                self.assertTrue(res1.short_link_expanded)
                self.assertEqual(res1.final_url, "https://aicup.example.org/register")
                self.assertEqual(res1.registration_status, "open")
                self.assertEqual(res1.extracted_deadline, "2026-12-22")
                self.assertEqual(res1.extracted_prize_rub, 600_000)
                self.assertFalse(res1.from_cache)

                # Second call MUST hit SQLite TTL cache (0 network calls!)
                res2 = rv.verify_registration_url("https://vk.cc/cHack26", TODAY, cache=cache, enable_browser=False)
                self.assertEqual(mock_cffi.call_count, 1)
                self.assertTrue(res2.from_cache)
                self.assertEqual(res2.extracted_deadline, "2026-12-22")

    def test_container_guard_never_closes_active_event(self):
        item = {
            "url": "https://example.org/events/my-hack",
            "title": "My Active Hack 2026",
            "state": "review",
            "deadline": "2026-12-20",
            "prize_rub": None,
            "registration_links": ["https://www.xn--80aa3anexr8c.xn--p1acf/"],
        }
        ver = rv.verify_registration_url(
            "https://www.xn--80aa3anexr8c.xn--p1acf/",
            TODAY,
            enable_curl_cffi=False,
            enable_browser=False,
        )
        self.assertEqual(ver.specificity, "non_concrete_container")
        self.assertEqual(ver.liveness, "skipped_non_concrete")
        rv.enrich_item_from_verification(item, ver, TODAY)
        self.assertEqual(item["state"], "review")


class RadarWafAndRegIntegrationTests(unittest.TestCase):
    def test_radar_discover_recovers_remotedisconnected_via_curl_cffi(self):
        itmo_html = (
            "<html><body>"
            '<a href="/ru/news/125084">Хакатон ИТМО по ИИ 2026 — регистрация открыта</a>'
            "</body></html>"
        ).encode("utf-8")
        fake_cffi = WafFetchResult(
            url="https://news.itmo.ru/ru/",
            final_url="https://news.itmo.ru/ru/",
            provider="curl_cffi",
            tier_used="tier1_5_curl_cffi",
            status="ok",
            http_status=200,
            raw_html=itmo_html,
            title="Новости ИТМО",
            text="Хакатон ИТМО по ИИ 2026",
        )
        with (
            patch("radar.requests.Session") as mock_sess_cls,
            patch("radar.validate"),
            patch("radar.fetch_with_curl_cffi", return_value=fake_cffi),
        ):
            mock_sess = MagicMock()
            mock_sess.__enter__.return_value = mock_sess
            mock_sess.get.side_effect = ConnectionError("RemoteDisconnected")
            mock_sess_cls.return_value = mock_sess

            chk, found = radar.discover(("links", "https://news.itmo.ru/ru/"))
            self.assertIsNone(chk["error"])
            self.assertEqual(chk["error_class"], "ok")
            self.assertEqual(chk["tier_used"], "tier1_5_curl_cffi")
            self.assertEqual(chk["count"], 1)
            self.assertEqual(found[0]["url"], "https://news.itmo.ru/ru/news/125084")

    def test_radar_detail_uses_raw_html_from_waf_fallback_for_jsonld_extraction(self):
        rich_html = """
        <html><head>
            <title>T-Bank AI Hack 2026</title>
            <script type="application/ld+json">
            {"@context":"https://schema.org","@type":"Event","name":"T-Bank AI Hack 2026",
             "startDate":"2026-12-22","endDate":"2026-12-24",
             "offers":{"url":"https://tbank.ru/ai-hack/register"}}
            </script>
        </head><body><main>
            <h1>T-Bank AI Hack 2026</h1>
            <p>Онлайн-хакатон по ИИ для студентов. Регистрация открыта до 20 декабря 2026 года. Призовой фонд 1 000 000 ₽.</p>
        </main></body></html>
        """.encode("utf-8")

        fake_doc = FetchDocument(
            url="https://tbank.ru/ai-hack",
            final_url="https://tbank.ru/ai-hack",
            provider="curl_cffi",
            status="ok",
            title="T-Bank AI Hack 2026",
            content="Онлайн-хакатон по ИИ для студентов. Регистрация открыта до 20 декабря 2026 года. Призовой фонд 1 000 000 ₽.",
            http_status=200,
            tier_used="tier1_5_curl_cffi",
            waf_vendor="Qrator",
            raw_html=rich_html,
        )
        mock_reg = MagicMock()
        mock_reg.cascade.fetch_fallback.return_value = fake_doc

        go_fail = {
            "error": "SSL certificate problem",
            "error_class": "tls_ru_ca",
            "tier_used": "tier1_direct_go",
        }
        cand = {
            "url": "https://tbank.ru/ai-hack",
            "title": "T-Bank AI Hack 2026",
            "context": "Хакатон по ИИ",
            "published": "2026-12-07",
            "sources": {"google_news"},
        }
        rec = radar.detail(cand, TODAY, go_result=go_fail, registry=mock_reg)
        self.assertIsNone(rec["detail_error"])
        self.assertEqual(rec["tier_used"], "tier1_5_curl_cffi")
        self.assertEqual(rec["waf_vendor"], "Qrator")
        self.assertEqual(rec["deadline"], "2026-12-20")
        self.assertEqual(rec["prize_rub"], 1_000_000)
        self.assertEqual(rec["event_start"], "2026-12-22")
        self.assertIn("https://tbank.ru/ai-hack/register", rec["registration_links"])

    def test_radar_check_registration_go_waf_fallback_and_merge_honors_closed_status(self):
        item = {
            "url": "https://example.org/news/ai-hack-2026",
            "title": "AI Hack 2026",
            "state": "review",
            "deadline": None,
            "prize_rub": None,
            "has_prize": False,
            "prize_type": "none",
            "published": "2026-12-06",
            "evidence_excerpt": "Хакатон по ИИ, подробности и регистрация на сайте.",
            "registration_links": ["https://reg.example.org/apply"],
            "detail_error": None,
            "first_seen": "2026-12-08",
            "last_seen": "2026-12-08",
        }
        reg_html = (
            "<html><head><title>AI Hack 2026 — Заявка</title></head><body><main>"
            "<p>Регистрация открыта до 19 декабря 2026 года! Призовой фонд 750 000 ₽.</p>"
            "<form><input name='fio'><input name='email'><button>Подать заявку</button></form>"
            "</main></body></html>"
        ).encode("utf-8")
        fake_waf = WafFetchResult(
            url="https://reg.example.org/apply",
            final_url="https://reg.example.org/apply",
            provider="curl_cffi",
            tier_used="tier1_5_curl_cffi",
            status="ok",
            http_status=200,
            raw_html=reg_html,
            title="AI Hack 2026 — Заявка",
            text="Регистрация открыта до 19 декабря 2026 года! Призовой фонд 750 000 ₽.",
            waf_vendor="DDoS-Guard",
        )
        go_waf_err = {
            "error": "HTTP 403",
            "error_kind": "http_403",
            "error_class": "waf_ddos_guard",
            "status_code": 403,
            "waf_vendor": "DDoS-Guard",
        }

        with patch("registration_verifier.fetch_with_curl_cffi", return_value=fake_waf):
            radar.check_registration(item, TODAY, go_result=go_waf_err, allow_waf_fallback=True)

        self.assertEqual(item["deadline"], "2026-12-19")
        self.assertEqual(item["prize_rub"], 750_000)
        self.assertTrue(item["has_prize"])
        self.assertEqual(item["state"], "review")
        chk = item["registration_checks"][0]
        self.assertEqual(chk["status"], "read")
        self.assertEqual(chk["registration_status"], "open")
        self.assertTrue(chk["has_registration_form"])
        self.assertEqual(chk["tier_used"], "tier1_5_curl_cffi")
        self.assertEqual(chk["waf_vendor"], "DDoS-Guard")

        # Merge honors cached registration_status == "closed" on non-container checks
        closed_cached = {
            "https://example.org/events/ended-hack": {
                "url": "https://example.org/events/ended-hack",
                "title": "Ended Hack",
                "state": "review",
                "deadline": None,
                "published": "2026-12-06",
                "evidence_excerpt": "Прими участие в хакатоне по ИИ!",
                "detail_error": None,
                "first_seen": "2026-12-08",
                "last_seen": "2026-12-08",
                "registration_checks": [
                    {
                        "url": "https://ended.example.org/reg",
                        "status": "read",
                        "specificity": "concrete_registration",
                        "registration_status": "closed",
                        "title": "Ended Hack Reg",
                        "evidence": ["Регистрация завершена"],
                    }
                ],
            }
        }
        merged_state, _ = radar.merge(closed_cached, [], TODAY)
        self.assertEqual(merged_state["https://example.org/events/ended-hack"]["state"], "closed")


if __name__ == "__main__":
    unittest.main()
