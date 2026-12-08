"""Offline unit & local-HTTP integration tests for Go bridge, R02/R05 sources, R03 policies, and R11 contracts."""
from __future__ import annotations

import datetime as dt
import http.server
import json
import os
import shutil
import subprocess
import threading
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import go_bridge
import radar
import source_contracts
import source_parsers

ROOT = Path(__file__).resolve().parent.parent
TODAY = dt.date(2026, 12, 8)


class GoBridgeAndSourcesTest(unittest.TestCase):
    def test_clean_subprocess_env_strips_all_secrets(self):
        fake_env = {
            "PATH": "/usr/bin",
            "KEENABLE_API_KEY": "secret-keenable",
            "TELEGRAM_BOT_TOKEN": "secret-tg",
            "TAVILY_API_KEY": "secret-tavily",
            "EXA_API_KEY": "secret-exa",
            "FIRECRAWL_API_KEY": "secret-fc",
            "SERPER_API_KEY": "secret-serper",
            "BRAVE_API_KEY": "secret-brave",
            "JINA_API_KEY": "secret-jina",
            "VK_SERVICE_TOKEN": "secret-vk",
            "RADAR_ALLOW_TUN_FAKEIP": "0",
        }
        cleaned = go_bridge.clean_subprocess_env(fake_env)
        self.assertEqual(cleaned.get("PATH"), "/usr/bin")
        self.assertEqual(cleaned.get("RADAR_ALLOW_TUN_FAKEIP"), "0")
        for forbidden in (
            "KEENABLE_API_KEY",
            "TELEGRAM_BOT_TOKEN",
            "TAVILY_API_KEY",
            "EXA_API_KEY",
            "FIRECRAWL_API_KEY",
            "SERPER_API_KEY",
            "BRAVE_API_KEY",
            "JINA_API_KEY",
            "VK_SERVICE_TOKEN",
        ):
            self.assertNotIn(forbidden, cleaned)

    def test_go_bridge_fallback_when_binary_missing_or_python_mode(self):
        called = {"n": 0}

        def py_fb(jobs):
            called["n"] += 1
            return {"schema_version": 1, "meta": {"fetcher": "python"}, "results": [{"id": j["id"], "entries": []} for j in jobs]}

        with patch.dict("os.environ", {"RADAR_FETCHER": "python"}):
            rep = go_bridge.fetch_batch([{"id": "1", "kind": "hacklist", "url": "https://hacklist.ru/"}], python_fallback=py_fb)
            self.assertEqual(rep["meta"]["fetcher"], "python")
            self.assertEqual(called["n"], 1)

        with patch.dict("os.environ", {"RADAR_FETCHER": "auto"}), patch("go_bridge.find_go_binary", return_value=None):
            rep = go_bridge.fetch_batch([{"id": "2", "kind": "hacklist", "url": "https://hacklist.ru/"}], python_fallback=py_fb)
            self.assertEqual(rep["meta"]["fetcher"], "python")
            self.assertEqual(called["n"], 2)

    def test_go_binary_end_to_end_against_local_http_server(self):
        with TemporaryDirectory() as tmp_bin_dir:
            bin_path = go_bridge.find_go_binary()
            if bin_path is None:
                go_exe = r"C:\Program Files\Go\bin\go.exe"
                if not Path(go_exe).exists():
                    go_exe = shutil.which("go") or ""
                if not go_exe:
                    self.skipTest("Go toolchain not available")
                ext = ".exe" if os.name == "nt" else ""
                built = Path(tmp_bin_dir) / f"radar-fetcher{ext}"
                env = dict(os.environ, CGO_ENABLED="0")
                subprocess.run(
                    [go_exe, "build", "-trimpath", "-ldflags=-s -w", "-o", str(built), "./cmd/radar-fetcher"],
                    cwd=str(ROOT / "go"),
                    env=env,
                    check=True,
                )
                bin_path = built

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                def do_GET(self):
                    if self.path == "/hacklist":
                        body = b'<html><body><a href="/itevents/ai-cup-2027/">AI \xd0\xa5\xd0\xb0\xd0\xba\xd0\xb0\xd1\x82\xd0\xbe\xd0\xbd 2027</a></body></html>'
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html; charset=utf-8")
                    elif self.path == "/lotva":
                        body = json.dumps([
                            {"id": 7, "name": "Lotva AI Hack 2027", "url": "https://hackathons.lotva.ru/hackathons/7", "registration_deadline": "2027-02-01", "participantCount": 95, "prizes": ["300 000 ₽"], "isActual": True}
                        ]).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                    else:
                        body = b"not found"
                        self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with patch.dict("os.environ", {"RADAR_FETCHER": "go"}):
                    rep = go_bridge.fetch_batch(
                        [
                            {"id": "j1", "stage": "discover", "kind": "hacklist", "url": f"http://127.0.0.1:{port}/hacklist"},
                            {"id": "j2", "stage": "discover", "kind": "lotva_api", "url": f"http://127.0.0.1:{port}/lotva"},
                        ],
                        workers=2,
                        allow_local_test=True,
                        binary_path=bin_path,
                    )
                self.assertEqual(rep["meta"]["fetcher"], "go")
                self.assertTrue(rep["meta"]["ru_ca_bundle_loaded"])
                self.assertTrue(rep["meta"]["aia_pool_loaded"])
                self.assertEqual(rep["results"][0]["count"], 1)
                self.assertEqual(rep["results"][1]["count"], 1)
                self.assertEqual(rep["results"][1]["entries"][0]["competition_metrics"]["registered_users"], 95)
            finally:
                server.shutdown()
                server.server_close()

    def test_radar_run_go_batch_with_tier2_ru_fallback_and_health_v2(self):
        from providers.types import FetchDocument

        def fake_go_batch(jobs, **kwargs):
            stage = jobs[0].get("stage")
            if stage == "discover":
                return {
                    "schema_version": 1,
                    "meta": {"fetcher": "go", "go_version": "go1.27.4", "ru_ca_bundle_loaded": True, "aia_pool_loaded": True},
                    "results": [
                        {
                            "id": jobs[0]["id"],
                            "kind": "codenrock_api",
                            "url": jobs[0]["url"],
                            "status_code": 200,
                            "http_proto": "HTTP/2.0",
                            "tier_used": "tier1_direct_go",
                            "error_class": "ok",
                            "entries": [
                                {
                                    "url": "https://volgatech.net/ai-hack-2027",
                                    "title": "AI Хакатон Волгатех 2027",
                                    "context": "Хакатон по ИИ для студентов",
                                    "published": "2026-12-07",
                                    "competition_metrics": {"registered_users": 210, "active_teams": 70, "count_scope": "exact_teams"},
                                }
                            ],
                        }
                    ],
                }
            # Stage 2 detail fails with geo_block_suspected -> triggers Tier-2 Jina fallback!
            return {
                "schema_version": 1,
                "meta": {"fetcher": "go", "go_version": "go1.27.4", "ru_ca_bundle_loaded": True, "aia_pool_loaded": True},
                "results": [
                    {
                        "id": jobs[0]["id"],
                        "kind": "detail",
                        "url": jobs[0]["url"],
                        "status_code": 0,
                        "tier_used": "tier1_direct_go",
                        "error_kind": "timeout",
                        "error_class": "geo_block_suspected",
                        "error": "TLS handshake timeout",
                        "entries": [],
                    }
                ],
            }

        recovered_doc = FetchDocument(
            url="https://volgatech.net/ai-hack-2027",
            final_url="https://volgatech.net/ai-hack-2027",
            provider="jina_anon",
            status="ok",
            title="AI Хакатон Волгатех 2027",
            content="AI Хакатон Волгатех 2027. Призовой фонд 500 000 ₽. Регистрация открыта до 20 января 2027 г. " * 3,
            http_status=200,
            tier_used="tier2_jina",
        )

        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            cfg = {"direct": [{"kind": "codenrock_api", "url": "https://codenrock.com/api/contests?status=active"}], "domains": []}
            with (
                patch.dict("os.environ", {"RADAR_FETCHER": "auto", "KEENABLE_MODE": "disabled", "PROVIDER_MODE": "disabled"}),
                patch("go_bridge.find_go_binary", return_value=Path("fake-bin")),
                patch("go_bridge.fetch_batch", side_effect=fake_go_batch),
                patch("providers.router.FetchCascade.fetch_fallback", return_value=recovered_doc),
            ):
                rep = radar.run(cfg, out_dir, TODAY, runner_profile="ci-global")

            self.assertEqual(rep["schema_version"], "2.0")
            self.assertTrue(rep["runner"]["ru_ca_bundle_loaded"])
            self.assertEqual(rep["review_count"], 1)
            item = rep["review"][0]
            self.assertEqual(item["tier_used"], "tier2_jina")
            self.assertEqual(item["deadline"], "2027-01-20")
            self.assertEqual(item["competition_metrics"]["active_teams"], 70)
            self.assertIsNone(item["detail_error"])
            health = json.loads((out_dir / "health.json").read_text(encoding="utf-8"))
            self.assertIn("contract_integrity", health)
            self.assertIn("reachability_summary", health)
            self.assertIn("providers", health)

    def test_sources_json_incorporates_r02_r03_r05_audit_decisions(self):
        cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))

        # R03: bfu.ru replaced with kantiana.ru
        self.assertNotIn("bfu.ru", cfg["domains"])
        self.assertIn("kantiana.ru", cfg["domains"])

        # R05: dead @mintsifry and noisy @rtumirea_official removed
        direct_urls = [d["url"] for d in cfg["direct"]]
        tg_handles = [c["handle"].lower() for c in cfg["telegram_channels"]]
        self.assertNotIn("https://t.me/s/mintsifry", direct_urls)
        self.assertNotIn("https://t.me/s/rtumirea_official", direct_urls)
        self.assertNotIn("mintsifry", tg_handles)
        self.assertNotIn("rtumirea_official", tg_handles)
        self.assertNotIn("hackathonlist", tg_handles)  # alias only, never duplicated!
        self.assertGreaterEqual(len(cfg["telegram_channels"]), 26)
        self.assertEqual(len(cfg["vk_publics"]), 4)
        for must_have_tg in ("hackathonsrus", "russianhackers_channel", "ctfnews", "itatmisis"):
            self.assertIn(must_have_tg, tg_handles)

        # R03: native RSS feeds present
        self.assertIn("https://codenrock.com/blog/category/dajdzhesty-it-meropriyatij/feed/", direct_urls)
        self.assertIn("https://habr.com/ru/rss/hubs/hackathons/articles/?fl=ru", direct_urls)
        self.assertIn("https://mephi.ru/rss.xml", direct_urls)

        # R02: all Tier-1 live-counter APIs enabled; hackathons_lotva_ru wired cleanly with enabled=false until upstream recovers
        struct_by_id = {s["id"]: s for s in cfg["structured_sources"]}
        for req_id in ("codenrock_api_active", "leaderid_api_type88", "ods_competitions", "devpost_open_upcoming", "kaggle_active_rpc", "ctftime_upcoming_90d", "zindi_open_ml"):
            self.assertIn(req_id, struct_by_id)
            self.assertTrue(struct_by_id[req_id]["enabled"])
            self.assertTrue(struct_by_id[req_id]["has_live_counters"])
        self.assertIn("hackathons_lotva_ru", struct_by_id)
        self.assertFalse(struct_by_id["hackathons_lotva_ru"]["enabled"])

        # R03: Google News OR-batching reduces 59 domains to <= 16 total google_news tasks (down from 63!)
        jobs = radar.build_discovery_jobs(cfg, TODAY)
        gnews_jobs = [j for j in jobs if j["kind"] == "google_news"]
        self.assertLessEqual(len(gnews_jobs), 16)
        self.assertGreaterEqual(len(gnews_jobs), 10)
        # Ensure every configured domain is still covered by at least one OR-batched GNews query!
        all_gnews_urls = " ".join(j["url"] for j in gnews_jobs)
        for d in ("kantiana.ru", "misis.ru", "hse.ru", "tbank.ru"):
            self.assertIn(d, all_gnews_urls)

        # Disabled lotva_api is excluded by default and included when RADAR_INCLUDE_DISABLED_SOURCES=1.
        self.assertFalse(any(j["kind"] == "lotva_api" for j in jobs))
        with patch.dict("os.environ", {"RADAR_INCLUDE_DISABLED_SOURCES": "1"}):
            jobs_all = radar.build_discovery_jobs(cfg, TODAY)
            self.assertTrue(any(j["kind"] == "lotva_api" for j in jobs_all))

    def test_python_fallback_parsers_parity_r02_and_r05(self):
        # Codenrock remote zero-trap invariant
        self.assertEqual(
            source_parsers.parse_codenrock_stats(b'{"data":{"participantsCount":0,"teamsCount":0}}', "remote"),
            {"count_scope": "unavailable"},
        )
        native = source_parsers.parse_codenrock_stats(b'{"data":{"participantsCount":294,"teamsCount":215,"submissionsCount":569}}', "hackathon")
        self.assertEqual(native["registered_users"], 294)
        self.assertEqual(native["active_teams"], 215)
        self.assertEqual(native["count_scope"], "exact_teams")

        # Lotva OpenAPI parser
        lotva = source_parsers.parse_lotva_api(
            json.dumps([
                {"id": 1, "name": "ННГУ Хакатон", "registration_deadline": "2027-01-20", "participantCount": 140, "prizes": ["250 000 ₽"], "isActual": True},
                {"id": 2, "name": "Архив", "isActual": False},
            ]).encode("utf-8")
        )
        self.assertEqual(len(lotva), 1)
        self.assertEqual(lotva[0]["competition_metrics"]["registered_users"], 140)

        # ICS RFC 5545 + away.vk.ru + VK SSR + IDN normalization
        ics = source_parsers.parse_ics_bytes(
            b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Codegeist 2026\r\nDTSTART:20261222\r\nURL:https://codegeist2026.devpost.com/\r\nEND:VEVENT\r\nEND:VCALENDAR",
            "https://cal.russianhackers.org/134.ics",
        )
        self.assertEqual(ics["dtstart"], "2026-12-22")
        self.assertEqual(ics["event_url"], "https://codegeist2026.devpost.com/")

        self.assertEqual(
            source_parsers.extract_away_vk_url(b'<a href="https://coderun.yandex.ru/seasons/2026-winter?x=1&amp;y=2">go</a>'),
            "https://coderun.yandex.ru/seasons/2026-winter?x=1&y=2",
        )
        self.assertIn("xn--80afol2bmm.xn--p1acf", source_parsers.normalize_idn_url("https://%d0%bb%d0%b8%d0%b3%d0%b0%d1%86%d1%82%d1%84.%d1%80%d1%83%d1%81/?erid=123"))
        self.assertNotIn("erid=", source_parsers.normalize_idn_url("https://postcode.ru/?erid=123&id=5"))

        vk_html = b'<script>window.cur={"apiPrefetchCache":[{"method":"groups.getById","response":{"groups":[{"id":10,"name":"Hacks"}]}},{"method":"wall.get","response":{"items":[{"id":99,"owner_id":-10,"date":1796688000,"text":"AI \xd0\xa5\xd0\xb0\xd0\xba\xd0\xb0\xd1\x82\xd0\xbe\xd0\xbd [https://codenrock.com/contests/x|\xd0\xa0\xd0\xb5\xd0\xb3]"}]}}]};</script>'
        vk_items = source_parsers.parse_vk_ssr(vk_html, slug="hacks")
        self.assertEqual(len(vk_items), 1)
        self.assertEqual(vk_items[0]["url"], "https://vk.com/wall-10_99")

    def test_r11_contract_integrity_heal_that_lies_hysteresis_and_quote_verification(self):
        # 'heal-that-lies' test (R11 §5.5): 20 garbage rows with title="undefined", deadline=today, prize=0 MUST be INFECTED!
        lying_rows = [
            {"url": f"https://example.com/e/{i}", "title": "undefined", "deadline": str(TODAY), "prize_rub": 0, "registration_links": []}
            for i in range(20)
        ]
        res1 = source_contracts.evaluate_source_contract("hacklist", lying_rows, today=TODAY, prev_consecutive_degraded=0)
        self.assertEqual(res1["status"], "INFECTED")
        self.assertTrue(res1["degraded"])
        self.assertIn("title_collapse", res1["anomalies"])
        self.assertIn("date_flatline", res1["anomalies"])
        self.assertIn("prize_zero_flatline", res1["anomalies"])
        # 2-scan hysteresis: 1st scan does NOT fire alert; 2nd consecutive scan DOES!
        self.assertEqual(res1["consecutive_degraded_runs"], 1)
        self.assertFalse(res1["alert_triggered"])

        res2 = source_contracts.evaluate_source_contract("hacklist", lying_rows, today=TODAY, prev_consecutive_degraded=res1["consecutive_degraded_runs"])
        self.assertEqual(res2["consecutive_degraded_runs"], 2)
        self.assertTrue(res2["alert_triggered"])

        # Healthy recovery resets consecutive_degraded_runs to 0.
        good_rows = [
            {"url": f"https://hacklist.ru/itevents/ev-{i}/", "title": f"AI Hackathon #{i}", "deadline": f"2026-12-{10 + (i % 15):02d}", "prize_rub": 500_000, "registration_links": [f"https://reg.ru/{i}"]}
            for i in range(10)
        ]
        res3 = source_contracts.evaluate_source_contract("hacklist", good_rows, today=TODAY, prev_consecutive_degraded=res2["consecutive_degraded_runs"])
        self.assertEqual(res3["status"], "LIVE")
        self.assertEqual(res3["consecutive_degraded_runs"], 0)
        self.assertFalse(res3["alert_triggered"])

        # Quote verification (R11 mvideo + matmod-CloudContext): confirmed quote keeps value, missing quote nullifies!
        src_text = "Призовой фонд хакатона составляет 1 500 000 ₽. Регистрация до 20 декабря 2026."
        val_ok, meta_ok = source_contracts.verify_evidence_quote(1_500_000, "1 500 000 ₽", src_text)
        self.assertEqual(val_ok, 1_500_000)
        self.assertTrue(meta_ok["verified"])
        self.assertIsNotNone(meta_ok["quote_span"])

        val_bad, meta_bad = source_contracts.verify_evidence_quote(22_500_000, "22.5 млн ₽", src_text)
        self.assertIsNone(val_bad)
        self.assertFalse(meta_bad["verified"])
        self.assertEqual(meta_bad["nullified_reason"], "quote_not_found_in_source")

    def test_r11_go_internal_no_import_cycles_including_tests(self):
        """R11 timeline/scripts/check-import-cycles.sh equivalent covering TestImports on Windows & Linux."""
        go_exe = r"C:\Program Files\Go\bin\go.exe"
        if not Path(go_exe).exists():
            import shutil
            go_exe = shutil.which("go") or ""
        if not go_exe:
            self.skipTest("go toolchain not installed")

        proc = subprocess.run(
            [go_exe, "list", "-f", '{{.ImportPath}}|{{join .Imports " "}}|{{join .TestImports " "}}', "./internal/..."],
            cwd=str(ROOT / "go"),
            capture_output=True,
            text=True,
            check=True,
        )
        prefix = "github.com/ai-b0ss/hackathon-radar/fetcher/internal/"
        graph: dict[str, set[str]] = {}
        for line in proc.stdout.splitlines():
            parts = line.strip().split("|")
            if len(parts) != 3:
                continue
            pkg = parts[0]
            deps = {d for d in (parts[1].split() + parts[2].split()) if d.startswith(prefix) and d != pkg}
            graph[pkg] = deps

        # DFS cycle detector over internal package graph including test imports.
        visiting: set[str] = set()
        visited: set[str] = set()

        def dfs(node: str) -> None:
            visiting.add(node)
            for nxt in graph.get(node, ()):
                self.assertNotIn(nxt, visiting, f"Go import cycle detected involving {node} -> {nxt}")
                if nxt not in visited:
                    dfs(nxt)
            visiting.remove(node)
            visited.add(node)

        for pkg in graph:
            if pkg not in visited:
                dfs(pkg)


if __name__ == "__main__":
    unittest.main()
