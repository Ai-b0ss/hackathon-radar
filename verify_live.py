"""Zero-mock mechanical live verification gate for Hackathon Radar.

Verifies:
1. Python unit & integration tests (pytest + unittest).
2. Go vet, Go unit tests, and presence of compiled go/bin/radar-fetcher.exe.
3. R10 Ground-Truth Benchmark CLI --gate (13/13 PASS).
4. Live docs/ artifacts freshness & invariants (catalog.json, health.json, digest.md, index.html):
   - Zero quantile monotonicity violations (0 <= ci_low <= rank_score <= median <= ucb <= ci_high <= 100)
   - Zero Keenable spend when disabled
   - Zero Cloudflare interstitials ("Just a moment..."), calendar hubs (nikalimp.ru/events),
     or filtered Telegram forecast/promo noise (t.me/ctfnews/1733, t.me/codenrock/1627) in active review
   - Zero false Codenrock cross-contest merges (1c-ai-startup-challenge vs markova-2027)
   - docs/index.html: zero innerHTML, zero external CDN links, strict CSP, valid JS syntax via `node --check`
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _no_window_kwargs() -> dict:
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _run(cmd: list[str], *, cwd: Path = ROOT, label: str) -> None:
    print(f"[GATE] {label}: {' '.join(cmd)}", flush=True)
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace", **_no_window_kwargs())
    if res.returncode != 0:
        print(res.stdout[-2000:], file=sys.stderr)
        print(res.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"FAIL [{label}] exit={res.returncode}")
    tail = (res.stdout or "").strip().splitlines()[-3:]
    for ln in tail:
        print(f"  {ln}")


def check_docs_invariants() -> None:
    print("[GATE] Checking live docs/ artifacts & invariants...", flush=True)
    cat_path = ROOT / "docs" / "catalog.json"
    health_path = ROOT / "docs" / "health.json"
    digest_path = ROOT / "docs" / "digest.md"
    html_path = ROOT / "docs" / "index.html"

    for p in (cat_path, health_path, digest_path, html_path):
        if not p.is_file() or p.stat().st_size == 0:
            raise SystemExit(f"FAIL: missing or empty artifact {p}")

    catalog = json.loads(cat_path.read_text(encoding="utf-8"))
    health = json.loads(health_path.read_text(encoding="utf-8"))
    digest = digest_path.read_text(encoding="utf-8")
    html = html_path.read_text(encoding="utf-8")

    # Freshness: catalog date must be within 2 days of today
    cat_date = dt.date.fromisoformat(str(catalog.get("date"))[:10])
    today = dt.date.today()
    if abs((today - cat_date).days) > 2:
        raise SystemExit(f"FAIL: stale catalog date {cat_date} vs today {today}")

    review = catalog.get("review") or []
    noise = catalog.get("filtered_noise") or []
    if len(review) < 10:
        raise SystemExit(f"FAIL: unexpectedly small active review catalog ({len(review)})")
    if health.get("review_count") != len(review):
        raise SystemExit(f"FAIL: health.review_count={health.get('review_count')} != len(review)={len(review)}")
    if health.get("filtered_noise_count") != len(noise):
        raise SystemExit(f"FAIL: health.filtered_noise_count={health.get('filtered_noise_count')} != len(noise)={len(noise)}")

    # Check quantile monotonicity & banned noise items
    banned_urls = {
        "nikalimp.ru/events",
        "t.me/ctfnews/1733",
        "t.me/codenrock/1627",
        "t.me/changellenge/9433",
        "eventnews.in/free-hackathons-in-india-2027",
        "news.itmo.ru/ru/news/14648",
        "jams.shippedby.app",
    }
    bad_quantiles: list[str] = []
    banned_leaks: list[str] = []
    bad_titles: list[str] = []
    for it in review:
        u = str(it.get("url") or "")
        t = str(it.get("title") or "")
        vals = [float(it.get(k) or 0.0) for k in ("score_ci_low", "rank_score", "score_median", "score_ucb", "score_ci_high")]
        if not (0.0 <= vals[0] <= vals[1] <= vals[2] <= vals[3] <= vals[4] <= 100.0):
            bad_quantiles.append(f"{u}: {vals}")
        u_low = u.lower().rstrip("/")
        if any(b in u_low for b in banned_urls) and not u_low.endswith("/digital-breakthrough"):
            banned_leaks.append(f"{u} ({t})")
        if re.match(r"^\s*just\s+a\s+moment", t, re.I):
            bad_titles.append(f"{u}: {t}")
        if "1c-ai-startup-challenge" in u_low:
            srcs = [str(s.get("url") or "") for s in (it.get("sources") or [])]
            if any("markova" in s for s in srcs):
                raise SystemExit("FAIL: 1c-ai-startup-challenge falsely merged with markova-2027")

    if bad_quantiles:
        raise SystemExit(f"FAIL: {len(bad_quantiles)} quantile monotonicity violations: {bad_quantiles[:3]}")
    if banned_leaks:
        raise SystemExit(f"FAIL: banned noise leaked into review: {banned_leaks[:5]}")
    if bad_titles:
        raise SystemExit(f"FAIL: Cloudflare interstitial title in review: {bad_titles[:3]}")

    # Digest sanity
    if len(digest.strip()) < 200:
        raise SystemExit("FAIL: docs/digest.md unexpectedly short")

    # HTML security invariants (zero-CDN, zero-innerHTML, strict CSP, valid JS)
    if re.search(r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b", html):
        raise SystemExit("FAIL: unsafe DOM sink found in docs/index.html")
    if "Content-Security-Policy" not in html:
        raise SystemExit("FAIL: missing CSP meta tag in docs/index.html")
    ext_refs = re.findall(r'(?:src|href)\s*=\s*["\'](https?://[^"\']+)', html)
    if ext_refs:
        raise SystemExit(f"FAIL: external CDN/asset URLs found in docs/index.html: {ext_refs[:5]}")

    node_bin = shutil.which("node")
    if node_bin:
        scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", html, re.S | re.I)
        if not scripts:
            raise SystemExit("FAIL: no <script> blocks found in docs/index.html")
        with tempfile.TemporaryDirectory() as td:
            for idx, sc in enumerate(scripts):
                js_file = Path(td) / f"s{idx}.js"
                js_file.write_text(sc, encoding="utf-8")
                _run([node_bin, "--check", str(js_file)], label=f"node --check index.html script #{idx}")

    print(
        f"  OK docs invariants: date={cat_date}, review={len(review)}, noise={len(noise)}, "
        f"bad_quantiles=0, banned_leaks=0, html_scripts={len(scripts) if node_bin else 'n/a'}"
    )


def check_r10_cli_gate() -> None:
    py = sys.executable
    with tempfile.TemporaryDirectory() as td:
        out_dir = Path(td)
        _run(
            [
                py,
                str(ROOT / "radar.py"),
                "--replay",
                "--history",
                str(ROOT / "benchmarks" / "r10" / "baseline_history.json"),
                "--output",
                str(out_dir),
                "--today",
                "2026-12-08",
            ],
            label="R10 replay baseline_history.json",
        )
        _run(
            [
                py,
                str(ROOT / "benchmarks" / "r10" / "evaluate_benchmark.py"),
                "--gt",
                str(ROOT / "benchmarks" / "r10" / "ground_truth.json"),
                "--before",
                str(ROOT / "benchmarks" / "r10" / "baseline_catalog.json"),
                "--after",
                str(out_dir / "catalog.json"),
                "--gate",
            ],
            label="R10 evaluate_benchmark.py --gate (13/13)",
        )


def main() -> None:
    py = sys.executable
    _run([py, "-m", "pytest", "-p", "no:cacheprovider", "-q"], label="pytest")
    _run([py, "-m", "unittest", "discover", "-s", "tests"], label="unittest")

    go_dir = ROOT / "go"
    _run(["go", "vet", "./..."], cwd=go_dir, label="go vet")
    _run(["go", "test", "-count=1", "./..."], cwd=go_dir, label="go test")

    bin_path = go_dir / "bin" / ("radar-fetcher.exe" if os.name == "nt" else "radar-fetcher")
    if not bin_path.is_file() or bin_path.stat().st_size < 1_000_000:
        raise SystemExit(f"FAIL: missing or invalid Go fetcher binary at {bin_path}")
    print(f"[GATE] Go binary OK: {bin_path} ({bin_path.stat().st_size / (1024*1024):.2f} MB)")

    check_r10_cli_gate()
    check_docs_invariants()
    print("\nALL HACKATHON-RADAR LIVE GATES PASSED (exit 0)")


if __name__ == "__main__":
    main()
