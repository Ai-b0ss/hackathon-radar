"""Self-hosted Crawl4AI REST Tier-4 FetchProvider (Class D, $0) (R04 §3 & §8.1).

Uses CRAWL4AI_BASE_URL Docker REST API (POST /crawl) without adding heavy browser
dependencies to base requirements.txt.
"""
from __future__ import annotations

import os
import time
from typing import Sequence

import requests

from providers.quality import public_url, validate_fetched_document
from providers.types import BillingClass, FetchDocument, FetchRequest, QuotaSnapshot


class Crawl4AIRestProvider:
    name = "crawl4ai"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    tier = 4
    supports_batch = True

    def __init__(self, *, base_url: str | None = None, max_urls_per_run: int = 15, session_factory=requests.Session):
        self._base_url = (base_url if base_url is not None else os.environ.get("CRAWL4AI_BASE_URL", "")).strip().rstrip("/")
        self._max_urls = max(0, min(30, max_urls_per_run))
        self._session_factory = session_factory
        self._attempted = 0
        self._ok = 0
        self._errors: dict[str, int] = {}
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="disabled",
            reason="base_url_missing",
            period_key="unmetered",
            unit_name="requests",
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self._base_url:
            self._snapshot.status = "disabled"
            self._snapshot.reason = "base_url_missing"
            return self._snapshot
        self._snapshot.status = "ready"
        self._snapshot.reason = None
        self._snapshot.daily_budget = float(min(self._max_urls, 5) if mode == "smoke" else self._max_urls)
        return self._snapshot

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        return self.fetch_batch([req])[0]

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        if not reqs:
            return []
        if self._snapshot.status not in ("ready", "checked", "partial"):
            return [
                FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="budget_exhausted", retryable=True, error="crawl4ai_disabled")
                for r in reqs
            ]

        remaining_cap = max(0, int(self._snapshot.daily_budget) - self._attempted)
        valid = [r for r in reqs if public_url(r.url)][:remaining_cap]
        out_map: dict[str, FetchDocument] = {}

        if valid:
            self._attempted += len(valid)
            t0 = time.monotonic()
            try:
                with self._session_factory() as sess:
                    sess.trust_env = False
                    resp = sess.post(
                        f"{self._base_url}/crawl",
                        json={
                            "urls": [r.url for r in valid],
                            "browser_config": {"headless": True},
                            "crawler_config": {"page_timeout": 20000},
                        },
                        timeout=(5, 45),
                        allow_redirects=False,
                    )
                lat_ms = int((time.monotonic() - t0) * 1000)
                if resp.status_code != 200:
                    k = f"HTTP_{resp.status_code}"
                    self._errors[k] = self._errors.get(k, 0) + 1
                    for r in valid:
                        out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="http_error", http_status=resp.status_code, latency_ms=lat_ms, retryable=True, error=k)
                else:
                    payload = resp.json()
                    rows = payload.get("results") if isinstance(payload, dict) else []
                    by_url = {str(it.get("url") or ""): it for it in (rows or []) if isinstance(it, dict)}
                    for r in valid:
                        it = by_url.get(r.url)
                        md = ""
                        if isinstance(it, dict):
                            mobj = it.get("markdown")
                            if isinstance(mobj, dict):
                                md = str(mobj.get("raw_markdown") or mobj.get("fit_markdown") or "")
                            elif isinstance(mobj, str):
                                md = mobj
                        if not it or not it.get("success") or not md.strip():
                            out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="empty", latency_ms=lat_ms, retryable=True, error="crawl4ai_empty")
                            continue
                        doc = FetchDocument(
                            url=r.url,
                            final_url=r.url,
                            provider=self.name,
                            status="ok",
                            content=md[: r.max_chars],
                            http_status=int(it.get("status_code") or 200),
                            latency_ms=lat_ms,
                            tier_used="tier4_crawl4ai",
                        )
                        doc = validate_fetched_document(doc)
                        if doc.status == "ok":
                            self._ok += 1
                        out_map[r.url] = doc
            except Exception as exc:
                lat_ms = int((time.monotonic() - t0) * 1000)
                k = type(exc).__name__
                self._errors[k] = self._errors.get(k, 0) + 1
                for r in valid:
                    out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="network_error", latency_ms=lat_ms, retryable=True, error=k)

        return [
            out_map.get(
                r.url,
                FetchDocument(
                    url=r.url,
                    final_url=r.url,
                    provider=self.name,
                    status="http_error" if not public_url(r.url) else "budget_exhausted",
                    retryable=public_url(r.url),
                    error="unsafe_url" if not public_url(r.url) else "run_cap_reached",
                ),
            )
            for r in reqs
        ]

    def report(self) -> QuotaSnapshot:
        self._snapshot.attempted_units = float(self._attempted)
        self._snapshot.confirmed_units = float(self._ok)
        self._snapshot.errors = dict(self._errors)
        if self._snapshot.status == "ready":
            self._snapshot.status = "partial" if self._errors else "checked"
        return self._snapshot
