"""Optional Tier-2b free fallback reader via https://markdown.new/ (R03 §3.2).

Used selectively on Cloudflare-blocked pages or when r.jina.ai returns 429.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Sequence

import requests

from providers.quality import public_url, validate_fetched_document
from providers.types import BillingClass, FetchDocument, FetchRequest, QuotaSnapshot

MARKDOWN_NEW_BASE = "https://markdown.new/"


class MarkdownNewReaderProvider:
    name = "markdown_new"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    tier = 2
    supports_batch = False

    def __init__(self, *, enabled: bool | None = None, max_urls_per_run: int = 12, session_factory=requests.Session):
        env_en = os.environ.get("MARKDOWN_NEW_ENABLED", "true").strip().lower() not in ("0", "false", "no")
        self.enabled = env_en if enabled is None else enabled
        self.max_urls = max(0, min(20, max_urls_per_run))
        self._session_factory = session_factory
        self._lock = threading.Lock()
        self._attempted = 0
        self._ok = 0
        self._errors: dict[str, int] = {}
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if self.enabled else "disabled",
            period_key="unmetered",
            unit_name="requests",
            daily_budget=float(self.max_urls),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        self._snapshot.status = "ready" if self.enabled else "disabled"
        self._snapshot.daily_budget = float(min(self.max_urls, 5) if mode == "smoke" else self.max_urls)
        return self._snapshot

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        if not self.enabled or not public_url(req.url):
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error="disabled_or_unsafe")
        with self._lock:
            if self._attempted >= int(self._snapshot.daily_budget):
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error="run_cap_reached")
            self._attempted += 1

        t0 = time.monotonic()
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(MARKDOWN_NEW_BASE + req.url, timeout=(6, 20), allow_redirects=False)
            lat_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code != 200:
                with self._lock:
                    k = f"HTTP_{resp.status_code}"
                    self._errors[k] = self._errors.get(k, 0) + 1
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", http_status=resp.status_code, latency_ms=lat_ms, retryable=True, error=f"HTTP_{resp.status_code}")

            doc = FetchDocument(
                url=req.url,
                final_url=req.url,
                provider=self.name,
                status="ok",
                content=(resp.text or "")[: req.max_chars],
                http_status=200,
                latency_ms=lat_ms,
                tier_used="tier2b_markdown_new",
            )
            doc = validate_fetched_document(doc, require_cyrillic_for_ru=True)
            if doc.status == "ok":
                with self._lock:
                    self._ok += 1
            return doc
        except Exception as exc:
            lat_ms = int((time.monotonic() - t0) * 1000)
            with self._lock:
                self._errors[type(exc).__name__] = self._errors.get(type(exc).__name__, 0) + 1
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="network_error", latency_ms=lat_ms, retryable=True, error=type(exc).__name__)

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        return [self.fetch_one(r) for r in reqs]

    def report(self) -> QuotaSnapshot:
        self._snapshot.attempted_units = float(self._attempted)
        self._snapshot.confirmed_units = float(self._ok)
        self._snapshot.errors = dict(self._errors)
        if self.enabled and self._snapshot.status == "ready":
            self._snapshot.status = "checked"
        return self._snapshot
