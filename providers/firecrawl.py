"""Firecrawl v2 Scrape & Search providers (Class A-Lite: mandatory /v2/team/credit-usage preflight) (R04)."""
from __future__ import annotations

import os
import time
from decimal import Decimal
from typing import Sequence

import requests

from providers.quality import public_url, validate_fetched_document
from providers.quota import PessimisticBudget, compute_monthly_daily_budget, redact_secrets
from providers.types import (
    BillingClass,
    FetchDocument,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchQuery,
)

FIRECRAWL_BASE = "https://api.firecrawl.dev/v2"
FIRECRAWL_FREE_LIMIT = Decimal("1000")
FIRECRAWL_SAFETY_BUFFER = Decimal("50")
FIRECRAWL_DAILY_HARD_CAP = Decimal("30")


class _FirecrawlSharedState:
    def __init__(self, api_key: str | None = None, daily_max: int | None = None, session_factory=requests.Session):
        self._key = (api_key if api_key is not None else os.environ.get("FIRECRAWL_API_KEY", "")).strip()
        env_cap = os.environ.get("FIRECRAWL_DAILY_MAX", str(int(FIRECRAWL_DAILY_HARD_CAP))).strip()
        try:
            req_cap = Decimal(str(daily_max if daily_max is not None else int(env_cap)))
        except ValueError:
            req_cap = FIRECRAWL_DAILY_HARD_CAP
        self._daily_max = max(Decimal("0"), min(FIRECRAWL_DAILY_HARD_CAP, req_cap))
        self._session_factory = session_factory
        self.budget: PessimisticBudget | None = None
        self._preflighted = False
        self.snapshot = QuotaSnapshot(
            provider="firecrawl",
            billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
            status="disabled",
            monthly_or_total_limit=float(FIRECRAWL_FREE_LIMIT),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if self._preflighted:
            return self.snapshot
        self._preflighted = True
        period_key = utc_today[:7]
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self.snapshot = QuotaSnapshot(
                provider="firecrawl",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="disabled",
                reason="key_missing_or_mode_disabled",
                period_key=period_key,
                monthly_or_total_limit=float(FIRECRAWL_FREE_LIMIT),
            )
            return self.snapshot

        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    f"{FIRECRAWL_BASE}/team/credit-usage",
                    headers={"Authorization": f"Bearer {self._key}"},
                    timeout=(5, 15),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self.snapshot = QuotaSnapshot(
                    provider="firecrawl",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason=f"credit_usage_http_{resp.status_code}",
                    period_key=period_key,
                )
                return self.snapshot
            raw = resp.json()
            data = raw.get("data") if isinstance(raw, dict) else None
            if not isinstance(data, dict) or "remainingCredits" not in data or "planCredits" not in data:
                self.snapshot = QuotaSnapshot(
                    provider="firecrawl",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason="credit_usage_schema_missing",
                    period_key=period_key,
                )
                return self.snapshot
            plan_credits = Decimal(str(data["planCredits"]))
            rem_credits = Decimal(str(data["remainingCredits"]))
            if not plan_credits.is_finite() or not rem_credits.is_finite() or rem_credits < 0:
                raise ValueError("invalid_credit_values")
            # Fail-closed: reject non-free plans (> 1000 plan credits)
            if plan_credits > FIRECRAWL_FREE_LIMIT:
                self.snapshot = QuotaSnapshot(
                    provider="firecrawl",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason="non_free_plan_detected",
                    period_key=period_key,
                    monthly_or_total_limit=float(plan_credits),
                )
                return self.snapshot

            daily = compute_monthly_daily_budget(
                remaining=rem_credits,
                safety_buffer=FIRECRAWL_SAFETY_BUFFER,
                daily_max=self._daily_max,
                utc_today_iso=utc_today,
                mode=mode,
                smoke_cap=Decimal("3"),
            )
            self.budget = PessimisticBudget(daily_budget=daily, min_interval_sec=6.2)  # 10 RPM Free tier
            self.snapshot = QuotaSnapshot(
                provider="firecrawl",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="ready" if daily > 0 else "budget_exhausted",
                period_key=period_key,
                unit_name="credits",
                monthly_or_total_limit=float(plan_credits),
                used_before_run=float(max(Decimal("0"), plan_credits - rem_credits)),
                daily_budget=float(daily),
            )
            return self.snapshot
        except Exception as exc:
            self.snapshot = QuotaSnapshot(
                provider="firecrawl",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="blocked",
                reason=redact_secrets(f"credit_usage_unverified:{type(exc).__name__}", [self._key]),
                period_key=period_key,
            )
            return self.snapshot

    def report(self) -> QuotaSnapshot:
        if self.budget is not None:
            self.snapshot.attempted_units = float(self.budget.attempted)
            self.snapshot.confirmed_units = float(self.budget.confirmed)
            self.snapshot.errors = dict(self.budget.errors)
            self.snapshot.stop_reason = self.budget.stopped
            if self.snapshot.status == "ready":
                self.snapshot.status = "partial" if (self.budget.errors or self.budget.stopped) else "checked"
        return self.snapshot


class FirecrawlScrapeProvider:
    """Tier-4 heavy JS/WAF scrape fallback for high-prize RU pages (R04 §3)."""

    name = "firecrawl"
    billing_class = BillingClass.LIVE_USAGE_FREE_PLAN
    tier = 4
    supports_batch = False

    def __init__(self, shared: _FirecrawlSharedState | None = None, api_key: str | None = None, session_factory=requests.Session):
        self.shared = shared or _FirecrawlSharedState(api_key=api_key, session_factory=session_factory)

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        if not public_url(req.url):
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", retryable=False, error="unsafe_url")
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error="firecrawl_unavailable")
        if not self.shared.budget.reserve(Decimal("1")):
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error="budget_exhausted")

        t0 = time.monotonic()
        try:
            with self.shared._session_factory() as sess:
                sess.trust_env = False
                resp = sess.post(
                    f"{FIRECRAWL_BASE}/scrape",
                    json={
                        "url": req.url,
                        "formats": ["markdown"],
                        "onlyMainContent": True,
                        "location": {"country": "RU", "languages": ["ru-RU", "ru"]},
                    },
                    headers={"Authorization": f"Bearer {self.shared._key}"},
                    timeout=(5, 35),
                    allow_redirects=False,
                )
            lat_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code != 200:
                self.shared.budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", http_status=resp.status_code, latency_ms=lat_ms, retryable=True, error=f"HTTP_{resp.status_code}")
            payload = resp.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict):
                self.shared.budget.record_error("invalid_schema")
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="empty", latency_ms=lat_ms, retryable=True, error="invalid_schema")
            self.shared.budget.confirm(Decimal("1"))
            meta = data.get("metadata") or {}
            doc = FetchDocument(
                url=req.url,
                final_url=str(meta.get("sourceURL") or req.url),
                provider=self.name,
                status="ok",
                title=str(meta.get("title") or "")[:220],
                content=str(data.get("markdown") or "")[: req.max_chars],
                http_status=200,
                latency_ms=lat_ms,
                tier_used="tier4_firecrawl",
            )
            return validate_fetched_document(doc)
        except Exception as exc:
            lat_ms = int((time.monotonic() - t0) * 1000)
            err_name = redact_secrets(type(exc).__name__, [self.shared._key])
            self.shared.budget.record_error(err_name)
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="network_error", latency_ms=lat_ms, retryable=True, error=err_name)

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        return [self.fetch_one(r) for r in reqs]

    def report(self) -> QuotaSnapshot:
        return self.shared.report()


class FirecrawlSearchProvider:
    """Firecrawl v2 /search (strictly WITHOUT scrapeOptions to avoid +1 credit/result bleed)."""

    name = "firecrawl_search"
    billing_class = BillingClass.LIVE_USAGE_FREE_PLAN
    supported_intents = ("broad",)

    def __init__(self, shared: _FirecrawlSharedState):
        self.shared = shared

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return []
        if not self.shared.budget.reserve(Decimal("2")):  # 2 credits per 10 results
            return []
        q_text = f"site:{query.site} {query.text}" if query.site else query.text
        try:
            with self.shared._session_factory() as sess:
                sess.trust_env = False
                resp = sess.post(
                    f"{FIRECRAWL_BASE}/search",
                    json={"query": q_text, "limit": min(10, max(1, query.max_results)), "country": query.country.upper()},
                    headers={"Authorization": f"Bearer {self.shared._key}"},
                    timeout=(5, 25),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self.shared.budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return []
            payload = resp.json()
            rows = payload.get("data") if isinstance(payload, dict) else None
            if isinstance(rows, dict):
                rows = rows.get("web")
            if not isinstance(rows, list):
                self.shared.budget.record_error("invalid_schema")
                return []
            self.shared.budget.confirm(Decimal("2"))
            hits: list[SearchHit] = []
            for idx, r in enumerate(rows, 1):
                u = str(r.get("url") or "")
                if not public_url(u):
                    continue
                hits.append(SearchHit(url=u, title=str(r.get("title") or "")[:220], snippet=str(r.get("description") or "")[:2500], provider=self.name, rank=idx))
            self.shared.snapshot.candidates += len(hits)
            return hits
        except Exception as exc:
            self.shared.budget.record_error(redact_secrets(type(exc).__name__, [self.shared._key]))
            return []

    def report(self) -> QuotaSnapshot:
        return self.shared.report()
