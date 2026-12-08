"""Tavily Search & Extract providers (Class A-Lite: mandatory GET /usage preflight, hard 1000 cap) (R04)."""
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

TAVILY_BASE = "https://api.tavily.com"
TAVILY_FREE_LIMIT = Decimal("1000")
TAVILY_SAFETY_BUFFER = Decimal("50")
TAVILY_DAILY_HARD_CAP = Decimal("35")


class _TavilySharedState:
    """Shares a single fail-closed GET /usage verification and PessimisticBudget across Search & Extract."""

    def __init__(self, api_key: str | None = None, daily_max: int | None = None, session_factory=requests.Session):
        self._key = (api_key if api_key is not None else os.environ.get("TAVILY_API_KEY", "")).strip()
        env_cap = os.environ.get("TAVILY_DAILY_MAX", str(int(TAVILY_DAILY_HARD_CAP))).strip()
        try:
            req_cap = Decimal(str(daily_max if daily_max is not None else int(env_cap)))
        except ValueError:
            req_cap = TAVILY_DAILY_HARD_CAP
        self._daily_max = max(Decimal("0"), min(TAVILY_DAILY_HARD_CAP, req_cap))
        self._session_factory = session_factory
        self.budget: PessimisticBudget | None = None
        self._preflighted = False
        self.snapshot = QuotaSnapshot(
            provider="tavily",
            billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
            status="disabled",
            reason="not_initialized",
            monthly_or_total_limit=float(TAVILY_FREE_LIMIT),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if self._preflighted:
            return self.snapshot
        self._preflighted = True
        period_key = utc_today[:7]
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self.snapshot = QuotaSnapshot(
                provider="tavily",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="disabled",
                reason="key_missing_or_mode_disabled",
                period_key=period_key,
                monthly_or_total_limit=float(TAVILY_FREE_LIMIT),
            )
            return self.snapshot

        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    f"{TAVILY_BASE}/usage",
                    headers={"Authorization": f"Bearer {self._key}"},
                    timeout=(5, 15),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self.snapshot = QuotaSnapshot(
                    provider="tavily",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason=f"usage_api_http_{resp.status_code}",
                    period_key=period_key,
                )
                return self.snapshot
            data = resp.json()
            account = data.get("account") if isinstance(data, dict) else None
            if not isinstance(account, dict) or "plan_limit" not in account and "total_limit" not in account:
                self.snapshot = QuotaSnapshot(
                    provider="tavily",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason="usage_schema_missing",
                    period_key=period_key,
                )
                return self.snapshot

            total_limit = Decimal(str(account.get("total_limit", account.get("plan_limit"))))
            total_usage = Decimal(str(account.get("total_usage", account.get("plan_usage", 0))))
            if not total_limit.is_finite() or not total_usage.is_finite() or total_usage < 0:
                raise ValueError("invalid_usage_numbers")
            # Fail-closed guard (R04 §5.1): reject paid/upgraded plans!
            if total_limit > TAVILY_FREE_LIMIT:
                self.snapshot = QuotaSnapshot(
                    provider="tavily",
                    billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                    status="blocked",
                    reason="non_free_plan_detected",
                    period_key=period_key,
                    monthly_or_total_limit=float(total_limit),
                    used_before_run=float(total_usage),
                )
                return self.snapshot

            remaining = max(Decimal("0"), total_limit - total_usage)
            daily = compute_monthly_daily_budget(
                remaining=remaining,
                safety_buffer=TAVILY_SAFETY_BUFFER,
                daily_max=self._daily_max,
                utc_today_iso=utc_today,
                mode=mode,
                smoke_cap=Decimal("5"),
            )
            self.budget = PessimisticBudget(daily_budget=daily, min_interval_sec=0.65)
            self.snapshot = QuotaSnapshot(
                provider="tavily",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="ready" if daily > 0 else "budget_exhausted",
                period_key=period_key,
                unit_name="credits",
                monthly_or_total_limit=float(total_limit),
                used_before_run=float(total_usage),
                daily_budget=float(daily),
            )
            return self.snapshot
        except Exception as exc:
            self.snapshot = QuotaSnapshot(
                provider="tavily",
                billing_class=BillingClass.LIVE_USAGE_FREE_PLAN,
                status="blocked",
                reason=redact_secrets(f"usage_unverified:{type(exc).__name__}", [self._key]),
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


class TavilySearchProvider:
    name = "tavily"
    billing_class = BillingClass.LIVE_USAGE_FREE_PLAN
    supported_intents = ("broad", "domain", "news")

    def __init__(self, shared: _TavilySharedState | None = None, api_key: str | None = None, session_factory=requests.Session):
        self.shared = shared or _TavilySharedState(api_key=api_key, session_factory=session_factory)

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return []
        if not self.shared.budget.reserve(Decimal("1")):
            return []

        payload: dict = {
            "query": query.text,
            "topic": "general",
            "search_depth": "basic",
            "time_range": "month",
            "max_results": min(20, max(1, query.max_results)),
            "include_usage": True,
        }
        if query.country.upper() == "RU":
            payload["country"] = "russia"
        if query.site:
            payload["include_domains"] = [query.site]

        try:
            with self.shared._session_factory() as sess:
                sess.trust_env = False
                resp = sess.post(
                    f"{TAVILY_BASE}/search",
                    json=payload,
                    headers={"Authorization": f"Bearer {self.shared._key}"},
                    timeout=(5, 25),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self.shared.budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return []
            data = resp.json()
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list):
                self.shared.budget.record_error("invalid_results")
                return []
            self.shared.budget.confirm(Decimal("1"))
            hits: list[SearchHit] = []
            for idx, r in enumerate(results, 1):
                u = str(r.get("url") or "")
                if not public_url(u):
                    continue
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(r.get("title") or "")[:220],
                        snippet=str(r.get("content") or "")[:2500],
                        provider=self.name,
                        rank=idx,
                        raw_content=str(r.get("raw_content") or "")[:12000] or None,
                        score=float(r["score"]) if isinstance(r.get("score"), (int, float)) else None,
                    )
                )
            self.shared.snapshot.candidates += len(hits)
            return hits
        except Exception as exc:
            self.shared.budget.record_error(redact_secrets(type(exc).__name__, [self.shared._key]))
            return []

    def report(self) -> QuotaSnapshot:
        return self.shared.report()


class TavilyExtractProvider:
    """Tavily /extract Tier-3 batch fetcher (5 URLs = 1 credit; validates failed_results[])."""

    name = "tavily_extract"
    billing_class = BillingClass.LIVE_USAGE_FREE_PLAN
    tier = 3
    supports_batch = True

    def __init__(self, shared: _TavilySharedState | None = None, api_key: str | None = None, session_factory=requests.Session):
        self.shared = shared or _TavilySharedState(api_key=api_key, session_factory=session_factory)

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        return self.fetch_batch([req])[0]

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        if not reqs:
            return []
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return [
                FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="budget_exhausted", retryable=True, error="tavily_unavailable")
                for r in reqs
            ]

        out_map: dict[str, FetchDocument] = {}
        valid = [r for r in reqs if public_url(r.url)]
        for i in range(0, len(valid), 5):
            chunk = valid[i : i + 5]
            if not self.shared.budget.reserve(Decimal("1")):
                for r in chunk:
                    out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="budget_exhausted", retryable=True, error="budget_exhausted")
                continue
            t0 = time.monotonic()
            try:
                with self.shared._session_factory() as sess:
                    sess.trust_env = False
                    resp = sess.post(
                        f"{TAVILY_BASE}/extract",
                        json={
                            "urls": [r.url for r in chunk],
                            "extract_depth": "basic",
                            "format": "markdown",
                            "include_usage": True,
                        },
                        headers={"Authorization": f"Bearer {self.shared._key}"},
                        timeout=(5, 30),
                        allow_redirects=False,
                    )
                lat_ms = int((time.monotonic() - t0) * 1000)
                if resp.status_code != 200:
                    self.shared.budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                    for r in chunk:
                        out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="http_error", http_status=resp.status_code, latency_ms=lat_ms, retryable=True, error=f"HTTP_{resp.status_code}")
                    continue
                data = resp.json()
                self.shared.budget.confirm(Decimal("1"))
                failed_urls = {
                    str(f.get("url") or "")
                    for f in (data.get("failed_results") or [])
                    if isinstance(f, dict)
                }
                by_url = {
                    str(item.get("url") or ""): item
                    for item in (data.get("results") or [])
                    if isinstance(item, dict)
                }
                for r in chunk:
                    if r.url in failed_urls or r.url not in by_url:
                        out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="empty", latency_ms=lat_ms, retryable=True, error="tavily_extract_failed")
                        continue
                    item = by_url[r.url]
                    raw_c = str(item.get("raw_content") or "")[: r.max_chars]
                    doc = FetchDocument(
                        url=r.url,
                        final_url=r.url,
                        provider=self.name,
                        status="ok",
                        content=raw_c,
                        http_status=200,
                        latency_ms=lat_ms,
                        tier_used="tier3_tavily_extract",
                    )
                    out_map[r.url] = validate_fetched_document(doc)
            except Exception as exc:
                lat_ms = int((time.monotonic() - t0) * 1000)
                err_name = redact_secrets(type(exc).__name__, [self.shared._key])
                self.shared.budget.record_error(err_name)
                for r in chunk:
                    out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="network_error", latency_ms=lat_ms, retryable=True, error=err_name)

        return [
            out_map.get(r.url, FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="http_error", retryable=False, error="unsafe_url"))
            for r in reqs
        ]

    def report(self) -> QuotaSnapshot:
        return self.shared.report()
