"""Keenable Search & Fetch providers wrapping keenable_provider.py (Class A).

Strictly preserves Ziza's 20,000 credit reserve (FREE=100_000, TARGET=80_000, RESERVE=20_000)
and all fail-closed billing/usage verification invariants.
"""
from __future__ import annotations

import datetime as dt
import os
import time
from typing import Sequence

import keenable_provider as keen
from providers.quality import public_url, validate_fetched_document
from providers.types import (
    BillingClass,
    FetchDocument,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchQuery,
)


class _KeenableSharedState:
    """Shares a single verified keenable_provider.Client across Search and Fetch tiers."""

    def __init__(self, api_key: str | None = None):
        self._key = (api_key if api_key is not None else os.environ.get("KEENABLE_API_KEY", "")).strip()
        self.client: keen.Client | None = None
        self.budget_info: dict = {}
        self.snapshot = QuotaSnapshot(
            provider="keenable",
            billing_class=BillingClass.LIVE_BILLING_AND_PROOF,
            status="disabled",
            reason="not_initialized",
            monthly_or_total_limit=float(keen.TARGET),
            reserve=float(keen.RESERVE),
        )
        self._preflighted = False

    @classmethod
    def from_existing(cls, context: dict) -> "_KeenableSharedState":
        """Adopt an already-verified keen.Client from keenable_provider.collect() (DEF-07).

        Guarantees strictly ONE /billing + /usage preflight and ONE shared Client/DAILY_MAX
        budget across Keenable search discovery and Tier-3 FetchCascade within a single run.
        """
        inst = cls(api_key="")
        inst._preflighted = True
        client = context.get("client")
        budget = dict(context.get("budget") or {})
        stats = dict(context.get("stats") or {})
        inst.client = client
        inst.budget_info = budget

        raw_status = str(stats.get("status") or "disabled")
        period_key = (
            f"{budget['period_start']}..{budget['period_end']}"
            if budget.get("period_start") and budget.get("period_end")
            else ""
        )
        if client is not None and client.budget > 0 and not client.stopped and client.attempted < client.budget:
            snap_status = "ready"
        elif client is not None and (client.budget <= 0 or client.attempted >= client.budget):
            snap_status = "budget_exhausted"
        else:
            snap_status = raw_status

        rep = client.report() if client is not None else {}
        inst.snapshot = QuotaSnapshot(
            provider="keenable",
            billing_class=BillingClass.LIVE_BILLING_AND_PROOF,
            status=snap_status,
            reason=stats.get("reason"),
            period_key=period_key,
            unit_name="credits",
            monthly_or_total_limit=float(keen.TARGET),
            reserve=float(keen.RESERVE),
            used_before_run=float(budget.get("account_used_estimate", 0)),
            daily_budget=float(budget.get("daily_budget", 0)),
            attempted_units=float(rep.get("attempted_units", stats.get("attempted_units", 0))),
            confirmed_units=float(rep.get("confirmed_free_credits", stats.get("confirmed_free_credits", 0))),
            candidates=int(stats.get("unique_candidates", 0)),
            errors=dict(rep.get("errors", stats.get("errors") or {})),
            stop_reason=rep.get("stop_reason", stats.get("stop_reason")),
        )
        return inst

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if self._preflighted:
            return self.snapshot
        self._preflighted = True
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self.snapshot = QuotaSnapshot(
                provider="keenable",
                billing_class=BillingClass.LIVE_BILLING_AND_PROOF,
                status="disabled",
                reason="key_missing_or_mode_disabled",
                monthly_or_total_limit=float(keen.TARGET),
                reserve=float(keen.RESERVE),
            )
            return self.snapshot

        today_date = dt.date.fromisoformat(utc_today[:10])
        start, end = keen.period(today_date)
        eff_mode = "smoke" if mode == "smoke" else "daily"
        try:
            billing = keen.read_free_api(self._key, "/billing")
            usage = keen.read_free_api(self._key, "/usage", {"from": str(start), "to": str(today_date)})
            budget = keen.plan(billing, usage, today_date, eff_mode)
        except Exception as exc:
            self.snapshot = QuotaSnapshot(
                provider="keenable",
                billing_class=BillingClass.LIVE_BILLING_AND_PROOF,
                status="blocked",
                reason=f"billing_or_usage_unverified:{type(exc).__name__}",
                period_key=f"{start}..{end}",
                monthly_or_total_limit=float(keen.TARGET),
                reserve=float(keen.RESERVE),
            )
            return self.snapshot

        self.budget_info = budget
        self.client = keen.Client(self._key, budget["daily_budget"])
        st = "ready" if budget["daily_budget"] > 0 else "budget_exhausted"
        self.snapshot = QuotaSnapshot(
            provider="keenable",
            billing_class=BillingClass.LIVE_BILLING_AND_PROOF,
            status=st,
            period_key=f"{start}..{end}",
            unit_name="credits",
            monthly_or_total_limit=float(keen.TARGET),
            reserve=float(keen.RESERVE),
            used_before_run=float(budget.get("account_used_estimate", 0)),
            daily_budget=float(budget.get("daily_budget", 0)),
        )
        return self.snapshot

    def report(self) -> QuotaSnapshot:
        if self.client is not None:
            rep = self.client.report()
            self.snapshot.attempted_units = float(rep["attempted_units"])
            self.snapshot.confirmed_units = float(rep["confirmed_free_credits"])
            self.snapshot.errors = dict(rep["errors"])
            self.snapshot.stop_reason = rep["stop_reason"]
            if self.snapshot.status == "ready":
                if self.client.budget <= 0:
                    self.snapshot.status = "budget_exhausted"
                else:
                    self.snapshot.status = "partial" if (rep["errors"] or rep["stop_reason"]) else "checked"
        return self.snapshot


class KeenableSearchProvider:
    name = "keenable"
    billing_class = BillingClass.LIVE_BILLING_AND_PROOF
    supported_intents = ("broad", "domain", "news")

    def __init__(self, shared: _KeenableSharedState | None = None, api_key: str | None = None):
        self.shared = shared or _KeenableSharedState(api_key=api_key)

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self.shared.client is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return []
        job: dict = {"query": query.text}
        if query.site:
            job["site"] = query.site
        if query.published_after:
            job["published_after"] = query.published_after
        raw_hits = self.shared.client.search(job)
        out: list[SearchHit] = []
        for idx, h in enumerate(raw_hits, 1):
            url = str(h.get("url") or "")
            if not public_url(url):
                continue
            title = str(h.get("title") or "")[:220]
            snippet = " ".join(str(h.get(k) or "") for k in ("description", "snippet"))[:2500]
            pub = str(h.get("published_at") or "")[:10] or None
            out.append(SearchHit(url=url, title=title, snippet=snippet, provider=self.name, rank=idx, published=pub))
        self.shared.snapshot.candidates += len(out)
        return out

    def report(self) -> QuotaSnapshot:
        return self.shared.report()


class KeenableFetchProvider:
    name = "keenable"
    billing_class = BillingClass.LIVE_BILLING_AND_PROOF
    tier = 3
    supports_batch = True

    def __init__(self, shared: _KeenableSharedState | None = None, api_key: str | None = None):
        self.shared = shared or _KeenableSharedState(api_key=api_key)

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        docs = self.fetch_batch([req])
        return docs[0]

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        if not reqs:
            return []
        if (
            self.shared.client is None
            or self.shared.client.stopped
            or self.shared.client.attempted >= self.shared.client.budget
            or self.shared.snapshot.status not in ("ready", "checked", "partial")
        ):
            return [
                FetchDocument(
                    url=r.url,
                    final_url=r.url,
                    provider=self.name,
                    status="budget_exhausted",
                    retryable=True,
                    error="keenable_unavailable",
                )
                for r in reqs
            ]

        results_by_url: dict[str, FetchDocument] = {}
        # R03/R04 fix: batch size <= 5 URLs with 45s timeout inside keenable_provider.Client.
        batch_size = keen.FETCH_BATCH_SIZE
        valid_reqs = [r for r in reqs if public_url(r.url)]
        for i in range(0, len(valid_reqs), batch_size):
            chunk = valid_reqs[i : i + batch_size]
            t0 = time.monotonic()
            pages = self.shared.client.fetch([r.url for r in chunk])
            lat_ms = int((time.monotonic() - t0) * 1000)
            by_url = {str(p.get("url") or ""): p for p in pages if isinstance(p, dict)}
            for r in chunk:
                page = by_url.get(r.url)
                if page and isinstance(page.get("content"), str) and page["content"].strip():
                    doc = FetchDocument(
                        url=r.url,
                        final_url=str(page.get("url") or r.url),
                        provider=self.name,
                        status="ok",
                        title=str(page.get("title") or "")[:220],
                        content=page["content"][: r.max_chars],
                        http_status=200,
                        latency_ms=lat_ms,
                        tier_used="tier3_keenable_fetch",
                    )
                    results_by_url[r.url] = validate_fetched_document(doc)
                else:
                    results_by_url[r.url] = FetchDocument(
                        url=r.url,
                        final_url=r.url,
                        provider=self.name,
                        status="empty",
                        latency_ms=lat_ms,
                        retryable=True,
                        error="keenable_no_content",
                    )

        return [
            results_by_url.get(
                r.url,
                FetchDocument(
                    url=r.url,
                    final_url=r.url,
                    provider=self.name,
                    status="http_error",
                    retryable=False,
                    error="unsafe_url",
                ),
            )
            for r in reqs
        ]

    def report(self) -> QuotaSnapshot:
        return self.shared.report()
