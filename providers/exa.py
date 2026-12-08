"""Exa Semantic Search & Contents providers (Class B: costDollars.total + monthly QuotaLedger) (R04)."""
from __future__ import annotations

import os
import time
from decimal import Decimal
from typing import Sequence

import requests

from providers.quality import public_url, validate_fetched_document
from providers.quota import PessimisticBudget, QuotaLedger, QuotaLedgerError, compute_monthly_daily_budget, redact_secrets
from providers.types import (
    BillingClass,
    FetchDocument,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchQuery,
)

EXA_BASE = "https://api.exa.ai"
EXA_MONTHLY_USD_HARD_CAP = Decimal("9.50")  # Out of $10/month free Starter tier
EXA_DAILY_USD_HARD_CAP = Decimal("0.35")
EXA_LITE_SEARCH_EST_USD = Decimal("0.004")  # $4/1000
EXA_CONTENT_EST_USD = Decimal("0.001")      # $1/1000


class _ExaSharedState:
    def __init__(self, ledger: QuotaLedger, api_key: str | None = None, daily_usd_cap: Decimal | None = None, session_factory=requests.Session):
        self.ledger = ledger
        self._key = (api_key if api_key is not None else os.environ.get("EXA_API_KEY", "")).strip()
        env_cap = os.environ.get("EXA_DAILY_USD_CAP", str(EXA_DAILY_USD_HARD_CAP)).strip()
        try:
            req_cap = daily_usd_cap if daily_usd_cap is not None else Decimal(env_cap)
        except Exception:
            req_cap = EXA_DAILY_USD_HARD_CAP
        self._daily_cap = max(Decimal("0"), min(EXA_DAILY_USD_HARD_CAP, req_cap))
        self._session_factory = session_factory
        self.budget: PessimisticBudget | None = None
        self.period_key = ""
        self._preflighted = False
        self.snapshot = QuotaSnapshot(
            provider="exa",
            billing_class=BillingClass.PER_CALL_COST_LEDGER,
            status="disabled",
            unit_name="usd",
            monthly_or_total_limit=float(EXA_MONTHLY_USD_HARD_CAP),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if self._preflighted:
            return self.snapshot
        self._preflighted = True
        self.period_key = utc_today[:7]
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self.snapshot.status = "disabled"
            self.snapshot.reason = "key_missing_or_mode_disabled"
            self.snapshot.period_key = self.period_key
            return self.snapshot
        try:
            used_att, _ = self.ledger.get_usage("exa", self.period_key)
        except QuotaLedgerError as exc:
            self.snapshot.status = "blocked"
            self.snapshot.reason = str(exc)
            self.snapshot.period_key = self.period_key
            return self.snapshot

        rem = max(Decimal("0"), EXA_MONTHLY_USD_HARD_CAP - used_att)
        daily = compute_monthly_daily_budget(
            remaining=rem,
            safety_buffer=Decimal("0"),
            daily_max=self._daily_cap,
            utc_today_iso=utc_today,
            mode=mode,
            smoke_cap=Decimal("0.04"),
        )
        self.budget = PessimisticBudget(daily_budget=daily, min_interval_sec=0.15)
        self.snapshot = QuotaSnapshot(
            provider="exa",
            billing_class=BillingClass.PER_CALL_COST_LEDGER,
            status="ready" if daily >= EXA_CONTENT_EST_USD else "budget_exhausted",
            period_key=self.period_key,
            unit_name="usd",
            monthly_or_total_limit=float(EXA_MONTHLY_USD_HARD_CAP),
            used_before_run=float(used_att),
            daily_budget=float(daily),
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


class ExaSearchProvider:
    name = "exa"
    billing_class = BillingClass.PER_CALL_COST_LEDGER
    supported_intents = ("semantic", "broad")

    def __init__(self, shared: _ExaSharedState):
        self.shared = shared

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return []
        if not self.shared.budget.reserve(EXA_LITE_SEARCH_EST_USD):
            return []
        self.shared.ledger.record("exa", self.shared.period_key, "usd", EXA_MONTHLY_USD_HARD_CAP, attempted_delta=EXA_LITE_SEARCH_EST_USD)
        self.shared.ledger.save()

        payload: dict = {
            "query": query.text,
            "type": "lite",
            "numResults": min(10, max(1, query.max_results)),
            "userLocation": query.country.upper(),
        }
        if query.published_after:
            payload["startPublishedDate"] = f"{query.published_after[:10]}T00:00:00Z"
        if query.site:
            payload["includeDomains"] = [query.site]

        try:
            with self.shared._session_factory() as sess:
                sess.trust_env = False
                resp = sess.post(
                    f"{EXA_BASE}/search",
                    json=payload,
                    headers={"x-api-key": self.shared._key},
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
            actual_cost = Decimal(str((data.get("costDollars") or {}).get("total", EXA_LITE_SEARCH_EST_USD)))
            self.shared.budget.confirm(actual_cost)
            self.shared.ledger.record("exa", self.shared.period_key, "usd", EXA_MONTHLY_USD_HARD_CAP, confirmed_delta=actual_cost)
            self.shared.ledger.save()

            hits: list[SearchHit] = []
            for idx, r in enumerate(results, 1):
                u = str(r.get("url") or "")
                if not public_url(u):
                    continue
                pub = str(r.get("publishedDate") or "")[:10] or None
                text = str(r.get("text") or "")
                highlights = " ".join(str(x) for x in (r.get("highlights") or []))
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(r.get("title") or "")[:220],
                        snippet=(highlights or text)[:2500],
                        provider=self.name,
                        rank=idx,
                        published=pub,
                        raw_content=text[:12000] or None,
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


class ExaContentsProvider:
    name = "exa_contents"
    billing_class = BillingClass.PER_CALL_COST_LEDGER
    tier = 3
    supports_batch = True

    def __init__(self, shared: _ExaSharedState):
        self.shared = shared

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        return self.shared.preflight(mode, utc_today)

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        return self.fetch_batch([req])[0]

    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]:
        if not reqs:
            return []
        if self.shared.budget is None or self.shared.snapshot.status not in ("ready", "checked", "partial"):
            return [
                FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="budget_exhausted", retryable=True, error="exa_unavailable")
                for r in reqs
            ]

        out_map: dict[str, FetchDocument] = {}
        valid = [r for r in reqs if public_url(r.url)]
        for i in range(0, len(valid), 10):
            chunk = valid[i : i + 10]
            est_cost = EXA_CONTENT_EST_USD * Decimal(len(chunk))
            if not self.shared.budget.reserve(est_cost):
                for r in chunk:
                    out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="budget_exhausted", retryable=True, error="budget_exhausted")
                continue
            self.shared.ledger.record("exa", self.shared.period_key, "usd", EXA_MONTHLY_USD_HARD_CAP, attempted_delta=est_cost)
            self.shared.ledger.save()
            t0 = time.monotonic()
            try:
                with self.shared._session_factory() as sess:
                    sess.trust_env = False
                    resp = sess.post(
                        f"{EXA_BASE}/contents",
                        json={"urls": [r.url for r in chunk], "text": {"maxCharacters": 12000}},
                        headers={"x-api-key": self.shared._key},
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
                actual = Decimal(str((data.get("costDollars") or {}).get("total", est_cost)))
                self.shared.budget.confirm(actual)
                self.shared.ledger.record("exa", self.shared.period_key, "usd", EXA_MONTHLY_USD_HARD_CAP, confirmed_delta=actual)
                self.shared.ledger.save()
                by_url = {str(it.get("url") or ""): it for it in (data.get("results") or []) if isinstance(it, dict)}
                for r in chunk:
                    it = by_url.get(r.url)
                    if not it or not str(it.get("text") or "").strip():
                        out_map[r.url] = FetchDocument(url=r.url, final_url=r.url, provider=self.name, status="empty", latency_ms=lat_ms, retryable=True, error="exa_empty")
                        continue
                    doc = FetchDocument(
                        url=r.url,
                        final_url=r.url,
                        provider=self.name,
                        status="ok",
                        title=str(it.get("title") or "")[:220],
                        content=str(it.get("text") or "")[: r.max_chars],
                        http_status=200,
                        latency_ms=lat_ms,
                        tier_used="tier3_exa_contents",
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
