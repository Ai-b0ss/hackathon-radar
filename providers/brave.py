"""Brave Search API provider (Class B-HighRisk: card-backed free credit double-lock) (R04).

Brave abolished its cardless free tier in 2025/2026 ($5/mo credit requires a card on file).
Therefore this provider is strictly DISABLED unless ALL 4 locks pass:
1. BRAVE_API_KEY is set
2. BRAVE_ALLOW_CARD_BACKED_FREE_CREDIT == "true"
3. QuotaLedger is uncorrupted
4. Monthly attempted requests < min(cap, 900)
"""
from __future__ import annotations

import os
from decimal import Decimal

import requests

from providers.quality import public_url
from providers.quota import PessimisticBudget, QuotaLedger, QuotaLedgerError, compute_monthly_daily_budget, redact_secrets
from providers.types import BillingClass, QuotaSnapshot, SearchHit, SearchQuery

BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
BRAVE_MONTHLY_HARD_CAP = Decimal("900")   # Leaves 100-req safety margin under $5/1000 credit
BRAVE_DAILY_HARD_CAP = Decimal("30")


class BraveSearchProvider:
    name = "brave"
    billing_class = BillingClass.CARD_BACKED_FREE_CREDIT
    supported_intents = ("broad", "news")

    def __init__(
        self,
        ledger: QuotaLedger,
        *,
        api_key: str | None = None,
        allow_card_backed: bool | None = None,
        daily_max: int | None = None,
        session_factory=requests.Session,
    ):
        self._ledger = ledger
        self._key = (api_key if api_key is not None else os.environ.get("BRAVE_API_KEY", "")).strip()
        env_allow = os.environ.get("BRAVE_ALLOW_CARD_BACKED_FREE_CREDIT", "false").strip().lower() == "true"
        self._allow_card = env_allow if allow_card_backed is None else allow_card_backed
        env_cap = os.environ.get("BRAVE_DAILY_MAX", str(int(BRAVE_DAILY_HARD_CAP))).strip()
        try:
            req_cap = Decimal(str(daily_max if daily_max is not None else int(env_cap)))
        except ValueError:
            req_cap = BRAVE_DAILY_HARD_CAP
        self._daily_max = max(Decimal("0"), min(BRAVE_DAILY_HARD_CAP, req_cap))
        self._session_factory = session_factory
        self._budget: PessimisticBudget | None = None
        self._period_key = ""
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="disabled",
            reason="card_backed_opt_in_required",
            unit_name="requests",
            monthly_or_total_limit=float(BRAVE_MONTHLY_HARD_CAP),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        self._period_key = utc_today[:7]
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self._snapshot.status = "disabled"
            self._snapshot.reason = "key_missing_or_mode_disabled"
            self._snapshot.period_key = self._period_key
            return self._snapshot
        # Double-lock check #2: explicit card-backed opt-in MUST be true.
        if not self._allow_card:
            self._snapshot.status = "disabled"
            self._snapshot.reason = "card_backed_opt_in_required"
            self._snapshot.period_key = self._period_key
            return self._snapshot
        # Double-lock check #3: fail-closed on corrupt ledger.
        try:
            used_att, _ = self._ledger.get_usage(self.name, self._period_key)
        except QuotaLedgerError as exc:
            self._snapshot.status = "blocked"
            self._snapshot.reason = str(exc)
            self._snapshot.period_key = self._period_key
            return self._snapshot

        # Double-lock check #4: monthly hard cap <= 900.
        rem = max(Decimal("0"), BRAVE_MONTHLY_HARD_CAP - used_att)
        daily = compute_monthly_daily_budget(
            remaining=rem,
            safety_buffer=Decimal("0"),
            daily_max=self._daily_max,
            utc_today_iso=utc_today,
            mode=mode,
            smoke_cap=Decimal("3"),
        )
        self._budget = PessimisticBudget(daily_budget=daily, min_interval_sec=0.25)
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if daily >= Decimal("1") else "budget_exhausted",
            period_key=self._period_key,
            unit_name="requests",
            monthly_or_total_limit=float(BRAVE_MONTHLY_HARD_CAP),
            used_before_run=float(used_att),
            daily_budget=float(daily),
        )
        return self._snapshot

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self._budget is None or self._snapshot.status not in ("ready", "checked", "partial"):
            return []
        if not self._budget.reserve(Decimal("1")):
            return []
        self._ledger.record(self.name, self._period_key, "requests", BRAVE_MONTHLY_HARD_CAP, attempted_delta=Decimal("1"))
        self._ledger.save()

        q_text = f"site:{query.site} {query.text}" if query.site else query.text
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    BRAVE_URL,
                    params={
                        "q": q_text,
                        "country": query.country.lower(),
                        "search_lang": query.language.lower(),
                        "ui_lang": "ru-RU" if query.language.lower() == "ru" else "en-US",
                        "freshness": "pm",
                        "count": min(20, max(1, query.max_results)),
                    },
                    headers={
                        "X-Subscription-Token": self._key,
                        "Accept": "application/json",
                        "Accept-Encoding": "gzip",
                    },
                    timeout=(5, 20),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self._budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return []
            data = resp.json()
            web_results = ((data.get("web") or {}).get("results")) if isinstance(data, dict) else None
            if not isinstance(web_results, list):
                self._budget.record_error("invalid_results")
                return []
            self._budget.confirm(Decimal("1"))
            self._ledger.record(self.name, self._period_key, "requests", BRAVE_MONTHLY_HARD_CAP, confirmed_delta=Decimal("1"))
            self._ledger.save()
            hits: list[SearchHit] = []
            for idx, r in enumerate(web_results, 1):
                u = str(r.get("url") or "")
                if not public_url(u):
                    continue
                pub = str(r.get("page_age") or "")[:10] or None
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(r.get("title") or "")[:220],
                        snippet=str(r.get("description") or "")[:2500],
                        provider=self.name,
                        rank=idx,
                        published=pub,
                    )
                )
            self._snapshot.candidates += len(hits)
            return hits
        except Exception as exc:
            self._budget.record_error(redact_secrets(type(exc).__name__, [self._key]))
            return []

    def report(self) -> QuotaSnapshot:
        if self._budget is not None:
            self._snapshot.attempted_units = float(self._budget.attempted)
            self._snapshot.confirmed_units = float(self._budget.confirmed)
            self._snapshot.errors = dict(self._budget.errors)
            self._snapshot.stop_reason = self._budget.stopped
            if self._snapshot.status == "ready":
                self._snapshot.status = "partial" if (self._budget.errors or self._budget.stopped) else "checked"
        return self._snapshot
