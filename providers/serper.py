"""Serper Google SERP provider (Class C: 2500 one-time credits, opt-in failover/weekly, num<=10) (R04)."""
from __future__ import annotations

import os
from decimal import Decimal

import requests

from providers.quality import public_url
from providers.quota import PessimisticBudget, QuotaLedger, QuotaLedgerError, redact_secrets
from providers.types import BillingClass, QuotaSnapshot, SearchHit, SearchQuery

SERPER_URL = "https://google.serper.dev/search"
SERPER_LIFETIME_HARD_CAP = Decimal("2400")  # Out of 2500 one-time credits
SERPER_WEEKLY_MAX_HARD_CAP = Decimal("40")


class SerperSearchProvider:
    """Google SERP backup/weekly precision search. Disabled unless SERPER_ALLOW_ONETIME_POOL=true."""

    name = "serper"
    billing_class = BillingClass.ONETIME_POOL_LEDGER
    supported_intents = ("broad", "domain", "news")

    def __init__(
        self,
        ledger: QuotaLedger,
        *,
        api_key: str | None = None,
        allow_onetime: bool | None = None,
        weekly_max: int | None = None,
        session_factory=requests.Session,
    ):
        self._ledger = ledger
        self._key = (api_key if api_key is not None else os.environ.get("SERPER_API_KEY", "")).strip()
        env_allow = os.environ.get("SERPER_ALLOW_ONETIME_POOL", "false").strip().lower() == "true"
        self._allow_onetime = env_allow if allow_onetime is None else allow_onetime
        env_cap = os.environ.get("SERPER_WEEKLY_MAX", str(int(SERPER_WEEKLY_MAX_HARD_CAP))).strip()
        try:
            req_cap = Decimal(str(weekly_max if weekly_max is not None else int(env_cap)))
        except ValueError:
            req_cap = SERPER_WEEKLY_MAX_HARD_CAP
        self._run_cap = max(Decimal("0"), min(SERPER_WEEKLY_MAX_HARD_CAP, req_cap))
        self._session_factory = session_factory
        self._budget: PessimisticBudget | None = None
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="disabled",
            reason="onetime_pool_opt_in_required",
            period_key="lifetime",
            unit_name="credits",
            monthly_or_total_limit=float(SERPER_LIFETIME_HARD_CAP),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self._key or mode not in ("daily", "smoke", "weekly"):
            self._snapshot.status = "disabled"
            self._snapshot.reason = "key_missing_or_mode_disabled"
            return self._snapshot
        if not self._allow_onetime:
            self._snapshot.status = "disabled"
            self._snapshot.reason = "onetime_pool_opt_in_required"
            return self._snapshot
        try:
            used_att, _ = self._ledger.get_usage(self.name, "lifetime")
        except QuotaLedgerError as exc:
            self._snapshot.status = "blocked"
            self._snapshot.reason = str(exc)
            return self._snapshot

        rem = max(Decimal("0"), SERPER_LIFETIME_HARD_CAP - used_att)
        cap = min(self._run_cap, Decimal("3") if mode == "smoke" else self._run_cap)
        daily = min(rem, cap)
        self._budget = PessimisticBudget(daily_budget=daily, min_interval_sec=0.35)
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if daily >= Decimal("1") else "budget_exhausted",
            period_key="lifetime",
            unit_name="credits",
            monthly_or_total_limit=float(SERPER_LIFETIME_HARD_CAP),
            used_before_run=float(used_att),
            daily_budget=float(daily),
        )
        return self._snapshot

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self._budget is None or self._snapshot.status not in ("ready", "checked", "partial"):
            return []
        if not self._budget.reserve(Decimal("1")):
            return []
        self._ledger.record(self.name, "lifetime", "credits", SERPER_LIFETIME_HARD_CAP, attempted_delta=Decimal("1"))
        self._ledger.save()

        q_text = f"site:{query.site} {query.text}" if query.site else query.text
        # Strictly num<=10 so every call costs exactly 1 credit (R04 §6).
        payload = {
            "q": q_text,
            "gl": query.country.lower(),
            "hl": query.language.lower(),
            "tbs": "qdr:m",
            "num": min(10, max(1, query.max_results)),
        }
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.post(
                    SERPER_URL,
                    json=payload,
                    headers={"X-API-KEY": self._key},
                    timeout=(5, 20),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self._budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return []
            data = resp.json()
            organic = data.get("organic") if isinstance(data, dict) else None
            if not isinstance(organic, list):
                self._budget.record_error("invalid_results")
                return []
            self._budget.confirm(Decimal("1"))
            self._ledger.record(self.name, "lifetime", "credits", SERPER_LIFETIME_HARD_CAP, confirmed_delta=Decimal("1"))
            self._ledger.save()
            hits: list[SearchHit] = []
            for idx, r in enumerate(organic, 1):
                u = str(r.get("link") or "")
                if not public_url(u):
                    continue
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(r.get("title") or "")[:220],
                        snippet=str(r.get("snippet") or "")[:2500],
                        provider=self.name,
                        rank=int(r.get("position") or idx),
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
