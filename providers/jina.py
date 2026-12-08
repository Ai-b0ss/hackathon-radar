"""Jina Reader (anonymous $0 Tier-2 fallback) and optional keyed Jina Search (Class C) (R03/R04)."""
from __future__ import annotations

import os
import threading
import time
from decimal import Decimal
from typing import Sequence

import requests

from providers.quality import public_url, validate_fetched_document
from providers.quota import PessimisticBudget, QuotaLedger, QuotaLedgerError, redact_secrets
from providers.types import (
    BillingClass,
    FetchDocument,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchQuery,
)

JINA_READER_BASE = "https://r.jina.ai/"
JINA_SEARCH_BASE = "https://s.jina.ai/"
JINA_ANON_MAX_URLS_PER_RUN = 35
JINA_ANON_MIN_INTERVAL_SEC = 3.2  # Respects 20 RPM live header (x-ratelimit-limit: 20;w=60)
JINA_ONETIME_HARD_CAP = Decimal("9500000")  # Out of 10M one-time tokens


class JinaAnonReaderProvider:
    """Anonymous https://r.jina.ai/<url> Markdown reader ($0, no API key, 20 RPM, <=35 URL/run).

    Empirically recovered 15/21 (71.4%) geo-blocked / WAF / SPA RU URLs in R03.
    Always passes results through ContentQualityGate (catches HTTP 200 '403 Forbidden' on leader-id.ru).
    """

    name = "jina_anon"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    tier = 2
    supports_batch = False

    def __init__(
        self,
        *,
        enabled: bool | None = None,
        max_urls_per_run: int = JINA_ANON_MAX_URLS_PER_RUN,
        min_interval_sec: float = JINA_ANON_MIN_INTERVAL_SEC,
        session_factory=requests.Session,
    ):
        env_enabled = os.environ.get("JINA_READER_ANON_ENABLED", "true").strip().lower() not in ("0", "false", "no")
        self.enabled = env_enabled if enabled is None else enabled
        self.max_urls = max(0, min(50, max_urls_per_run))
        self.min_interval_sec = max(0.0, min_interval_sec)
        self._session_factory = session_factory
        self._lock = threading.Lock()
        self._next_at = 0.0
        self._attempted = 0
        self._ok = 0
        self._soft_blocked = 0
        self._captcha_blocked = 0
        self._errors: dict[str, int] = {}
        self._stopped: str | None = None
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="ready" if self.enabled else "disabled",
            reason=None if self.enabled else "disabled_by_env",
            period_key="unmetered",
            unit_name="requests",
            daily_budget=float(self.max_urls),
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self.enabled:
            self._snapshot.status = "disabled"
            self._snapshot.reason = "disabled_by_env"
        else:
            self._snapshot.status = "ready"
            self._snapshot.daily_budget = float(min(self.max_urls, 10) if mode == "smoke" else self.max_urls)
        return self._snapshot

    def fetch_one(self, req: FetchRequest) -> FetchDocument:
        if not self.enabled:
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error="disabled")
        if not public_url(req.url):
            return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", retryable=False, error="unsafe_url", error_class="ssrf_blocked")

        with self._lock:
            if self._stopped or self._attempted >= int(self._snapshot.daily_budget):
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="budget_exhausted", retryable=True, error=self._stopped or "run_cap_reached")
            self._attempted += 1
            now = time.monotonic()
            delay = max(0.0, self._next_at - now)
        if delay > 0:
            time.sleep(delay)
        with self._lock:
            self._next_at = time.monotonic() + self.min_interval_sec

        t0 = time.monotonic()
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    JINA_READER_BASE + req.url,
                    headers={
                        "Accept": "application/json",
                        "X-Retain-Images": "none",
                        "X-Timeout": "20",
                        "X-Return-Format": "markdown",
                    },
                    timeout=(6, 25),
                    allow_redirects=False,
                )
            lat_ms = int((time.monotonic() - t0) * 1000)
            if resp.status_code == 429:
                with self._lock:
                    self._errors["HTTP_429"] = self._errors.get("HTTP_429", 0) + 1
                    self._next_at = time.monotonic() + 10.0
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", http_status=429, latency_ms=lat_ms, retryable=True, error="HTTP_429", error_class="rate_limit_429")
            if resp.status_code != 200:
                with self._lock:
                    k = f"HTTP_{resp.status_code}"
                    self._errors[k] = self._errors.get(k, 0) + 1
                return FetchDocument(url=req.url, final_url=req.url, provider=self.name, status="http_error", http_status=resp.status_code, latency_ms=lat_ms, retryable=True, error=f"HTTP_{resp.status_code}")

            title = ""
            content = ""
            final_url = req.url
            ct = (resp.headers.get("content-type") or "").lower()
            if "json" in ct:
                payload = resp.json()
                data = payload.get("data") if isinstance(payload, dict) else None
                if isinstance(data, dict):
                    title = str(data.get("title") or "")[:220]
                    content = str(data.get("content") or "")[: req.max_chars]
                    final_url = str(data.get("url") or req.url)
            else:
                content = (resp.text or "")[: req.max_chars]

            doc = FetchDocument(
                url=req.url,
                final_url=final_url,
                provider=self.name,
                status="ok",
                title=title,
                content=content,
                http_status=200,
                latency_ms=lat_ms,
                tier_used="tier2_jina",
            )
            doc = validate_fetched_document(doc, require_cyrillic_for_ru=True)
            with self._lock:
                if doc.status == "ok":
                    self._ok += 1
                elif doc.status == "soft_blocked":
                    self._soft_blocked += 1
                elif doc.status == "captcha_blocked":
                    self._captcha_blocked += 1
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
        self._snapshot.stop_reason = self._stopped
        if self.enabled and self._snapshot.status == "ready":
            self._snapshot.status = "checked"
        return self._snapshot

    def telemetry_dict(self) -> dict:
        return {
            "status": self.report().status,
            "attempted": self._attempted,
            "ok": self._ok,
            "soft_blocked": self._soft_blocked,
            "captcha_blocked": self._captcha_blocked,
            "errors": dict(self._errors),
        }


class JinaKeyedSearchProvider:
    """Optional Jina Search (s.jina.ai) consuming one-time 10M token pool (Class C).

    Disabled by default unless JINA_ALLOW_ONETIME_POOL=true AND JINA_API_KEY is set (R04 §5.2).
    """

    name = "jina_search"
    billing_class = BillingClass.ONETIME_POOL_LEDGER
    supported_intents = ("broad", "news")

    def __init__(
        self,
        ledger: QuotaLedger,
        *,
        api_key: str | None = None,
        allow_onetime: bool | None = None,
        token_budget_per_req: int = 15_000,
        session_factory=requests.Session,
    ):
        self._ledger = ledger
        self._key = (api_key if api_key is not None else os.environ.get("JINA_API_KEY", "")).strip()
        env_allow = os.environ.get("JINA_ALLOW_ONETIME_POOL", "false").strip().lower() == "true"
        self._allow_onetime = env_allow if allow_onetime is None else allow_onetime
        self._token_budget = max(5_000, min(25_000, token_budget_per_req))
        self._session_factory = session_factory
        self._budget: PessimisticBudget | None = None
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="disabled",
            reason="onetime_pool_opt_in_required",
            period_key="lifetime",
            unit_name="tokens",
            monthly_or_total_limit=float(JINA_ONETIME_HARD_CAP),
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

        rem = max(Decimal("0"), JINA_ONETIME_HARD_CAP - used_att)
        daily_cap = Decimal("75000") if mode == "smoke" else Decimal("300000")
        daily = min(rem, daily_cap)
        self._budget = PessimisticBudget(daily_budget=daily, min_interval_sec=0.7)
        self._snapshot.status = "ready" if daily >= Decimal(self._token_budget) else "budget_exhausted"
        self._snapshot.reason = None
        self._snapshot.used_before_run = float(used_att)
        self._snapshot.daily_budget = float(daily)
        return self._snapshot

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self._budget is None or self._snapshot.status != "ready":
            return []
        cost = Decimal(self._token_budget)
        if not self._budget.reserve(cost):
            return []
        self._ledger.record(self.name, "lifetime", "tokens", JINA_ONETIME_HARD_CAP, attempted_delta=cost)
        self._ledger.save()

        q_text = f"site:{query.site} {query.text}" if query.site else query.text
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    JINA_SEARCH_BASE,
                    params={"q": q_text, "gl": query.country.upper(), "hl": query.language.lower()},
                    headers={
                        "Authorization": f"Bearer {self._key}",
                        "Accept": "application/json",
                        "X-Token-Budget": str(self._token_budget),
                        "X-Retain-Images": "none",
                    },
                    timeout=(5, 25),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                self._budget.handle_http_status(resp.status_code, resp.headers.get("Retry-After"))
                return []
            payload = resp.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, list):
                self._budget.record_error("invalid_schema")
                return []
            tokens = Decimal(str((payload.get("meta") or {}).get("usage", {}).get("tokens") or self._token_budget))
            self._budget.confirm(tokens)
            self._ledger.record(self.name, "lifetime", "tokens", JINA_ONETIME_HARD_CAP, confirmed_delta=tokens)
            self._ledger.save()
            hits: list[SearchHit] = []
            for idx, item in enumerate(data[: query.max_results], 1):
                u = str(item.get("url") or "")
                if not public_url(u):
                    continue
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(item.get("title") or "")[:220],
                        snippet=str(item.get("description") or item.get("content") or "")[:2500],
                        provider=self.name,
                        rank=idx,
                        raw_content=str(item.get("content") or "")[:12000] or None,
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
