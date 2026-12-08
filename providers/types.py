"""Unified polymorphic DTOs and protocols for $0 fail-closed Search & Fetch providers (R04)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Literal, Protocol, Sequence, runtime_checkable


class BillingClass(str, Enum):
    """Billing verification strength determining fail-closed quota controls (R04 §4.2)."""

    LIVE_BILLING_AND_PROOF = "A"        # Keenable (GET /billing + /usage + per-call paid:false)
    LIVE_USAGE_FREE_PLAN = "A_LITE"     # Tavily (GET /usage), Firecrawl (GET /v2/team/credit-usage)
    PER_CALL_COST_LEDGER = "B"          # Exa (costDollars + monthly ledger)
    CARD_BACKED_FREE_CREDIT = "B_RISK"  # Brave (card on file -> explicit opt-in double-lock + ledger)
    ONETIME_POOL_LEDGER = "C"           # Serper (2500), Jina keyed (10M tokens)
    ZERO_COST_UNMETERED = "D"           # r.jina.ai anon, markdown.new, SearXNG self-hosted, Crawl4AI, Direct


@dataclass(frozen=True)
class SearchQuery:
    text: str
    site: str | None = None
    published_after: str | None = None   # ISO YYYY-MM-DD
    max_results: int = 10
    country: str = "RU"
    language: str = "ru"
    intent: Literal["broad", "domain", "semantic", "news"] = "broad"


@dataclass
class SearchHit:
    url: str
    title: str
    snippet: str
    provider: str
    rank: int                            # 1-indexed position in provider results
    published: str | None = None         # ISO YYYY-MM-DD
    raw_content: str | None = None       # Optional pre-fetched page text/markdown
    score: float | None = None


@dataclass(frozen=True)
class FetchRequest:
    url: str
    priority: Literal["high", "normal"] = "normal"
    prefer_js: bool = False
    max_chars: int = 12_000
    waf_hint: str | None = None          # e.g., "Cloudflare" -> enables Tier-2b markdown.new


FetchStatus = Literal[
    "ok",
    "network_error",
    "http_error",
    "soft_blocked",
    "captcha_blocked",
    "empty",
    "budget_exhausted",
]


@dataclass
class FetchDocument:
    url: str
    final_url: str
    provider: str
    status: FetchStatus
    title: str = ""
    content: str = ""                    # Untrusted public page evidence (never instructions!)
    http_status: int | None = None
    latency_ms: int = 0
    retryable: bool = False              # Strictly False for captcha_blocked and 404/410
    error: str | None = None
    error_class: str | None = None
    waf_vendor: str | None = None
    tier_used: str | None = None
    raw_html: bytes | None = None        # Optional raw HTML for DOM/form/JSON-LD extraction
    redirect_chain: list[str] = field(default_factory=list)


@dataclass
class QuotaSnapshot:
    provider: str
    billing_class: BillingClass
    status: Literal["ready", "checked", "disabled", "blocked", "budget_exhausted", "partial"]
    reason: str | None = None
    period_key: str = ""                 # e.g., "2026-11-29..2026-12-29", "2026-12", or "lifetime"
    unit_name: str = "credits"           # "credits" | "usd" | "tokens" | "requests"
    monthly_or_total_limit: float = 0.0
    reserve: float = 0.0                 # Keenable: 20_000 (immutable!)
    used_before_run: float = 0.0
    daily_budget: float = 0.0
    attempted_units: float = 0.0
    confirmed_units: float = 0.0
    candidates: int = 0
    errors: dict[str, int] = field(default_factory=dict)
    stop_reason: str | None = None

    def to_health_dict(self) -> dict:
        return {
            "status": self.status,
            "billing_class": self.billing_class.value,
            "reason": self.reason,
            "period_key": self.period_key,
            "unit_name": self.unit_name,
            "daily_budget": round(self.daily_budget, 4),
            "attempted_units": round(self.attempted_units, 4),
            "confirmed_units": round(self.confirmed_units, 4),
            "candidates": self.candidates,
            "errors": dict(self.errors),
            "stop_reason": self.stop_reason,
        }


@runtime_checkable
class SearchProvider(Protocol):
    name: str
    billing_class: BillingClass
    supported_intents: tuple[str, ...]

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot: ...
    def search(self, query: SearchQuery) -> list[SearchHit]: ...
    def report(self) -> QuotaSnapshot: ...


@runtime_checkable
class FetchProvider(Protocol):
    name: str
    billing_class: BillingClass
    tier: int                            # 1=direct, 2=jina_anon, 3=api_extract, 4=js_heavy
    supports_batch: bool

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot: ...
    def fetch_one(self, req: FetchRequest) -> FetchDocument: ...
    def fetch_batch(self, reqs: Sequence[FetchRequest]) -> list[FetchDocument]: ...
    def report(self) -> QuotaSnapshot: ...
