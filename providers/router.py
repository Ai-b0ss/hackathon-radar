"""ProviderRegistry, SearchRouter (RRF fusion), and multi-stage RU FetchCascade (R03/R04/R11)."""
from __future__ import annotations

import datetime as dt
import os
import time
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlsplit

import keenable_provider as keen
from providers.brave import BraveSearchProvider
from providers.crawl4ai import Crawl4AIRestProvider
from providers.exa import ExaContentsProvider, ExaSearchProvider, _ExaSharedState
from providers.firecrawl import FirecrawlScrapeProvider, FirecrawlSearchProvider, _FirecrawlSharedState
from providers.jina import JinaAnonReaderProvider, JinaKeyedSearchProvider
from providers.keenable import KeenableFetchProvider, KeenableSearchProvider, _KeenableSharedState
from providers.markdown_new import MarkdownNewReaderProvider
from providers.quality import junk_url, public_url, validate_fetched_document
from providers.quota import QuotaLedger
from providers.searxng import SearXNGSearchProvider
from providers.serper import SerperSearchProvider
from providers.tavily import TavilyExtractProvider, TavilySearchProvider, _TavilySharedState
from providers.waf_fetch import BrowserWafFetchProvider, CurlCffiFetchProvider
from providers.types import (
    FetchDocument,
    FetchProvider,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchProvider,
    SearchQuery,
)

# RRF provider weights from R04 §7.2
RRF_WEIGHTS: dict[str, float] = {
    "keenable": 1.0,
    "serper": 1.0,
    "tavily": 0.9,
    "exa": 0.85,
    "brave": 0.75,
    "jina_search": 0.75,
    "firecrawl_search": 0.75,
    "searxng": 0.6,
}

# Compact high-ROI specialized query profiles (avoid duplicating identical queries across free tiers).
TAVILY_PRIORITY_QUERIES: tuple[str, ...] = (
    "студенческий хакатон призовой фонд регистрация Россия",
    "хакатон ИИ агенты LLM MCP регистрация",
    "хакатон ТОП-ИТ ТОП-ДС студенты регистрация",
    "ML соревнование дататон призовой фонд регистрация",
    "CTF кибербезопасность соревнование регистрация Россия",
    "кейс-чемпионат IT разработка студенты регистрация",
)

EXA_SEMANTIC_QUERIES: tuple[str, ...] = (
    "AI agents LLM hackathon registration prize pool Russia CIS",
    "machine learning data science competition cash prize open registration",
    "student cybersecurity CTF hackathon registration prizes",
    "case championship software engineering hackathon open applications",
)


def fuse_search_hits_rrf(
    hits: Sequence[SearchHit],
    canonical_fn: Callable[[str], str],
    today: dt.date,
) -> list[dict]:
    """Deduplicates, quality-filters, and ranks multi-provider search hits using Reciprocal Rank Fusion (R04 §7.2)."""
    merged: dict[str, dict] = {}
    for hit in hits:
        if not public_url(hit.url) or junk_url(hit.url):
            continue
        title = (hit.title or "")[:220]
        context = (hit.snippet or "")[:2500]
        combined = f"{title} {context}"
        if not keen.TOPIC.search(combined) or not keen.SIGNAL.search(combined) or keen.PAST.search(title):
            continue
        if keen.stale_year(title + " " + urlsplit(hit.url).path, today):
            continue
        pub = hit.published
        if pub:
            try:
                if dt.date.fromisoformat(pub[:10]) < today - dt.timedelta(days=45):
                    continue
                pub = pub[:10]
            except ValueError:
                pub = None

        cu = canonical_fn(hit.url)
        w = RRF_WEIGHTS.get(hit.provider, 0.7)
        rrf_delta = w / (60.0 + max(1, hit.rank))
        rec = merged.get(cu)
        if rec is None:
            rec = {
                "url": cu,
                "title": title,
                "context": context,
                "published": pub,
                "providers": {hit.provider},
                "rrf_score": rrf_delta,
            }
            if hit.raw_content:
                rec["prefetched_content"] = hit.raw_content[:12000]
            merged[cu] = rec
        else:
            rec["providers"].add(hit.provider)
            rec["rrf_score"] += rrf_delta
            if len(context) > len(rec["context"]):
                rec["context"] = context
            if pub and not rec["published"]:
                rec["published"] = pub
            if hit.raw_content and not rec.get("prefetched_content"):
                rec["prefetched_content"] = hit.raw_content[:12000]

    ordered = sorted(
        merged.values(),
        key=lambda r: (-r["rrf_score"], r["published"] or "", r["url"]),
    )
    for rec in ordered:
        rec["providers"] = sorted(rec["providers"])
        rec["rrf_score"] = round(rec["rrf_score"], 6)
    return ordered


class FetchCascade:
    """Multi-stage RU-resilient fetch cascade (R03 §4.1, R04 §4.1, W01 anti-WAF).

    Order: Tier 1.5 (curl_cffi TLS/JA3 impersonation, $0) ->
           Tier 2 (r.jina.ai anon -> optional markdown.new on Cloudflare/429, $0) ->
           Tier 2.5 (optional local browser_waf: patchright / playwright-stealth / crawl4ai, $0) ->
           Tier 3 (Keenable /fetch, Tavily /extract, Exa /contents) ->
           Tier 4 (Firecrawl /scrape, Crawl4AI REST).
    STRICT INVARIANT: stops immediately on `captcha_blocked` (`retryable=False`) — NEVER bypasses CAPTCHA!
    """

    def __init__(self, providers: Sequence[FetchProvider], cascade_order: Sequence[str] | None = None):
        by_name = {p.name: p for p in providers}
        if cascade_order:
            self.providers = [by_name[n] for n in cascade_order if n in by_name]
        else:
            self.providers = sorted(providers, key=lambda p: (p.tier, p.name))
        self.stage_traces: list[dict] = []

    def fetch_fallback(self, req: FetchRequest) -> FetchDocument:
        """Executes fallback cascade for a URL whose Tier-1 direct fetch failed or soft-blocked."""
        last_doc = FetchDocument(
            url=req.url,
            final_url=req.url,
            provider="none",
            status="empty",
            retryable=True,
            error="no_fallback_providers_available",
        )
        failed_tiers: list[str] = []

        for prov in self.providers:
            # Skip disabled local optional providers cleanly (e.g., browser_waf in CI or curl_cffi absent).
            if isinstance(prov, (CurlCffiFetchProvider, BrowserWafFetchProvider)) and not prov.enabled:
                continue
            # markdown_new is only used on Cloudflare blocks or after jina_anon failed/429 (R03 §3.2).
            if prov.name == "markdown_new" and req.waf_hint != "Cloudflare" and "jina_anon" not in failed_tiers:
                continue
            # Tier-4 heavy scrapers are reserved for high-priority/JS-needed pages or after earlier tiers failed.
            if prov.tier >= 4 and req.priority != "high" and not req.prefer_js:
                continue

            t0 = time.monotonic()
            doc = validate_fetched_document(prov.fetch_one(req))
            lat_ms = int((time.monotonic() - t0) * 1000)
            self.stage_traces.append(
                {
                    "stage": "fetch_cascade",
                    "provider": prov.name,
                    "url": req.url,
                    "status": doc.status,
                    "latency_ms": lat_ms,
                    "error_class": doc.error_class,
                }
            )
            last_doc = doc
            if doc.status == "ok":
                return doc
            # HARD ETHICAL/SECURITY RULE: never retry or bypass interactive CAPTCHA!
            if doc.status == "captcha_blocked" or not doc.retryable:
                return doc
            failed_tiers.append(prov.name)

        return last_doc


class ProviderRegistry:
    """Central registry constructing all configured $0 search and fetch providers from env."""

    def __init__(
        self,
        *,
        mode: str,
        ledger: QuotaLedger,
        search_providers: list[SearchProvider],
        fetch_providers: list[FetchProvider],
        cascade_order: list[str] | None = None,
    ):
        self.mode = mode
        self.ledger = ledger
        self.search_providers = search_providers
        self.fetch_providers = fetch_providers
        self.cascade_order = cascade_order
        self.search_snapshots: dict[str, QuotaSnapshot] = {}
        self.fetch_snapshots: dict[str, QuotaSnapshot] = {}
        self.cascade = FetchCascade(fetch_providers, cascade_order=cascade_order)

    @classmethod
    def from_env(
        cls,
        *,
        quota_state_path: Path | str | None = None,
        mode: str | None = None,
        keenable_context: dict | None = None,
    ) -> "ProviderRegistry":
        eff_mode = (mode or os.environ.get("PROVIDER_MODE") or os.environ.get("KEENABLE_MODE") or "disabled").strip().lower()
        qpath = Path(quota_state_path or os.environ.get("QUOTA_STATE_PATH") or "docs/quota_state.json")
        ledger = QuotaLedger(qpath)

        keen_shared = (
            _KeenableSharedState.from_existing(keenable_context)
            if keenable_context is not None
            else _KeenableSharedState()
        )
        tavily_shared = _TavilySharedState()
        exa_shared = _ExaSharedState(ledger=ledger)
        firecrawl_shared = _FirecrawlSharedState()

        all_search: dict[str, SearchProvider] = {
            "keenable": KeenableSearchProvider(shared=keen_shared),
            "tavily": TavilySearchProvider(shared=tavily_shared),
            "exa": ExaSearchProvider(shared=exa_shared),
            "searxng": SearXNGSearchProvider(),
            "serper": SerperSearchProvider(ledger=ledger),
            "brave": BraveSearchProvider(ledger=ledger),
            "jina_search": JinaKeyedSearchProvider(ledger=ledger),
            "firecrawl_search": FirecrawlSearchProvider(shared=firecrawl_shared),
        }

        all_fetch: dict[str, FetchProvider] = {
            "curl_cffi": CurlCffiFetchProvider(),
            "jina_anon": JinaAnonReaderProvider(),
            "markdown_new": MarkdownNewReaderProvider(),
            "browser_waf": BrowserWafFetchProvider(),
            "keenable": KeenableFetchProvider(shared=keen_shared),
            "tavily_extract": TavilyExtractProvider(shared=tavily_shared),
            "exa_contents": ExaContentsProvider(shared=exa_shared),
            "firecrawl": FirecrawlScrapeProvider(shared=firecrawl_shared),
            "crawl4ai": Crawl4AIRestProvider(),
        }

        search_env = os.environ.get("SEARCH_PROVIDERS", "auto").strip().lower()
        if search_env and search_env != "auto":
            names = [n.strip() for n in search_env.split(",") if n.strip()]
            search_list = [all_search[n] for n in names if n in all_search]
        else:
            search_list = list(all_search.values())

        cascade_env = os.environ.get(
            "FETCH_CASCADE",
            "curl_cffi,jina_anon,markdown_new,browser_waf,keenable,tavily_extract,exa_contents,firecrawl,crawl4ai",
        ).strip().lower()
        cascade_order = [n.strip() for n in cascade_env.split(",") if n.strip() and n.strip() != "direct"]
        fetch_list = [all_fetch[n] for n in cascade_order if n in all_fetch]

        return cls(
            mode=eff_mode,
            ledger=ledger,
            search_providers=search_list,
            fetch_providers=fetch_list,
            cascade_order=cascade_order,
        )

    def preflight_all(self, utc_today: str) -> None:
        for p in self.search_providers:
            self.search_snapshots[p.name] = p.preflight(self.mode, utc_today)
        for p in self.fetch_providers:
            self.fetch_snapshots[p.name] = p.preflight(self.mode, utc_today)

    def run_secondary_search_discovery(
        self,
        today: dt.date,
        canonical_fn: Callable[[str], str],
        *,
        keenable_active: bool = False,
    ) -> tuple[list[dict], list[dict]]:
        """Runs non-Keenable enabled search providers (Tavily, Exa, SearXNG, Serper, Brave, Jina)
        using specialized query profiles and merges hits via RRF fusion.

        Keenable continues to run via keenable_provider.collect() for 100% legacy compatibility
        and Ziza reserve protection, while sharing diagnostics in health.json.
        """
        recent = str(today - dt.timedelta(days=35))
        all_hits: list[SearchHit] = []
        checks: list[dict] = []

        for prov in self.search_providers:
            if prov.name == "keenable":
                continue
            snap = self.search_snapshots.get(prov.name)
            if snap is None or snap.status != "ready":
                continue

            # Serper failover policy: if SERPER_ROLE=failover and Keenable+Tavily are ready, skip daily spend.
            if prov.name == "serper":
                role = os.environ.get("SERPER_ROLE", "failover").strip().lower()
                tav_ready = (self.search_snapshots.get("tavily") and self.search_snapshots["tavily"].status == "ready")
                if role == "failover" and (keenable_active or tav_ready) and self.mode != "weekly":
                    continue

            queries = self._queries_for(prov.name, today, recent)
            prov_hits: list[SearchHit] = []
            for q in queries:
                prov_hits.extend(prov.search(q))
            all_hits.extend(prov_hits)
            rep = prov.report()
            checks.append(
                {
                    "kind": prov.name,
                    "url": f"provider://{prov.name}/search",
                    "count": len(prov_hits),
                    "error": rep.stop_reason or ("provider_errors" if rep.errors else None),
                    "error_class": "ok" if not rep.errors and not rep.stop_reason else "http_4xx",
                    "tier_used": f"tier3_{prov.name}",
                }
            )

        fused = fuse_search_hits_rrf(all_hits, canonical_fn, today)
        return fused, checks

    @staticmethod
    def _queries_for(provider_name: str, today: dt.date, recent: str) -> list[SearchQuery]:
        if provider_name == "exa":
            return [
                SearchQuery(text=q, published_after=recent, max_results=10, country="RU", language="en", intent="semantic")
                for q in EXA_SEMANTIC_QUERIES
            ]
        return [
            SearchQuery(text=f"{q} {today.year}", published_after=recent, max_results=10, country="RU", language="ru", intent="broad")
            for q in TAVILY_PRIORITY_QUERIES
        ]

    def health_report(self, keenable_legacy_stats: dict | None = None) -> dict:
        search_diag = {}
        for p in self.search_providers:
            if p.name == "keenable" and keenable_legacy_stats is not None:
                search_diag["keenable"] = {
                    "status": keenable_legacy_stats.get("status", "disabled"),
                    "billing_class": "A",
                    "daily_budget": keenable_legacy_stats.get("daily_budget", 0),
                    "attempted_units": keenable_legacy_stats.get("attempted_units", 0),
                    "confirmed_units": keenable_legacy_stats.get("confirmed_free_credits", 0),
                    "candidates": keenable_legacy_stats.get("unique_candidates", 0),
                    "stop_reason": keenable_legacy_stats.get("stop_reason"),
                }
            else:
                search_diag[p.name] = p.report().to_health_dict()

        fetch_diag = {}
        for p in self.fetch_providers:
            if isinstance(p, (JinaAnonReaderProvider, CurlCffiFetchProvider, BrowserWafFetchProvider)):
                fetch_diag[p.name] = p.telemetry_dict()
            elif p.name == "keenable" and keenable_legacy_stats is not None:
                snap_d = p.report().to_health_dict()
                # Keep search & fetch telemetry unified on the single run Client (DEF-07)
                snap_d["daily_budget"] = keenable_legacy_stats.get("daily_budget", snap_d.get("daily_budget", 0))
                snap_d["attempted_units"] = keenable_legacy_stats.get("attempted_units", snap_d.get("attempted_units", 0))
                snap_d["confirmed_units"] = keenable_legacy_stats.get("confirmed_free_credits", snap_d.get("confirmed_units", 0))
                snap_d["stop_reason"] = keenable_legacy_stats.get("stop_reason", snap_d.get("stop_reason"))
                snap_d["status"] = keenable_legacy_stats.get("status", snap_d.get("status", "disabled"))
                fetch_diag[p.name] = snap_d
            else:
                fetch_diag[p.name] = p.report().to_health_dict()

        return {
            "search": search_diag,
            "fetch": fetch_diag,
            "quota_ledger_corrupt": self.ledger.corrupt_reason,
        }
