"""Multi-provider $0 fail-closed search and RU-resilient fetch layer for Hackathon Radar v2."""
from providers.quality import public_url, junk_url, validate_fetched_document
from providers.quota import QuotaLedger, QuotaLedgerError, PessimisticBudget, redact_secrets
from providers.router import FetchCascade, ProviderRegistry, fuse_search_hits_rrf
from providers.waf_fetch import (
    BrowserWafFetchProvider,
    CurlCffiFetchProvider,
    WafFetchResult,
    classify_waf_response,
    detect_waf_vendor,
    fetch_with_browser,
    fetch_with_curl_cffi,
    fetch_with_waf_fallback,
)
from providers.types import (
    BillingClass,
    FetchDocument,
    FetchProvider,
    FetchRequest,
    QuotaSnapshot,
    SearchHit,
    SearchProvider,
    SearchQuery,
)

__all__ = [
    "BillingClass",
    "BrowserWafFetchProvider",
    "CurlCffiFetchProvider",
    "FetchCascade",
    "FetchDocument",
    "FetchProvider",
    "FetchRequest",
    "PessimisticBudget",
    "ProviderRegistry",
    "QuotaLedger",
    "QuotaLedgerError",
    "QuotaSnapshot",
    "SearchHit",
    "SearchProvider",
    "SearchQuery",
    "WafFetchResult",
    "classify_waf_response",
    "detect_waf_vendor",
    "fetch_with_browser",
    "fetch_with_curl_cffi",
    "fetch_with_waf_fallback",
    "fuse_search_hits_rrf",
    "junk_url",
    "public_url",
    "redact_secrets",
    "validate_fetched_document",
]
