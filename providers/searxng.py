"""Self-hosted SearXNG Search provider (Class D, $0) (R04 §2.2 & §8.2).

R04 live audit proved 0/8 public searx.space instances return JSON (403/429).
Therefore public third-party hosts are rejected unless explicitly self-hosted
(loopback / private Docker sidecar / explicit SEARXNG_ALLOW_PUBLIC_HOST=true).
"""
from __future__ import annotations

import ipaddress
import os
import time
from urllib.parse import urlsplit

import requests

from providers.quality import public_url
from providers.types import BillingClass, QuotaSnapshot, SearchHit, SearchQuery

DEFAULT_ENGINES = "duckduckgo,startpage,qwant,bing"


def _is_self_hosted_searxng_url(base_url: str, allow_public_host: bool) -> bool:
    try:
        p = urlsplit(base_url)
    except ValueError:
        return False
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        return False
    host = p.hostname.lower()
    if host in ("localhost", "searxng") or host.endswith((".local", ".internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private:
            return True
    except ValueError:
        pass
    return allow_public_host


class SearXNGSearchProvider:
    name = "searxng"
    billing_class = BillingClass.ZERO_COST_UNMETERED
    supported_intents = ("broad", "news")

    def __init__(
        self,
        *,
        base_url: str | None = None,
        engines: str | None = None,
        allow_public_host: bool | None = None,
        max_queries_per_run: int = 80,
        session_factory=requests.Session,
    ):
        self._base_url = (base_url if base_url is not None else os.environ.get("SEARXNG_BASE_URL", "")).strip().rstrip("/")
        self._engines = (engines if engines is not None else os.environ.get("SEARXNG_ENGINES", DEFAULT_ENGINES)).strip()
        env_pub = os.environ.get("SEARXNG_ALLOW_PUBLIC_HOST", "false").strip().lower() == "true"
        self._allow_public = env_pub if allow_public_host is None else allow_public_host
        self._max_queries = max(0, max_queries_per_run)
        self._session_factory = session_factory
        self._attempted = 0
        self._confirmed = 0
        self._errors: dict[str, int] = {}
        self._snapshot = QuotaSnapshot(
            provider=self.name,
            billing_class=self.billing_class,
            status="disabled",
            reason="base_url_missing",
            period_key="unmetered",
            unit_name="requests",
        )

    def preflight(self, mode: str, utc_today: str) -> QuotaSnapshot:
        if not self._base_url:
            self._snapshot.status = "disabled"
            self._snapshot.reason = "base_url_missing"
            return self._snapshot
        if not _is_self_hosted_searxng_url(self._base_url, self._allow_public):
            self._snapshot.status = "blocked"
            self._snapshot.reason = "public_searxng_host_disallowed"
            return self._snapshot
        self._snapshot.status = "ready"
        self._snapshot.reason = None
        self._snapshot.daily_budget = float(min(self._max_queries, 10) if mode == "smoke" else self._max_queries)
        return self._snapshot

    def search(self, query: SearchQuery) -> list[SearchHit]:
        if self._snapshot.status not in ("ready", "checked", "partial"):
            return []
        if self._attempted >= int(self._snapshot.daily_budget):
            return []
        self._attempted += 1
        q_text = f"site:{query.site} {query.text}" if query.site else query.text
        try:
            with self._session_factory() as sess:
                sess.trust_env = False
                resp = sess.get(
                    f"{self._base_url}/search",
                    params={
                        "q": q_text,
                        "format": "json",
                        "language": "ru-RU" if query.language.lower() == "ru" else "en-US",
                        "time_range": "month",
                        "engines": self._engines,
                    },
                    timeout=(5, 20),
                    allow_redirects=False,
                )
            if resp.status_code != 200:
                k = f"HTTP_{resp.status_code}"
                self._errors[k] = self._errors.get(k, 0) + 1
                return []
            data = resp.json()
            rows = data.get("results") if isinstance(data, dict) else None
            if not isinstance(rows, list):
                self._errors["invalid_results"] = self._errors.get("invalid_results", 0) + 1
                return []
            self._confirmed += 1
            hits: list[SearchHit] = []
            for idx, r in enumerate(rows[: query.max_results], 1):
                u = str(r.get("url") or "")
                # Strict SSRF policy on returned hit URLs (only SEARXNG_BASE_URL may be loopback!).
                if not public_url(u):
                    continue
                pub = str(r.get("publishedDate") or "")[:10] or None
                hits.append(
                    SearchHit(
                        url=u,
                        title=str(r.get("title") or "")[:220],
                        snippet=str(r.get("content") or "")[:2500],
                        provider=self.name,
                        rank=idx,
                        published=pub,
                    )
                )
            self._snapshot.candidates += len(hits)
            time.sleep(0.05)
            return hits
        except Exception as exc:
            k = type(exc).__name__
            self._errors[k] = self._errors.get(k, 0) + 1
            return []

    def report(self) -> QuotaSnapshot:
        self._snapshot.attempted_units = float(self._attempted)
        self._snapshot.confirmed_units = float(self._confirmed)
        self._snapshot.errors = dict(self._errors)
        if self._snapshot.status == "ready":
            self._snapshot.status = "partial" if self._errors else "checked"
        return self._snapshot
