"""Fail-closed $0 quota ledger, pessimistic budget accounting, rate limiter, and secret redaction (R04)."""
from __future__ import annotations

import calendar
import datetime as dt
import json
import math
import threading
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Iterable


class QuotaLedgerError(Exception):
    """Raised when docs/quota_state.json is corrupt or inconsistent (fail-closed)."""


class QuotaLedger:
    """Persistent atomic quota state for Class B / B-HighRisk / C providers (R04 §5.1).

    Never resets a corrupted ledger to zero: raises QuotaLedgerError so all
    ledger-dependent providers fail-closed into status='blocked'.
    """

    SCHEMA_VERSION = 1

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.corrupt_reason: str | None = None
        self._data: dict = {"schema_version": self.SCHEMA_VERSION, "providers": {}}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            self.corrupt_reason = f"quota_ledger_corrupt:{type(exc).__name__}"
            return
        if not isinstance(raw, dict) or raw.get("schema_version") != self.SCHEMA_VERSION:
            self.corrupt_reason = "quota_ledger_corrupt:invalid_schema_version"
            return
        providers = raw.get("providers")
        if not isinstance(providers, dict):
            self.corrupt_reason = "quota_ledger_corrupt:providers_not_dict"
            return
        for pname, entry in providers.items():
            if not isinstance(entry, dict):
                self.corrupt_reason = f"quota_ledger_corrupt:bad_entry_{pname}"
                return
            for num_field in ("attempted", "confirmed", "hard_cap"):
                val = entry.get(num_field, 0)
                try:
                    d = Decimal(str(val))
                except (InvalidOperation, TypeError, ValueError):
                    self.corrupt_reason = f"quota_ledger_corrupt:bad_number_{pname}_{num_field}"
                    return
                if not d.is_finite() or d < 0:
                    self.corrupt_reason = f"quota_ledger_corrupt:negative_{pname}_{num_field}"
                    return
        self._data = raw

    @property
    def is_corrupt(self) -> bool:
        return self.corrupt_reason is not None

    def exists_on_disk(self) -> bool:
        return self.path.exists()

    def get_usage(self, provider: str, period_key: str) -> tuple[Decimal, Decimal]:
        """Returns (attempted, confirmed) for (provider, period_key). Resets cleanly on new monthly period."""
        if self.is_corrupt:
            raise QuotaLedgerError(self.corrupt_reason or "quota_ledger_corrupt")
        with self._lock:
            entry = self._data["providers"].get(provider)
            if not entry or entry.get("period_key") != period_key:
                return Decimal("0"), Decimal("0")
            return Decimal(str(entry.get("attempted", 0))), Decimal(str(entry.get("confirmed", 0)))

    def record(
        self,
        provider: str,
        period_key: str,
        unit: str,
        hard_cap: Decimal,
        attempted_delta: Decimal = Decimal("0"),
        confirmed_delta: Decimal = Decimal("0"),
        utc_now_iso: str | None = None,
    ) -> None:
        if self.is_corrupt:
            raise QuotaLedgerError(self.corrupt_reason or "quota_ledger_corrupt")
        with self._lock:
            providers = self._data.setdefault("providers", {})
            entry = providers.get(provider)
            if not entry or entry.get("period_key") != period_key:
                att = Decimal("0")
                conf = Decimal("0")
            else:
                att = Decimal(str(entry.get("attempted", 0)))
                conf = Decimal(str(entry.get("confirmed", 0)))
            att += max(Decimal("0"), attempted_delta)
            conf += max(Decimal("0"), confirmed_delta)
            providers[provider] = {
                "period_key": period_key,
                "unit": unit,
                "hard_cap": float(hard_cap),
                "attempted": float(att),
                "confirmed": float(conf),
                "updated_at_utc": utc_now_iso or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }

    def save(self) -> None:
        """Atomically writes quota state via .tmp + replace. Refuses to overwrite a corrupt file."""
        if self.is_corrupt:
            return
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self.path)


class PessimisticBudget:
    """Thread-safe pessimistic spend guard + circuit breaker shared by metered providers (R04 §5.1)."""

    def __init__(
        self,
        daily_budget: Decimal,
        min_interval_sec: float = 0.25,
        wall_seconds: float = 600.0,
    ):
        self.daily_budget = max(Decimal("0"), daily_budget)
        self.min_interval_sec = max(0.0, min_interval_sec)
        self.attempted = Decimal("0")
        self.confirmed = Decimal("0")
        self.errors: dict[str, int] = {}
        self.stopped: str | None = None
        self._consecutive_429 = 0
        self._lock = threading.Lock()
        self._next_at = 0.0
        self._pause_until = 0.0
        self._deadline = time.monotonic() + wall_seconds

    def reserve(self, cost: Decimal) -> bool:
        """Reserves cost BEFORE making a network call. Never refunded on timeout."""
        if cost <= 0:
            return False
        with self._lock:
            if self.stopped or time.monotonic() >= self._deadline:
                return False
            if self.attempted + cost > self.daily_budget:
                return False
            self.attempted += cost
            now = time.monotonic()
            delay = max(0.0, self._next_at - now, self._pause_until - now)
        if delay > 0:
            time.sleep(delay)
        with self._lock:
            self._next_at = time.monotonic() + self.min_interval_sec
        return True

    def confirm(self, actual_cost: Decimal) -> None:
        with self._lock:
            self.confirmed += max(Decimal("0"), actual_cost)
            self._consecutive_429 = 0

    def record_error(self, kind: str, stop: bool = False) -> None:
        with self._lock:
            self.errors[kind] = self.errors.get(kind, 0) + 1
            if stop:
                self.stopped = kind

    def handle_http_status(self, status_code: int, retry_after_header: str | None = None) -> None:
        """Circuit breaker: 400/401/402/403 stop immediately; 3 consecutive 429 stop provider."""
        if status_code in (400, 401, 402, 403):
            self.record_error(f"HTTP_{status_code}", stop=True)
            return
        if status_code == 429:
            delay = 5.0
            if retry_after_header:
                try:
                    delay = max(1.0, min(30.0, float(retry_after_header)))
                except ValueError:
                    delay = 5.0
            with self._lock:
                self._consecutive_429 += 1
                self.errors["HTTP_429"] = self.errors.get("HTTP_429", 0) + 1
                self._pause_until = max(self._pause_until, time.monotonic() + delay)
                if self._consecutive_429 >= 3:
                    self.stopped = "rate_limited"
            return
        self.record_error(f"HTTP_{status_code}", stop=False)


def days_left_in_utc_month(utc_today_iso: str) -> int:
    today = dt.date.fromisoformat(utc_today_iso[:10])
    last_day = calendar.monthrange(today.year, today.month)[1]
    return max(1, (last_day - today.day) + 1)


def compute_monthly_daily_budget(
    remaining: Decimal,
    safety_buffer: Decimal,
    daily_max: Decimal,
    utc_today_iso: str,
    mode: str,
    smoke_cap: Decimal,
) -> Decimal:
    safe_rem = max(Decimal("0"), remaining - safety_buffer)
    if safe_rem <= 0:
        return Decimal("0")
    days = days_left_in_utc_month(utc_today_iso)
    # Integer or cent-precision fair daily slice, bounded by daily_max and safe_rem.
    if daily_max >= Decimal("10"):
        daily = Decimal(math.ceil(safe_rem / Decimal(days)))
    else:
        daily = (safe_rem / Decimal(days)).quantize(Decimal("0.01"))
    budget = min(daily_max, daily, safe_rem)
    if mode == "smoke":
        budget = min(budget, smoke_cap)
    return max(Decimal("0"), budget)


def redact_secrets(text: str, secrets: Iterable[str]) -> str:
    """Scrubs all non-empty API keys/tokens from error messages or diagnostics (R04/R11)."""
    out = str(text or "")
    for sec in secrets:
        s = (sec or "").strip()
        if len(s) >= 6:
            out = out.replace(s, "[REDACTED]")
    return out
