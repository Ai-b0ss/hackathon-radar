"""Thin, secret-safe Python <-> Go IPC bridge for Hackathon Radar v2 (R01 §4.2 & §5).

Auto-discovers the compiled `radar-fetcher` Go binary (`RADAR_FETCHER_BIN` ->
`go/bin/radar-fetcher[.exe]` -> PATH) and cleanly degrades to Python when the
binary is absent or `RADAR_FETCHER=python` is set.
NEVER forwards API secrets or tokens to the child Go process environment.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Sequence

ROOT = Path(__file__).resolve().parent

# Explicit environment variable allowlist for the Go fetcher subprocess (R01 §5 Шаг 3).
# Zero API keys/tokens (KEENABLE_API_KEY, TELEGRAM_BOT_TOKEN, TAVILY_API_KEY, etc.) are EVER passed.
_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "RADAR_ALLOW_TUN_FAKEIP",
)

DEFAULT_HOST_POLICIES: dict[str, dict[str, Any]] = {
    "news.google.com": {"max_concurrent": 1, "rps": 1.0, "timeout_ms": 12000, "min_delay_ms": 1500},
    "t.me": {"max_concurrent": 4, "rps": 4.0, "timeout_ms": 12000},
    "vk.com": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000},
    "codenrock.com": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 25000, "min_delay_ms": 500},
    "ods.ai": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 25000, "min_delay_ms": 500},
    "leader-id.ru": {"max_concurrent": 3, "rps": 3.0, "timeout_ms": 15000, "min_delay_ms": 300},
    "cups.online": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000, "min_delay_ms": 300},
    "devpost.com": {"max_concurrent": 3, "rps": 3.0, "timeout_ms": 15000, "min_delay_ms": 300},
    "www.kaggle.com": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000, "min_delay_ms": 500},
    "ctftime.org": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000, "min_delay_ms": 500},
    "api.zindi.africa": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000, "min_delay_ms": 300},
    "hacklist.ru": {"max_concurrent": 2, "rps": 2.0, "timeout_ms": 15000, "min_delay_ms": 300},
    "mirea.ru": {"max_concurrent": 1, "rps": 1.0, "timeout_ms": 12000, "min_delay_ms": 1000},
    "tpu.ru": {"max_concurrent": 1, "rps": 1.0, "timeout_ms": 12000, "min_delay_ms": 1000},
}


def clean_subprocess_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Builds a minimal env dict stripping all API secrets and tokens."""
    src = os.environ if base_env is None else base_env
    return {k: src[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in src}


def find_go_binary() -> Path | None:
    """Locates the radar-fetcher Go binary in priority order."""
    env_bin = os.environ.get("RADAR_FETCHER_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
    for name in ("radar-fetcher.exe", "radar-fetcher"):
        cand = ROOT / "go" / "bin" / name
        if cand.is_file():
            return cand
    found = shutil.which("radar-fetcher")
    return Path(found) if found else None


def fetcher_mode() -> str:
    mode = os.environ.get("RADAR_FETCHER", "auto").strip().lower()
    return mode if mode in ("auto", "go", "python") else "auto"


def fetch_batch(
    jobs: Sequence[dict[str, Any]],
    *,
    workers: int = 24,
    default_timeout_ms: int = 10_000,
    max_bytes: int = 6_291_456,
    profile: str = "browser",
    runner_profile: str = "ci-global",
    host_policies: dict[str, dict[str, Any]] | None = None,
    allow_tun_fakeip: bool = False,
    allow_local_test: bool = False,
    timeout_sec: int = 180,
    python_fallback: Callable[[Sequence[dict[str, Any]]], dict[str, Any]] | None = None,
    binary_path: Path | None = None,
) -> dict[str, Any]:
    """Executes a batch of jobs via Go radar-fetcher if available, else calls python_fallback."""
    if not jobs:
        return {
            "schema_version": 1,
            "meta": {"fetcher": "none", "total_jobs": 0, "ok": 0, "errors": 0},
            "results": [],
        }

    mode = fetcher_mode()
    bin_path = binary_path if binary_path is not None else find_go_binary()
    use_go = (mode == "go") or (mode == "auto" and bin_path is not None)

    if use_go and bin_path is not None and bin_path.is_file():
        merged_policies = dict(DEFAULT_HOST_POLICIES)
        if host_policies:
            merged_policies.update(host_policies)

        req_payload = {
            "schema_version": 1,
            "workers": workers,
            "default_timeout_ms": default_timeout_ms,
            "max_bytes": max_bytes,
            "profile": profile,
            "runner_profile": runner_profile,
            "allow_tun_fakeip": allow_tun_fakeip,
            "host_policies": merged_policies,
            "jobs": list(jobs),
        }
        cmd = [str(bin_path)]
        if allow_tun_fakeip:
            cmd.append("--allow-tun-fakeip")
        if allow_local_test:
            cmd.append("--allow-local-test")

        try:
            proc = subprocess.run(
                cmd,
                input=json.dumps(req_payload, ensure_ascii=False).encode("utf-8"),
                capture_output=True,
                timeout=timeout_sec,
                env=clean_subprocess_env(),
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                report = json.loads(proc.stdout.decode("utf-8"))
                if isinstance(report, dict) and isinstance(report.get("results"), list):
                    return report
            if mode == "go":
                err_tail = (proc.stderr or b"").decode("utf-8", errors="replace")[:300]
                raise RuntimeError(f"radar-fetcher exited {proc.returncode}: {err_tail}")
        except (OSError, ValueError, subprocess.SubprocessError):
            if mode == "go":
                raise
    elif mode == "go":
        raise FileNotFoundError("RADAR_FETCHER=go requested, but radar-fetcher binary was not found")

    if python_fallback is not None:
        return python_fallback(jobs)

    return {
        "schema_version": 1,
        "meta": {"fetcher": "python_unavailable", "total_jobs": len(jobs), "ok": 0, "errors": len(jobs)},
        "results": [
            {"id": j.get("id", ""), "kind": j.get("kind", ""), "url": j.get("url", ""), "error_kind": "no_fallback", "error": "Go binary not found and no python_fallback provided", "entries": []}
            for j in jobs
        ],
    }
