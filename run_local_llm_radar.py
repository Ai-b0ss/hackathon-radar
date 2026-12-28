"""Local daily runner on WIN-2LK6007IEBP:
1. Optionally runs radar.py --profile ru-local (when --fetch is passed) or fetches latest docs/catalog.json from main.
2. Runs llm_judge.py against local GeminiTaskGateway (http://127.0.0.1:21476, $0, cached).
3. Pushes updated docs/catalog.json and docs/llm_cache.json to Ai-b0ss/hackathon-radar main via GitHub API.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path

import llm_judge
import notify
import telegram_discovery
import tg_mtproto_radar

ROOT = Path(__file__).resolve().parent
REPO = "Ai-b0ss/hackathon-radar"


def _no_window_kwargs() -> dict:
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        return {"creationflags": subprocess.CREATE_NO_WINDOW}
    return {}


def _ssl_context() -> ssl.SSLContext:
    """Prefer certifi CA bundle when available to avoid stale/expired Windows cert store failures."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _resolve_github_token() -> str:
    """Resolve a GitHub token without hardcoded secrets: env -> gh CLI -> git credential fill."""
    for env_key in ("GH_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val

    gh_candidates = [shutil.which("gh"), r"C:\Program Files\GitHub CLI\gh.exe", r"C:\Program Files (x86)\GitHub CLI\gh.exe"]
    for gh_bin in gh_candidates:
        if not gh_bin or not Path(gh_bin).exists():
            continue
        try:
            res = subprocess.run(
                [gh_bin, "auth", "token"],
                capture_output=True,
                text=True,
                timeout=10,
                **_no_window_kwargs(),
            )
            tok = (res.stdout or "").strip()
            if res.returncode == 0 and tok:
                return tok
        except Exception:
            continue

    git_bin = shutil.which("git") or r"C:\Program Files\Git\cmd\git.exe"
    if git_bin and Path(git_bin).exists():
        try:
            env = os.environ.copy()
            env["GIT_TERMINAL_PROMPT"] = "0"
            res = subprocess.run(
                [git_bin, "credential", "fill"],
                input="protocol=https\nhost=github.com\n\n",
                capture_output=True,
                text=True,
                timeout=10,
                env=env,
                **_no_window_kwargs(),
            )
            if res.returncode == 0:
                for line in (res.stdout or "").splitlines():
                    if line.startswith("password="):
                        tok = line.split("=", 1)[1].strip()
                        if tok:
                            return tok
        except Exception:
            pass

    raise RuntimeError(
        "GitHub auth token unavailable (checked GH_TOKEN/GITHUB_TOKEN, `gh auth token`, and `git credential fill`)"
    )


def push_files_to_github(files: list[str], message: str) -> str:
    token = _resolve_github_token()
    ctx = _ssl_context()
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "hackathon-radar-local-llm",
    }
    api_base = f"https://api.github.com/repos/{REPO}"

    def api(path: str, method: str = "GET", body: dict | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        h = dict(headers)
        if data is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{api_base}{path}", data=data, headers=h, method=method)
        with urllib.request.urlopen(req, timeout=25, context=ctx) as r:
            return json.loads(r.read().decode("utf-8"))

    ref = api("/git/ref/heads/main")
    parent_sha = ref["object"]["sha"]
    base_tree = api(f"/git/commits/{parent_sha}")["tree"]["sha"]

    tree_items = []
    for f in files:
        raw = (ROOT / f).read_bytes()
        blob = api(
            "/git/blobs",
            "POST",
            {"content": base64.b64encode(raw).decode("ascii"), "encoding": "base64"},
        )
        tree_items.append({"path": f, "mode": "100644", "type": "blob", "sha": blob["sha"]})

    new_tree = api("/git/trees", "POST", {"base_tree": base_tree, "tree": tree_items})
    new_commit = api(
        "/git/commits",
        "POST",
        {"message": message, "tree": new_tree["sha"], "parents": [parent_sha]},
    )
    api("/git/refs/heads/main", "PATCH", {"sha": new_commit["sha"]})
    return new_commit["sha"][:7]


def sync_state_from_main() -> None:
    """Pull latest docs/history.json and docs/llm_cache.json from main so local runs never resurrect stale cache."""
    ctx = _ssl_context()
    for rel in ("docs/history.json", "docs/llm_cache.json", "docs/channel_state.json", "docs/discovered_channels.json"):
        url = f"https://raw.githubusercontent.com/{REPO}/main/{rel}"
        try:
            raw = urllib.request.urlopen(
                urllib.request.Request(url, headers={"User-Agent": "hackathon-radar-local-llm"}),
                timeout=25,
                context=ctx,
            ).read()
            if raw.strip().startswith((b"{", b"[")):
                (ROOT / rel).write_bytes(raw)
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fetch", action="store_true", help="Run radar.py --profile ru-local before LLM judge")
    ap.add_argument("--push", action="store_true", help="Push updated docs/catalog.json + docs/llm_cache.json to main")
    ap.add_argument("--log", type=Path, default=None, help="Optional log file path (for windowless pythonw.exe runs)")
    args = ap.parse_args()

    log_fh = None
    if args.log is not None:
        args.log.parent.mkdir(parents=True, exist_ok=True)
        log_fh = args.log.open("a", encoding="utf-8", errors="replace")
        sys.stdout = log_fh
        sys.stderr = log_fh

    try:
        cat_path = ROOT / "docs" / "catalog.json"
        if args.fetch:
            sync_state_from_main()
            src_cfg = json.loads((ROOT / "sources.json").read_text(encoding="utf-8"))
            seed_handles = {
                h for ch in (src_cfg.get("telegram_channels") or [])
                if (h := telegram_discovery.normalize_handle(ch.get("handle")))
            }
            tg_rep = tg_mtproto_radar.collect_mtproto_overlay(ROOT / "docs", seed_handles)
            print(json.dumps({"tg_mtproto_radar": tg_rep}, ensure_ascii=True), flush=True)
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["RADAR_ALLOW_TUN_FAKEIP"] = (env.get("RADAR_ALLOW_TUN_FAKEIP") or "1").strip() or "1"
            env.setdefault("KEENABLE_MODE", "disabled")
            env.setdefault("PROVIDER_MODE", "disabled")
            env.setdefault("ENABLE_BROWSER_WAF_FALLBACK", "0")
            py_exec = sys.executable
            if py_exec.lower().endswith("pythonw.exe"):
                cand_py = Path(py_exec).with_name("python.exe")
                if cand_py.exists():
                    py_exec = str(cand_py)
            radar_cmd = [py_exec, str(ROOT / "radar.py"), "--profile", "ru-local"]
            overlay_file = ROOT / "docs" / "ru_local_overlay.json"
            if tg_rep.get("status") == "ok" and overlay_file.exists():
                radar_cmd.extend(["--overlay", str(overlay_file)])
            proc = subprocess.run(
                radar_cmd,
                cwd=str(ROOT),
                env=env,
                stdout=log_fh if log_fh is not None else None,
                stderr=log_fh if log_fh is not None else None,
                **_no_window_kwargs(),
            )
            if proc.returncode != 0:
                raise subprocess.CalledProcessError(proc.returncode, radar_cmd)
        else:
            raw = urllib.request.urlopen(
                urllib.request.Request(
                    f"https://raw.githubusercontent.com/{REPO}/main/docs/catalog.json",
                    headers={"User-Agent": "hackathon-radar-local-llm"},
                ),
                timeout=25,
                context=_ssl_context(),
            ).read()
            cat_path.write_bytes(raw)

        catalog = json.loads(cat_path.read_text(encoding="utf-8"))
        updated = llm_judge.curate_catalog(catalog, live=True)
        cat_path.write_text(json.dumps(updated, ensure_ascii=False, indent=2), encoding="utf-8")
        meta = updated["llm_judge"]

        # Keep docs/health.json counts and docs/digest.md synchronized with curated catalog
        health_path = ROOT / "docs" / "health.json"
        if health_path.exists():
            try:
                health = json.loads(health_path.read_text(encoding="utf-8"))
                if isinstance(health, dict):
                    health["review_count"] = updated["review_count"]
                    health["filtered_noise_count"] = updated["filtered_noise_count"]
                    health["llm_judge"] = meta
                    health_path.write_text(json.dumps(health, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass
        digest_path = ROOT / "docs" / "digest.md"
        try:
            notify.main([
                "--digest-only",
                "--catalog", str(cat_path),
                "--health", str(health_path),
                "--digest", str(digest_path),
            ])
        except Exception:
            pass

        print(json.dumps({"llm_judge": meta, "review_count": updated["review_count"]}, ensure_ascii=True), flush=True)

        if args.push:
            sha = push_files_to_github(
                [
                    f
                    for f in (
                        "docs/catalog.json",
                        "docs/health.json",
                        "docs/digest.md",
                        "docs/llm_cache.json",
                        "docs/channel_state.json",
                        "docs/discovered_channels.json",
                    )
                    if (ROOT / f).exists()
                ],
                f"Local LLM curation via GeminiTaskGateway (review={updated['review_count']}, rejected={meta['rejected_to_noise']})",
            )
            print("PUSHED:", sha, flush=True)
    finally:
        if log_fh is not None:
            log_fh.close()


if __name__ == "__main__":
    main()
