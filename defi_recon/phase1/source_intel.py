"""Source Intelligence — docs, verified source, repo, audits, incidents."""
from __future__ import annotations

import os
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def fetch_github_repo_meta(repo: str, token: str) -> dict | None:
    if not token or requests is None:
        return None
    try:
        r = requests.get(
            f"https://api.github.com/repos/{repo}",
            headers={"Authorization": f"token {token}", "User-Agent": "defi-recon"},
            timeout=30,
        )
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


def search_incidents(term: str, limit: int = 5) -> list[dict]:
    """Placeholder: wire to an RSS/web search source in production.

    For now returns an empty list so Phase 1 never fabricates incidents.
    """
    return []


def attach_source_intel(record: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
    token = env.get("GITHUB_TOKEN", "")
    for prog in record.get("programs", []):
        repo = prog.get("repo_url")
        if repo and token:
            meta = fetch_github_repo_meta(repo.replace("https://github.com/", ""), token)
            if meta:
                prog["verified_source"] = bool(meta.get("archived") is False)
    return record