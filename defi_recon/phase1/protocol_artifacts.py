"""Fetch deterministic protocol artifacts for autonomous local analysis."""
from __future__ import annotations

import hashlib
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


CATALOG: dict[str, dict[str, Any]] = {
    "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD": {
        "protocol": "kamino", "architecture": "lending_cdp",
        "repo_url": "https://github.com/Kamino-Finance/klend",
        # The Rust program and the generated IDL are published separately.
        # Keep repo_url/source_repo_url pointed at the program source, while
        # looking for the IDL in the SDK first and the interface crate second.
        "source_repo_url": "https://github.com/Kamino-Finance/klend",
        "idl_repos": (
            ("https://github.com/Kamino-Finance/klend-sdk", ("src/idl/klend.json",)),
            ("https://github.com/Kamino-Finance/klend", (
                "libs/klend-interface/idl/klend.json",
                "libs/klend-interface/src/idl/klend.json",
                "libs/klend-interface/src/idl.json",
            )),
        ),
    },
    "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": {
        "protocol": "pumpfun", "architecture": "launchpad",
        "repo_url": "https://github.com/pump-fun/pump-public-docs",
        "idl_paths": ("pump.json", "idl/pump.json", "idl/pump.jsonl"),
    },
    "MFv2hWf31Z9kbCa1snEPYctwafyhdvnV7FZnsebVacA": {
        "protocol": "marginfi", "architecture": "lending_cdp",
        "repo_url": "https://github.com/0dotxyz/marginfi-v2",
        "idl_paths": ("idl/marginfi.json", "marginfi.json", "target/idl/marginfi.json"),
    },
    "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C": {
        "protocol": "raydium", "architecture": "amm",
        "repo_url": "https://github.com/raydium-io/raydium-idl",
        "idl_paths": ("raydium_cp_swap.json", "idl/raydium_cp_swap.json"),
    },
    "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK": {
        "protocol": "raydium", "architecture": "amm",
        "repo_url": "https://github.com/raydium-io/raydium-idl",
        "idl_paths": ("raydium_clmm.json", "idl/raydium_clmm.json"),
    },
    "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc": {
        "protocol": "orca_whirlpool", "architecture": "amm",
        "repo_url": "https://github.com/orca-so/whirlpools",
        "source_repo_url": "https://github.com/orca-so/whirlpools",
        # The official source repository is separate from this versioned IDL
        # mirror; provenance records both URLs and the fetched hash.
        "idl_repos": (
            ("https://github.com/0xfnzero/solana-program-idls", ("orca_whirlpool.json",)),
            ("https://github.com/orca-so/whirlpools", (
                "ts-sdk/whirlpool/src/idl/whirlpool.json",
                "target/idl/whirlpool.json",
            )),
        ),
    },
}


def _repo_parts(repo_url: str) -> tuple[str, str] | None:
    prefix = "https://github.com/"
    value = str(repo_url or "").rstrip("/")
    if not value.startswith(prefix):
        return None
    parts = value[len(prefix):].split("/")
    return (parts[0], parts[1]) if len(parts) >= 2 and all(parts[:2]) else None


def _get(url: str, env: dict[str, str]) -> tuple[bytes | None, str | None]:
    if requests is None:
        return None, "requests_unavailable"
    headers = {"Accept": "application/json, text/plain"}
    token = str(env.get("GITHUB_TOKEN") or "").split(",", 1)[0].strip()
    if token and "github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = requests.get(url, headers=headers, timeout=20)
        if response.status_code != 200:
            return None, f"http_{response.status_code}"
        return response.content, None
    except Exception as exc:  # network failures are evidence, not crashes
        return None, type(exc).__name__


def _fetch_idl(repo_url: str, paths: tuple[str, ...], env: dict[str, str]) -> tuple[dict[str, Any] | None, str | None, list[dict[str, Any]]]:
    parts = _repo_parts(repo_url)
    if not parts:
        return None, None, [{"source": "protocol_artifact", "status": "invalid_repo"}]
    owner, repo = parts
    evidence: list[dict[str, Any]] = []
    branches = ("main", "master")
    for branch in branches:
        for path in paths:
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            raw, error = _get(url, env)
            if error:
                evidence.append({"source": "protocol_idl", "status": error, "url": url})
                continue
            try:
                import json
                value = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                evidence.append({"source": "protocol_idl", "status": "invalid_json", "url": url})
                continue
            if isinstance(value, dict) and isinstance(value.get("instructions"), list):
                evidence.append({"source": "protocol_idl", "status": "ok", "url": url,
                                 "sha256": hashlib.sha256(raw).hexdigest()})
                return value, url, evidence
    return None, None, evidence


def _fetch_idl_from_repositories(
    repositories: tuple[tuple[str, tuple[str, ...]], ...],
    env: dict[str, str],
) -> tuple[dict[str, Any] | None, str | None, str | None, list[dict[str, Any]]]:
    """Try ordered IDL repositories and retain provenance of the winner."""
    evidence: list[dict[str, Any]] = []
    for repo_url, paths in repositories:
        idl, url, attempts = _fetch_idl(repo_url, paths, env)
        evidence.extend(attempts)
        if idl:
            return idl, url, repo_url, evidence
    return None, None, None, evidence


def _fetch_source_snapshot(repo_url: str, env: dict[str, str]) -> dict[str, Any]:
    parts = _repo_parts(repo_url)
    if not parts:
        return {"status": "unavailable", "files": []}
    owner, repo = parts
    files = ("Anchor.toml", "Cargo.toml", "README.md", "src/lib.rs",
             f"programs/{repo}/src/lib.rs")
    found = []
    for branch in ("main", "master"):
        for path in files:
            url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            raw, error = _get(url, env)
            if error or raw is None:
                continue
            if len(raw) > 256 * 1024:
                raw = raw[:256 * 1024]
            found.append({"path": path, "url": url,
                          "sha256": hashlib.sha256(raw).hexdigest(),
                          "content": raw.decode("utf-8", "replace")})
    return {"status": "available" if found else "unavailable", "files": found}


def enrich_protocol_artifacts(candidate: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
    """Attach catalog identity and an official IDL when one is available."""
    result = dict(candidate)
    program_ids = list(result.get("program_ids") or [])
    for item in result.get("programs", []) or []:
        if isinstance(item, dict) and item.get("program_id"):
            program_ids.append(item["program_id"])
    entry = next((CATALOG.get(value) for value in program_ids if value in CATALOG), None)
    if entry is None and not program_ids:
        protocol = str(result.get("protocol") or "").lower()
        entry = next((value for value in CATALOG.values() if value["protocol"] == protocol), None)
    if not entry:
        return result
    result.setdefault("protocol", entry["protocol"])
    result.setdefault("architecture", entry["architecture"])
    result.setdefault("repo_url", entry["repo_url"])
    source_repo_url = str(entry.get("source_repo_url") or result["repo_url"])
    result.setdefault("source_repo_url", source_repo_url)
    if isinstance(result.get("idl"), dict) and result["idl"].get("instructions"):
        result.setdefault("source_snapshot", _fetch_source_snapshot(source_repo_url, env))
        return result
    repositories = entry.get("idl_repos")
    if repositories:
        idl, url, idl_repo_url, evidence = _fetch_idl_from_repositories(repositories, env)
    else:
        idl, url, evidence = _fetch_idl(result["repo_url"], entry["idl_paths"], env)
        idl_repo_url = result["repo_url"] if idl else None
    result["search_evidence"] = list(result.get("search_evidence") or []) + evidence
    if idl:
        result["idl"] = idl
        result["idl_url"] = url
        result["idl_repo_url"] = idl_repo_url
        result["artifact_source"] = "official_github_idl"
    # Source evidence is independent from IDL availability. This preserves a
    # useful source snapshot while still leaving the planner fail-closed when
    # no usable IDL was found.
    result["source_snapshot"] = _fetch_source_snapshot(source_repo_url, env)
    return result
