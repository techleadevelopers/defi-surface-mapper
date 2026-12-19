"""Fetch deterministic protocol artifacts for autonomous local analysis."""
from __future__ import annotations

import hashlib
import io
import tarfile
import time
from typing import Any

from .idl_cache import cache_slot, load_cached_idl, store_cached_idl
from .onchain_binding import canonical_hash

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


CATALOG: dict[str, dict[str, Any]] = {
    "5ocnV1qiCgaQR8Jb8xWnVbApfaygJ8tNoZfgPwsgx9kx": {
        "protocol": "sanctum", "architecture": "token_contract",
        # The old sanctum-sdk repository is no longer the controller source.
        # Keep it as the operator-supplied repo in the finding, but resolve
        # artifacts from the current official repository as an explicit alias.
        "repo_url": "https://github.com/igneous-labs/inf-1.5",
        "source_repo_url": "https://github.com/igneous-labs/inf-1.5",
        "idl_repos": (
            ("https://github.com/igneous-labs/inf-1.5", ("idl/inf_controller.json",)),
        ),
        "source_paths": (
            "README.md", "Cargo.toml", "controller/program/src/lib.rs",
            "controller/program/src/instructions/mod.rs",
        ),
    },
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
    "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn": {
        "protocol": "hylo", "architecture": "stablecoin",
        "repo_url": "https://github.com/hylo-so/sdk",
        "source_repo_url": "https://github.com/hylo-so/sdk",
        "source_paths": (
            "hylo-core/src/lib.rs", "hylo-core/src/earn_pool_math.rs",
            "hylo-idl/src/lib.rs", "hylo-idl/src/exchange.rs",
            "hylo-idl/src/earn_pool.rs", "hylo-idl/src/router.rs",
        ),
        # hylo-idl publishes generated Anchor JSON in the crate package while
        # the SDK remains the source/intelligence repository.
        "idl_crates": (("hylo-idl", "2.6.4", ("idls/hylo_exchange.json",)),),
        "risk_surface_hints": {
            "cache_window": "epoch",
            "price_sources": ["live", "stored"],
            "stale_pricing": True,
        },
        # Research supplied by the operator is carried as a manifest. It is
        # intentionally not an executable transaction sequence: concrete
        # accounts, args, and local-fork evidence are still required below.
        "p3_research": {
            "status": "supplied",
            "invariant": "live and epoch-stored collateral prices must remain consistent",
            "sequence": [
                "donate SOL to change the live rate",
                "sell hyloSOL using the live rate",
                "rebuy through xSOL using the stored epoch rate",
                "burn/redeem hyUSD through the Earn Pool",
            ],
            "required_evidence": [
                "concrete_accounts_and_args", "local_fork_transaction",
                "observed_state_before_after", "independent_validation", "net_usd",
            ],
            "source": "operator_supplied_research",
        },
        # This is deliberately a placeholder claim until an independent
        # citation is supplied; it can be displayed but cannot promote a
        # finding or increase verification confidence.
        "documented_vulnerabilities": [{
            "source": "operator_claim", "title":
                "Hylo stale-price/cache-window incident (11/12/2026): live vs stored price gap",
            "date": "2026-12-11", "incident_date": "2026-12-11",
            "exploited_in_incident": True, "severity_at_reporting": "high",
            "severity_current": "high", "amount_usd": 9860000,
            "flash_loans": 11, "duration_seconds": 12,
            "donation_sol": 25000, "price_gap_pct": 13,
        }],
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
        for attempt in range(3):
            response = requests.get(url, headers=headers, timeout=20)
            if response.status_code == 200:
                return response.content, None
            if response.status_code not in (429, 500, 502, 503, 504) or attempt == 2:
                return None, f"http_{response.status_code}"
            time.sleep(min(2.0, 0.25 * (2 ** attempt)))
        return None, "retry_exhausted"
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


def _fetch_public_onchain_idl(program_id: str, env: dict[str, str]):
    """Try a public IDL index before repository heuristics.

    The index is only an artifact source; its response still has to contain a
    real instruction list before it can enter contract analysis.
    """
    base = str(env.get("SOLANA_IDLS_URL") or
               "https://idl.solana.com/api/idl?programId={program_id}")
    url = base.replace("{program_id}", str(program_id))
    raw, error = _get(url, env)
    evidence = [{"source": "public_idl_api", "status": error or "http_200", "url": url}]
    if not raw:
        return None, None, evidence
    try:
        import json
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        evidence[0]["status"] = "invalid_json"
        return None, None, evidence
    if isinstance(value, dict) and isinstance(value.get("instructions"), list):
        evidence[0].update({"status": "ok", "sha256": hashlib.sha256(raw).hexdigest()})
        return value, url, evidence
    evidence[0]["status"] = "idl_missing_or_empty"
    return None, None, evidence


def _fetch_source_snapshot(repo_url: str, env: dict[str, str], paths: tuple[str, ...] | None = None) -> dict[str, Any]:
    parts = _repo_parts(repo_url)
    if not parts:
        return {"status": "unavailable", "files": []}
    owner, repo = parts
    default_files = ("Anchor.toml", "Cargo.toml", "README.md", "src/lib.rs",
                     f"programs/{repo}/src/lib.rs")
    # Catalog-specific paths are preferred, but a renamed/moved source layout
    # must not turn into an unexplained `unavailable` result when standard
    # repository metadata is still fetchable.
    files = tuple(dict.fromkeys([*(paths or ()), *default_files]))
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


def _fetch_idl_crate(crate: str, version: str, paths: tuple[str, ...], env: dict[str, str]):
    """Fetch generated JSON IDLs from a crates.io package without trusting source prose."""
    if requests is None:
        return None, None, [{"source": "protocol_idl", "status": "requests_unavailable"}]
    url = f"https://crates.io/api/v1/crates/{crate}/{version}/download"
    try:
        response = requests.get(url, headers={"User-Agent": "defi-recon"}, timeout=30)
        if response.status_code != 200:
            return None, None, [{"source": "protocol_idl", "status": f"http_{response.status_code}", "url": url}]
        archive = tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz")
    except Exception as exc:
        return None, None, [{"source": "protocol_idl", "status": type(exc).__name__, "url": url}]
    import json
    evidence = []
    wanted = set(paths)
    for member in archive.getmembers():
        name = member.name.split("/", 1)[-1]
        if name not in wanted:
            continue
        handle = archive.extractfile(member)
        if handle is None:
            continue
        raw = handle.read()
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            evidence.append({"source": "protocol_idl", "status": "invalid_json", "path": name})
            continue
        if isinstance(value, dict) and isinstance(value.get("instructions"), list):
            return value, f"{url}#{name}", evidence + [{
                "source": "protocol_idl", "status": "ok", "url": url,
                "path": name, "sha256": hashlib.sha256(raw).hexdigest(),
            }]
    return None, None, evidence or [{"source": "protocol_idl", "status": "path_not_found", "url": url}]


def _reference_slot(env: dict[str, str]) -> int | None:
    explicit = cache_slot(env)
    if explicit is not None or requests is None or not env.get("SOLANA_RPC_URL"):
        return explicit
    try:
        response = requests.post(env["SOLANA_RPC_URL"], json={"jsonrpc": "2.0", "id": 1,
                                            "method": "getSlot", "params": []}, timeout=20)
        payload = response.json()
        value = (payload.get("result") if isinstance(payload, dict) else None)
        return int(value) if value is not None else None
    except Exception:
        return None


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
    # A user-supplied repository is also a first-class artifact source.  Do
    # not require a hard-coded protocol catalog entry just to try conventional
    # Anchor IDL locations; failures remain explicit and fail closed.
    if not entry and result.get("repo_url"):
        entry = {
            "protocol": str(result.get("protocol") or "unknown").lower(),
            "architecture": result.get("architecture", "unknown"),
            "repo_url": result["repo_url"],
            "source_repo_url": result["repo_url"],
            "idl_paths": (
                "target/idl/{program}.json", "target/idl/{protocol}.json",
                "idl/{program}.json", "idl/{protocol}.json", "idl.json",
                "target/idl/idl.json",
            ),
        }
    if not entry:
        return result
    result.setdefault("protocol", entry["protocol"])
    result.setdefault("architecture", entry["architecture"])
    result.setdefault("repo_url", entry["repo_url"])
    source_repo_url = str(entry.get("source_repo_url") or result["repo_url"])
    result.setdefault("source_repo_url", source_repo_url)
    if entry.get("risk_surface_hints"):
        merged_surface = dict(entry["risk_surface_hints"])
        merged_surface.update(result.get("risk_surface") or {})
        result["risk_surface"] = merged_surface
    if entry.get("documented_vulnerabilities"):
        result["documented_vulnerabilities"] = list(result.get("documented_vulnerabilities") or []) + entry["documented_vulnerabilities"]
    if entry.get("p3_research"):
        result.setdefault("p3_research", entry["p3_research"])
    target_program = next((value for value in program_ids if value), None)
    reference_slot = _reference_slot(env)
    cached_idl, cache_evidence = load_cached_idl(target_program, reference_slot, env) if target_program else (None, None)
    if cache_evidence:
        result.setdefault("search_evidence", []).append(cache_evidence)
    if isinstance(result.get("idl"), dict) and result["idl"].get("instructions"):
        if target_program:
            store_cached_idl(target_program, reference_slot, result["idl"], env)
        result.setdefault("source_snapshot", _fetch_source_snapshot(source_repo_url, env))
        return result
    if cached_idl:
        result["idl"] = cached_idl
        result["idl_hash"] = canonical_hash(cached_idl)
        result["idl_url"] = f"cache://idl/{target_program}/{reference_slot}"
        result["artifact_source"] = "idl_cache"
        result["source_snapshot"] = _fetch_source_snapshot(source_repo_url, env)
        return result
    repositories = entry.get("idl_repos")
    crates = entry.get("idl_crates")
    public_idl = None
    public_url = None
    public_evidence: list[dict[str, Any]] = []
    if target_program:
        public_idl, public_url, public_evidence = _fetch_public_onchain_idl(target_program, env)
    if public_idl:
        idl, url, idl_repo_url, evidence = public_idl, public_url, "https://idl.solana.com", public_evidence
    elif crates:
        idl = url = idl_repo_url = None
        evidence = list(public_evidence)
        for crate, version, paths in crates:
            idl, url, attempts = _fetch_idl_crate(crate, version, paths, env)
            evidence.extend(attempts)
            if idl:
                idl_repo_url = f"https://crates.io/crates/{crate}/{version}"
                break
    elif repositories:
        idl, url, idl_repo_url, repo_evidence = _fetch_idl_from_repositories(repositories, env)
        evidence = public_evidence + repo_evidence
    else:
        protocol_slug = str(result.get("protocol") or entry.get("protocol") or "protocol").lower()
        paths = tuple(str(path).replace("{program}", target_program or "program")
                      .replace("{protocol}", protocol_slug)
                      for path in entry.get("idl_paths", ()))
        idl, url, repo_evidence = _fetch_idl(result["repo_url"], paths, env)
        evidence = public_evidence + repo_evidence
        idl_repo_url = result["repo_url"] if idl else None
    result["search_evidence"] = list(result.get("search_evidence") or []) + evidence
    if idl:
        result["idl"] = idl
        result["idl_hash"] = canonical_hash(idl)
        result["idl_url"] = url
        result["idl_repo_url"] = idl_repo_url
        result["artifact_source"] = "official_crate_idl" if crates else "official_github_idl"
        if target_program:
            stored = store_cached_idl(target_program, reference_slot, idl, env)
            if stored:
                result["search_evidence"].append(stored)
        result["idl_resolution_status"] = "ready"
    else:
        statuses = [str(item.get("status")) for item in evidence if isinstance(item, dict)]
        result["idl_resolution_status"] = "repo_unavailable" if statuses and all(
            status == "http_404" for status in statuses) else "idl_unavailable"
        result["artifact_blocking_reasons"] = ["repo_unavailable" if result["idl_resolution_status"] == "repo_unavailable"
                                                else "idl_unavailable"]
    # Source evidence is independent from IDL availability. This preserves a
    # useful source snapshot while still leaving the planner fail-closed when
    # no usable IDL was found.
    result["source_snapshot"] = _fetch_source_snapshot(source_repo_url, env, entry.get("source_paths"))
    return result
