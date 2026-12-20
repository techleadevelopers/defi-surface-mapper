"""Source Intelligence — docs, verified source, repo, audits, incidents."""
from __future__ import annotations

import base64
import hashlib
import os
import re
import time
from copy import deepcopy
from urllib.parse import quote, urlparse
from typing import Any

from ..evidence import evidence_source, is_usable_evidence
from .onchain_binding import (assess_evidence_provenance, bind_idl_to_deployment, parse_program_data,
                               parse_program_data_address, run_idl_drift_verifier,
                               run_solana_verify_from_repo)

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

try:
    import feedparser
except ImportError:  # pragma: no cover
    feedparser = None


_INCIDENT_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}
_INCIDENT_PROVIDER_LOG: dict[str, list[dict[str, Any]]] = {}
_GITHUB_SEARCH_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_PROTOCOL_IDENTITY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_GITHUB_RATE_STATE = {"window_start": 0.0, "requests": 0, "blocked_until": 0.0,
                      "requester": None}
_GITHUB_TOKEN_STATES: dict[int, dict[str, float]] = {}
_GITHUB_TOKEN_CURSOR = 0
_INDEPENDENT_RESOLUTION_SOURCES = {"solscan_verification", "otter_verify_pda", "idl_catalog",
                                  "solscan_idl", "metaplex", "github"}
_DIRECT_EVIDENCE_SOURCES = {"solscan_verification", "otter_verify_pda", "idl_catalog",
                            "solscan_idl", "metaplex", "github_oficial", "github_official", "rpc"}

_KNOWN_PROTOCOL_ALIASES = {
    "kamino": "kamino", "marginfi": "marginfi", "allbridge": "allbridge",
    "pump.fun": "pumpfun", "pumpfun": "pumpfun", "switchboard": "switchboard",
    "drift": "drift", "hylo": "hylo", "solend": "solend", "jito": "jito",
    "sanctum": "sanctum", "orca": "orca", "raydium": "raydium",
    "meteora": "meteora", "marinade": "marinade", "tensor": "tensor",
    "wormhole": "wormhole", "saber": "saber", "parcl": "parcl",
}
_PROTOCOL_TITLE_NOISE = {"explained", "cross", "solana", "exploit", "hack", "incident",
                         "attack", "breach", "vulnerability", "discloses", "disclosure"}


def fetch_github_repo_meta(repo: str, token: str = "") -> dict | None:
    # Public repository metadata must remain available without a PAT.
    if requests is None:
        return None
    try:
        headers = {"User-Agent": "defi-recon"}
        if token:
            headers["Authorization"] = f"token {token}"
        response = requests.get(
            f"https://api.github.com/repos/{repo}",
            headers=headers,
            timeout=30,
        )
        response.raise_for_status()
        metadata = response.json()
        if not isinstance(metadata, dict):
            return None
        branch = metadata.get("default_branch") or "main"
        commit_response = requests.get(
            f"https://api.github.com/repos/{repo}/commits/{quote(str(branch), safe='')}",
            headers=headers,
            timeout=30,
        )
        if commit_response.ok:
            commit_payload = commit_response.json()
            metadata["head_commit"] = commit_payload.get("sha") if isinstance(commit_payload, dict) else None
        return metadata
    except Exception:
        return None


def _rpc(rpc_url: str, method: str, params: list) -> dict:
    if not rpc_url or requests is None:
        raise RuntimeError("RPC unavailable")
    response = requests.post(rpc_url, json={"jsonrpc": "2.0", "id": 1,
                                            "method": method, "params": params}, timeout=30)
    response.raise_for_status()
    return response.json()


def _base58_encode(value: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(value, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    return "1" * (len(value) - len(value.lstrip(b"\0"))) + (encoded or "")


def _base58_decode(value: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        number = number * 58 + alphabet.index(char)
    return b"\0" * (len(value) - len(value.lstrip("1"))) + (number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b"")


OTTER_VERIFY_PROGRAM_ID = "verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC"
SOLANA_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
TOKEN_PROGRAM_IDS = {
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "TokenzQdBNbLqP5VEhdkAS6EPFQY5c8w8fNwYh6h7X3",
}
UPGRADEABLE_LOADER_ID = "BPFLoaderUpgradeab1e11111111111111111111111"
LEGACY_LOADER_ID = "BPFLoader2111111111111111111111111111111111"


def is_valid_solana_address(value: Any) -> bool:
    """Validate the textual Solana address contract before any lookup."""
    return bool(SOLANA_BASE58_RE.fullmatch(str(value or "").strip()))


def _ed25519_on_curve(public_key: bytes) -> bool:
    if len(public_key) != 32:
        return True
    y = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    if y >= 2 ** 255:
        return True
    d = (-121665 * pow(121666, -1, 2 ** 255 - 19)) % (2 ** 255 - 19)
    yy = (y * y) % (2 ** 255 - 19)
    xx = ((yy - 1) * pow(d * yy + 1, -1, 2 ** 255 - 19)) % (2 ** 255 - 19)
    x = pow(xx, (2 ** 255 - 19 + 3) // 8, 2 ** 255 - 19)
    return (x * x - xx) % (2 ** 255 - 19) == 0


def derive_otter_verify_pda(program_id: str) -> str | None:
    try:
        seed = _base58_decode(program_id)
        verify_program = _base58_decode(OTTER_VERIFY_PROGRAM_ID)
        for bump in range(255, -1, -1):
            digest = hashlib.sha256(seed + bytes([bump]) + verify_program + b"ProgramDerivedAddress").digest()
            if not _ed25519_on_curve(digest):
                return _base58_encode(digest)
    except (ValueError, OverflowError):
        return None
    return None


def _find_url(value: Any) -> str | None:
    if isinstance(value, str):
        match = re.search(r"https?://[^\s\"']+", value)
        return match.group(0).rstrip(".,)") if match else None
    if isinstance(value, dict):
        for nested in value.values():
            found = _find_url(nested)
            if found:
                return found
    if isinstance(value, list):
        for nested in value:
            found = _find_url(nested)
            if found:
                return found
    return None


def _find_value(value: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        for key in keys:
            if value.get(key):
                return value[key]
        for nested in value.values():
            found = _find_value(nested, keys)
            if found:
                return found
    if isinstance(value, list):
        for nested in value:
            found = _find_value(nested, keys)
            if found:
                return found
    return None


def _onchain_cascade_request(url: str, params: dict[str, Any] | None = None,
                             headers: dict[str, str] | None = None) -> tuple[Any | None, dict[str, Any]]:
    if requests is None or not url:
        return None, {"status": "unavailable", "reason": "requests_unavailable"}
    try:
        response = requests.get(url, params=params or {}, headers=headers or {}, timeout=15)
        http_status = getattr(response, "status_code", None)
        if http_status in {401, 404}:
            return None, {"status": f"http_{http_status}", "http_status": http_status}
        response.raise_for_status()
        return response.json(), {"status": "ok"}
    except Exception as exc:
        error_type = type(exc).__name__
        if "timeout" in error_type.lower():
            return None, {"status": "timeout", "reason": error_type}
        return None, {"status": "unavailable", "reason": error_type}


def _solscan_headers(env: dict[str, str]) -> dict[str, str]:
    """Build Solscan-only authentication headers; never apply them globally."""
    key = str(env.get("SOLSCAN_API_KEY") or "").strip()
    if not key:
        return {}
    header = str(env.get("SOLSCAN_AUTH_HEADER") or "token").strip()
    return {header: key} if header else {}


def _provenance_from_evidence(evidence: list[dict[str, Any]]) -> dict[str, dict[str, list[str]]]:
    """Convert successful independent source observations into provenance.

    Failed lookups and hypotheses are deliberately excluded. GitHub is direct
    only when the response explicitly identifies an official repository.
    """
    direct: set[str] = set()
    inferred: set[str] = set()

    for item in evidence:
        if not isinstance(item, dict):
            continue
        source = evidence_source(item)
        if not is_usable_evidence(item):
            continue
        if source == "github" and item.get("official_candidate") is not True:
            inferred.add("github")
            continue
        if source == "github":
            source = "github_oficial"
        if source in _DIRECT_EVIDENCE_SOURCES:
            direct.add(source)
    return {"direct": sorted(direct), "inferred": sorted(inferred)}


def _merge_evidence_provenance(record: dict[str, Any], evidence: list[dict[str, Any]]) -> None:
    derived = _provenance_from_evidence(evidence)
    current_origins = record.get("evidence_origins") or {}
    current_basis = record.get("evidence_basis") or {}
    if not isinstance(current_origins, dict):
        current_origins = {}
    if not isinstance(current_basis, dict):
        current_basis = {}
    direct = set(current_origins.get("direct") or []) | set(derived["direct"])
    inferred = set(current_origins.get("inferred") or []) | set(derived["inferred"])
    if record.get("architecture") not in (None, "", "unknown") or record.get("risk_surface"):
        inferred.add("structured_enrichment")
    record["evidence_origins"] = {"direct": sorted(direct), "inferred": sorted(inferred)}
    record["evidence_basis"] = {
        "direct": sorted(set(current_basis.get("direct") or []) | direct),
        "inferred": sorted(set(current_basis.get("inferred") or []) | inferred),
    }


_DEFAULT_FALLBACK_ORDER = (
    "github_repo_search", "github_code_search", "solscan_verification", "otter_pda",
    "idl_catalog", "solscan_idl", "metaplex", "protocol_program_ids", "manual_override")
_KNOWN_FALLBACK_SOURCES = frozenset(_DEFAULT_FALLBACK_ORDER)


def _fallback_order_details(env: dict[str, Any], config: dict[str, Any] | None = None) -> tuple[list[str], list[str]]:
    """Resolve env > YAML > default and reject unknown source names."""
    explicit_env = env.get("ENRICHMENT_FALLBACK_ORDER")
    raw = explicit_env or env.get("_ENRICHMENT_FALLBACK_ORDER")
    if not raw and config:
        raw = ((config.get("phase1", {}).get("enrichment", {})
                .get("fallback_order")) if isinstance(config, dict) else None)
    if isinstance(raw, (list, tuple)):
        values = [str(item).strip().lower() for item in raw if str(item).strip()]
    else:
        values = [item.strip().lower() for item in str(raw or "").split(",") if item.strip()]
    values = list(dict.fromkeys(values or _DEFAULT_FALLBACK_ORDER))
    unknown = [item for item in values if item not in _KNOWN_FALLBACK_SOURCES]
    return ([] if unknown else values), unknown


def _fallback_order(env: dict[str, Any], config: dict[str, Any] | None = None) -> list[str]:
    return _fallback_order_details(env, config)[0]


def resolve_rpc_program_cascade(program_id: str, env: dict[str, str], mint: str | None = None,
                               config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resolve independent runtime sources in configured failover order.

    GitHub entries are intentionally skipped here: RPC/runtime discovery never
    opens GitHub search, but continues with Solscan/Otter/IDL/Metaplex.
    """
    if not is_valid_solana_address(program_id):
        return {"resolution_source": "none", "resolution_reason": "invalid_program_id",
                "search_evidence": [{"source": "program_id_validation",
                                     "status": "invalid_program_id"}]}
    fallback_order, unknown_sources = _fallback_order_details(env, config)
    if unknown_sources:
        return {"resolution_source": "none", "resolution_reason": "invalid_fallback_order",
                "search_evidence": [{"source": "enrichment_config",
                                     "status": "invalid_config",
                                     "unknown_sources": unknown_sources}]}
    evidence: list[dict[str, Any]] = []
    rpc_url = env.get("SOLANA_RPC_URL", "")
    direct_steps = {"solscan_verification", "otter_pda", "idl_catalog", "solscan_idl", "metaplex"}
    for step in fallback_order:
        if step not in direct_steps:
            continue
        if step == "otter_pda":
            pda = derive_otter_verify_pda(program_id)
            if not pda or not rpc_url:
                continue
            try:
                response = _rpc(rpc_url, "getAccountInfo", [pda, {"encoding": "base64"}])
                value = (response.get("result") or {}).get("value") or {}
                data = value.get("data") or []
                raw = base64.b64decode(data[0]) if isinstance(data, list) and data else b""
                text = raw.decode("utf-8", errors="ignore")
                repo_url = _find_url(text)
                commit = re.search(r"\b[0-9a-f]{40}\b", text, re.I)
                evidence.append({"source": "otter_verify_pda", "pda": pda,
                                 "status": "ok" if value else "empty",
                                 "commit_hash": commit.group(0) if commit else None})
                if repo_url:
                    result = {"resolution_source": "otter_verify_pda", "repo_url": repo_url,
                              "commit_hash": commit.group(0) if commit else None,
                              "search_evidence": evidence}
                    _merge_evidence_provenance(result, evidence)
                    return result
            except Exception as exc:
                evidence.append({"source": "otter_verify_pda", "status": "unavailable",
                                 "reason": type(exc).__name__})
        elif step == "solscan_verification":
            verification_url = env.get("SOLSCAN_VERIFICATION_URL", "")
            if not verification_url:
                evidence.append({"source": "solscan_verification", "status": "unsupported",
                                 "program_id": program_id})
                continue
            payload, status = _onchain_cascade_request(
                verification_url.format(program_id=program_id), None, _solscan_headers(env))
            verified = _find_value(payload, ("verified", "isVerified")) if payload else False
            repo_url = _find_url(payload) if verified is True else None
            evidence.append({"source": "solscan_verification", "status": status["status"],
                             "verified": bool(verified), "program_id": program_id})
            if verified is True:
                result = {"resolution_source": "solscan_verification", "repo_url": repo_url,
                          "search_evidence": evidence}
                _merge_evidence_provenance(result, evidence)
                return result
        elif step == "idl_catalog":
            idl = _lookup_idl_by_program(program_id, env)
            evidence.extend(idl.pop("search_evidence", []))
            if idl.get("id") or idl.get("idl"):
                idl["search_evidence"] = evidence
                _merge_evidence_provenance(idl, evidence)
                return idl
        elif step == "solscan_idl":
            solscan_idl_url = env.get("SOLSCAN_IDL_URL", "")
            if not solscan_idl_url:
                evidence.append({"source": "solscan_idl", "status": "unsupported",
                                 "program_id": program_id})
                continue
            payload, status = _onchain_cascade_request(
                solscan_idl_url.format(program_id=program_id), None, _solscan_headers(env))
            evidence.append({"source": "solscan_idl", "status": status["status"], "program_id": program_id})
            if payload and (_find_value(payload, ("idl", "instructions", "accounts")) is not None):
                result = {"resolution_source": "solscan_idl", "idl": payload, "search_evidence": evidence}
                _merge_evidence_provenance(result, evidence)
                return result
        elif step == "metaplex" and mint and rpc_url:
            try:
                payload = _rpc(rpc_url, "getAsset", [mint])
                if (payload.get("result") or {}).get("content"):
                    evidence.append({"source": "metaplex", "mint": mint, "status": "ok"})
                    result = {"resolution_source": "metaplex", "search_evidence": evidence}
                    _merge_evidence_provenance(result, evidence)
                    return result
            except Exception as exc:
                evidence.append({"source": "metaplex", "status": "unavailable", "reason": type(exc).__name__})
    result = {"resolution_source": "none", "resolution_reason": "all_fallbacks_failed",
              "search_evidence": evidence}
    _merge_evidence_provenance(result, evidence)
    return result


def _lookup_idl_by_program(program_id: str, env: dict[str, str]) -> dict[str, Any]:
    url = env.get("SOLANA_IDLS_URL", "")
    if not url:
        return {"search_evidence": [{"source": "idl_catalog", "status": "not_configured",
                                      "program_id": program_id}]}
    payload, status = _onchain_cascade_request(url)
    if not payload:
        return {"search_evidence": [{"source": "idl_catalog", **status}]}
    entries = payload.get("items", payload) if isinstance(payload, dict) else payload
    entries = list(entries.values()) if isinstance(entries, dict) else entries
    for entry in entries or []:
        if isinstance(entry, dict) and _identity_from_payload(entry) == program_id:
            return {"resolution_source": "idl_catalog", "idl": entry,
                    "search_evidence": [{"source": "idl_catalog", "status": "ok", "program_id": program_id}]}
    return {"search_evidence": [{"source": "idl_catalog", "status": "empty", "program_id": program_id}]}


def _parse_upgrade_authority(encoded: str | None) -> str | None:
    if not encoded:
        return None
    raw = base64.b64decode(encoded)
    # UpgradeableLoaderState::ProgramData: tag(4), slot(8), option(1), pubkey(32).
    if len(raw) >= 45 and raw[0:4] == b"\x03\x00\x00\x00" and raw[12] == 1:
        return _base58_encode(raw[13:45])
    return None


def inspect_program_deployment(rpc_url: str, program_id: str,
                              program_data: str | None = None,
                              fork_slot: int | None = None) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []
    try:
        result = _rpc(rpc_url, "getAccountInfo", [program_id, {"encoding": "base64"}])
        rpc_result = result.get("result") or {}
        value = rpc_result.get("value") or {}
        observed_slot = (rpc_result.get("context") or {}).get("slot")
        if not value:
            return {"status": "missing", "account_type": "missing_account",
                    "program_data": None, "bytecode_hash": None,
                    "program_account_owner": None,
                    "program_account_executable": False,
                    "loader": None, "observed_slot": observed_slot,
                    "evidence": [{"type": "program_account", "program_id": program_id,
                                  "account_exists": False}]}
        data = value.get("data") or []
        encoded = data[0] if isinstance(data, list) and data else None
        raw = base64.b64decode(encoded) if encoded else b""
        derived_program_data = parse_program_data_address(raw)
        owner = value.get("owner")
        executable = value.get("executable") is True
        if executable:
            account_type = "program_account"
        elif owner in TOKEN_PROGRAM_IDS and len(raw) == 82:
            account_type = "token_mint_account"
        elif owner in TOKEN_PROGRAM_IDS and len(raw) >= 165:
            account_type = "token_account"
        elif raw[:4] == b"\x03\x00\x00\x00" and parse_program_data(raw).get("valid"):
            account_type = "program_data_account"
        else:
            account_type = "account"
        loader_type = ("upgradeable_loader" if owner == UPGRADEABLE_LOADER_ID else
                       "legacy_loader" if owner == LEGACY_LOADER_ID else
                       "unknown_loader")
        evidence.append({"type": "program_account", "program_id": program_id,
                         "owner": owner, "executable": executable,
                         "account_type": account_type,
                         "loader_type": loader_type,
                         "lamports": value.get("lamports"),
                         "program_data_derived": derived_program_data})
        if not executable:
            return {"status": "not_program", "account_type": account_type,
                    "program_data": None, "bytecode_hash": None,
                    "program_account_owner": owner,
                    "program_account_executable": False,
                    "loader": owner, "observed_slot": observed_slot,
                    "evidence": evidence,
                    "reason": "account_not_executable"}
        program_data = program_data or derived_program_data
        result_data: dict[str, Any] = {"status": "available" if value else "missing",
                                       "account_type": account_type,
                                       "program_data": program_data, "bytecode_hash": None,
                                       "program_account_hash": hashlib.sha256(raw).hexdigest() if raw else None,
                                       "program_account_owner": owner,
                                       "program_account_executable": executable,
                                       "loader": owner,
                                       "observed_slot": observed_slot,
                                       "fork_slot": fork_slot,
                                       "evidence": evidence}
        if program_data:
            pd = _rpc(rpc_url, "getAccountInfo", [program_data, {"encoding": "base64"}])
            pd_result = pd.get("result") or {}
            pd_value = pd_result.get("value") or {}
            result_data["observed_slot"] = (pd_result.get("context") or {}).get("slot") or observed_slot
            pd_data = pd_value.get("data") or []
            pd_raw = base64.b64decode(pd_data[0]) if isinstance(pd_data, list) and pd_data else b""
            parsed = parse_program_data(pd_raw)
            result_data.update({key: parsed.get(key) for key in
                                ("bytecode_hash", "program_data_hash", "deployed_slot", "elf_size")})
            elf = pd_raw[45:] if len(pd_raw) >= 45 else b""
            elf_valid = bool(parsed.get("valid") and elf.startswith(b"\x7fELF"))
            result_data["elf_valid"] = elf_valid
            if parsed.get("valid") and not elf_valid:
                result_data["status"] = "invalid_elf"
                result_data["bytecode_hash"] = None
            result_data["upgrade_authority"] = parsed.get("upgrade_authority")
            result_data["program_data_evidence"] = {"address": program_data,
                                                     "owner": pd_value.get("owner"),
                                                     "data_present": bool(pd_value), "valid_layout": parsed.get("valid"),
                                                     "elf_size": parsed.get("elf_size"),
                                                     "upgrade_authority_observed": bool(result_data["upgrade_authority"]),
                                                     "program_data_hash": parsed.get("program_data_hash")}
            result_data["program_data_owner"] = pd_value.get("owner")
        else:
            result_data["status"] = "program_data_missing"
        return result_data
    except Exception as exc:
        return {"status": "retrieval_failed", "error_type": type(exc).__name__,
                "evidence": evidence}


def inspect_public_source(repo_url: str | None, program_id: str, env: dict[str, str]) -> dict:
    """Classify source availability separately from retrieval failure."""
    if not repo_url:
        return {"status": "unavailable", "evidence": []}
    parsed = urlparse(repo_url)
    if parsed.netloc.lower() != "github.com":
        return {"status": "unavailable", "evidence": [{"type": "source_url", "url": repo_url}]}
    repo = repo_url.rstrip("/").replace("https://github.com/", "")
    meta = fetch_github_repo_meta(repo, env.get("GITHUB_TOKEN", ""))
    if meta is None:
        return {"status": "retrieval_failed", "evidence": [{"type": "source_url", "url": repo_url}]}
    evidence = [{"type": "repository", "url": repo_url,
                 "default_branch": meta.get("default_branch"),
                 "commit_hash": meta.get("head_commit"),
                 "archived": meta.get("archived")}]
    return {"status": "available", "evidence": evidence,
            "deployment": {"program_id": program_id, "repository": repo_url,
                            "commit_hash": meta.get("head_commit"),
                            "correspondence": "repository identified; deployment commit not proven"}}


def _active_risk_detectors(risk_surface: dict[str, Any]) -> list[str]:
    active = []
    cache = risk_surface.get("cache_window")
    prices = risk_surface.get("price_sources") or []
    if cache and str(cache).lower() not in ("none", "block"):
        active.append(f"cache_window:{cache}")
    if len(prices) > 1:
        active.append(f"price_sources:{len(prices)}")
    if risk_surface.get("stale_pricing") is True:
        active.append("stale_pricing:true")
    if risk_surface.get("share_accounting_consistent") is False:
        active.append("share_accounting:inconsistent")
    if risk_surface.get("collateral_valuation_consistent") is False:
        active.append("collateral_valuation:inconsistent")
    if risk_surface.get("liquidity_accounting_consistent") is False:
        active.append("liquidity_accounting:inconsistent")
    return active


def _has_citation(item: dict[str, Any]) -> bool:
    reference = item.get("reference") or item.get("url")
    date = item.get("date")
    return _reference_status(reference, date) == "cited"


def _reference_status(reference: Any, date: Any) -> str:
    """Classify a citation without treating a documentation placeholder as proof."""
    if not reference or not date:
        return "placeholder"
    try:
        parsed = urlparse(str(reference))
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        return "placeholder"
    if parsed.scheme not in ("http", "https") or not host:
        return "placeholder"
    if (host in {"example.com", "example.org", "example.net", "example.invalid", "localhost"}
            or host.endswith(".example") or host.endswith(".invalid")
            or host.startswith("127.")):
        return "placeholder"
    return "cited"


def _cache_get(key: str, ttl: int) -> list[dict[str, Any]] | None:
    cached = _INCIDENT_CACHE.get(key)
    if cached and time.monotonic() - cached[0] < ttl:
        return deepcopy(cached[1])
    return None


def _cache_put(key: str, value: list[dict[str, Any]], ttl: int) -> list[dict[str, Any]]:
    _INCIDENT_CACHE[key] = (time.monotonic(), deepcopy(value))
    return deepcopy(value)


def _incident_date(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if len(text) >= 10:
        return text[:10]
    if len(text) == 7:
        return text
    return None


def _citation(item: dict[str, Any], provider: str, fallback: bool = False) -> dict[str, Any] | None:
    url = item.get("reference") or item.get("url") or item.get("link")
    date = _incident_date(item.get("date") or item.get("published"))
    if not url or not date or not str(url).startswith(("http://", "https://")):
        return None
    result = dict(item)
    result.update({"reference": url, "date": date, "provider": provider,
                   "verified_by": "fallback" if fallback else "primary",
                   "confirmed_by_fallback": False if fallback else None})
    return result


def _provider_config(config: dict | None, env: dict[str, str] | None) -> tuple[dict[str, bool], int]:
    cfg = (config or {}).get("phase1", {}).get("incidents", {})
    enabled = {name: bool(cfg.get("providers", {}).get(name, True)) for name in (
        "defillama", "rekt", "google_news", "github", "helius")}
    env = env or {}
    for name in enabled:
        env_name = f"INCIDENT_{name.upper()}_ENABLED"
        if env_name in env and env[env_name] != "":
            enabled[name] = str(env[env_name]).lower() not in ("0", "false", "no", "off")
    try:
        ttl = int(env.get("INCIDENT_CACHE_TTL", cfg.get("cache_ttl_seconds", 3600)) or 3600)
    except (TypeError, ValueError):
        ttl = 3600
    return enabled, max(0, ttl)


def fetch_defillama_incidents(term: str, limit: int = 5, ttl: int = 3600) -> list[dict[str, Any]]:
    key = f"defillama:{term}:{limit}"
    cached = _cache_get(key, ttl)
    if cached is not None:
        return cached
    if requests is None:
        return []
    try:
        response = requests.get("https://api.llama.fi/hacks", timeout=30)
        response.raise_for_status()
        payload = response.json()
        rows = payload if isinstance(payload, list) else payload.get("hacks", [])
    except Exception:
        return []
    needle = term.lower()
    results = []
    for row in rows:
        haystack = " ".join(str(row.get(key, "")) for key in ("name", "project", "protocol", "slug")).lower()
        if needle and needle not in haystack:
            continue
        item = _citation({"title": row.get("name") or row.get("project") or "DeFi incident",
                          "date": row.get("date"), "url": row.get("url") or row.get("source"),
                          "exploited_in_incident": True, "incident_date": row.get("date"),
                          "severity_current": "high"}, "defillama")
        if item:
            results.append(item)
    return _cache_put(key, results[:limit], ttl)


def fetch_rekt_incidents(term: str, limit: int = 5, ttl: int = 3600) -> list[dict[str, Any]]:
    key = f"rekt:{term}:{limit}"
    cached = _cache_get(key, ttl)
    if cached is not None:
        return cached
    if requests is None:
        return []
    try:
        response = requests.get("https://rekt.news/leaderboard/", timeout=30)
        response.raise_for_status()
        html = response.text
    except Exception:
        return []
    needle = term.lower()
    results = []
    for match in re.finditer(r'href=["\'](https?://rekt\.news/[^"\']+)["\'][^>]*>(.*?)<', html, re.I | re.S):
        title = re.sub(r"<[^>]+>", " ", match.group(2)).strip()
        if needle and needle not in title.lower() and needle not in match.group(1).lower():
            continue
        item = _citation({"title": title or "Rekt incident", "url": match.group(1)}, "rekt")
        if item:
            results.append(item)
    return _cache_put(key, results[:limit], ttl)


def fetch_google_news_incidents(term: str, limit: int = 5, ttl: int = 3600) -> list[dict[str, Any]]:
    key = f"google_news:{term}:{limit}"
    cached = _cache_get(key, ttl)
    if cached is not None:
        return cached
    if feedparser is None:
        return []
    query = f"{term} (exploit OR hack OR vulnerability)"
    feed = feedparser.parse("https://news.google.com/rss/search?q=" + quote(query))
    results = []
    for entry in feed.entries[:limit]:
        item = _citation({"title": entry.get("title"), "url": entry.get("link"),
                          "published": entry.get("published")}, "google_news", fallback=True)
        if item:
            results.append(item)
    return _cache_put(key, results[:limit], ttl)


def fetch_github_incidents(repo: str | None, token: str, limit: int = 5,
                           ttl: int = 3600) -> list[dict[str, Any]]:
    key = f"github:{repo}:{limit}"
    cached = _cache_get(key, ttl)
    if cached is not None:
        return cached
    if not repo or not token or requests is None:
        return []
    try:
        response = requests.get("https://api.github.com/search/issues", params={
            "q": f"repo:{repo} (exploit OR incident OR post-mortem OR hack)",
            "per_page": limit}, headers={"Authorization": f"token {token}"}, timeout=30)
        response.raise_for_status()
        rows = response.json().get("items", [])
    except Exception:
        return []
    results = []
    for row in rows:
        item = _citation({"title": row.get("title"), "url": row.get("html_url"),
                          "date": row.get("created_at")}, "github", fallback=True)
        if item:
            results.append(item)
    if len(results) < limit:
        try:
            release_response = requests.get(f"https://api.github.com/repos/{repo}/releases",
                                            params={"per_page": limit},
                                            headers={"Authorization": f"token {token}"}, timeout=30)
            release_response.raise_for_status()
            for row in release_response.json():
                title = row.get("name") or row.get("tag_name") or ""
                if not re.search(r"exploit|incident|post-mortem|hack", title, re.I):
                    continue
                item = _citation({"title": title, "url": row.get("html_url"),
                                  "date": row.get("published_at")}, "github", fallback=True)
                if item:
                    results.append(item)
        except Exception:
            pass
    return _cache_put(key, results, ttl)


def verify_incident_on_chain(incident: dict[str, Any], env: dict[str, str],
                             ttl: int = 3600) -> dict[str, Any]:
    """Record Helius anomaly evidence; it does not fabricate an incident date."""
    api_key = env.get("HELIUS_API_KEY", "")
    address = incident.get("address") or incident.get("program_id")
    if not api_key or not address or requests is None:
        return {"status": "unverified", "verified_by": "none", "reason": "helius_data_unavailable"}
    key = f"helius:{address}"
    cached = _cache_get(key, ttl)
    if cached is not None:
        return cached[0] if cached else {"status": "unverified", "verified_by": "none"}
    url = f"https://api.helius.xyz/v0/addresses/{address}/transactions"
    try:
        response = requests.get(url, params={"api-key": api_key, "limit": 100}, timeout=30)
        response.raise_for_status()
        transactions = response.json()
    except Exception:
        return {"status": "unverified", "verified_by": "none", "reason": "helius_request_failed"}
    result = {"status": "observed" if transactions else "unverified", "verified_by": "primary",
              "reference": url, "transaction_count": len(transactions)}
    _cache_put(key, [result], ttl)
    return result


def build_documented_vulnerabilities(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize audit, incident, report, and news evidence conservatively."""
    supplied = list(record.get("documented_vulnerabilities") or [])
    for audit in record.get("audit", []):
        supplied.append({"source": "audit", "reference": audit.get("reference"),
                         "date": audit.get("date"), "title": audit.get("finding"),
                         "severity_at_reporting": audit.get("severity"),
                         "remediated": audit.get("remediated", False),
                         "remediation_evidence": audit.get("remediation_evidence")})
    for incident in record.get("public_incidents", []):
        supplied.append({"source": "incident", "reference": incident.get("reference"),
                         "date": incident.get("date"), "incident_date": incident.get("date"),
                         "title": incident.get("title", "public incident"),
                         "severity_at_reporting": incident.get("severity", "high"),
                         "severity_current": incident.get("severity_current", "high"),
                         "exploited_in_incident": incident.get("post_mortem_confirmed", False)})
    supplied.extend(record.get("news", []) or [])
    for provider in record.get("incident_providers", []) or []:
        if provider.get("status") == "ok" and (provider.get("count") or 0) > 0:
            if provider.get("provider") != "helius":
                supplied.extend(provider.get("items") or [])
    risk_surface = record.get("risk_surface") or {}
    active = _active_risk_detectors(risk_surface)
    normalized = []
    for item in supplied:
        item = dict(item)
        title = str(item.get("title") or item.get("finding") or "")
        lower_title = title.lower()
        matched = list(item.get("matched_risk_surface") or [])
        if ("stale" in lower_title or "epoch" in lower_title) and risk_surface.get("cache_window"):
            matched.append(f"cache_window:{risk_surface['cache_window']}" )
        if "price" in lower_title and len(risk_surface.get("price_sources") or []) > 1:
            matched.append(f"price_sources:{len(risk_surface['price_sources'])}")
        matched = list(dict.fromkeys(value for value in matched if value in active))
        remediated = bool(item.get("remediated", False))
        exploited = bool(item.get("exploited_in_incident", False))
        evidence_status = _reference_status(item.get("reference") or item.get("url"), item.get("date"))
        cited = evidence_status == "cited"
        verified_by = item.get("verified_by", "primary")
        fallback_only = verified_by == "fallback"
        same_context = (not item.get("protocol_id") or item.get("protocol_id") == record.get("id")) and (
            not item.get("version") or item.get("version") == record.get("version")
        )
        if not cited or fallback_only:
            status = "unverified"
        elif exploited and item.get("incident_date") and same_context:
            status = "documented_and_exploited"
        elif remediated:
            status = "documented_fixed"
        else:
            status = "documented_unfixed"
        severity = item.get("severity_current") or item.get("severity_at_reporting") or "info"
        if exploited and severity.lower() not in ("critical",):
            severity = "high"
        item.update({
            "source": item.get("source", "report"),
            "reference": (None if evidence_status == "placeholder"
                           else item.get("reference") or item.get("url")),
            "date": item.get("date"), "title": title,
            "severity_at_reporting": item.get("severity_at_reporting", "info"),
            "severity_current": severity, "remediated": remediated,
            "remediation_evidence": item.get("remediation_evidence"),
            "exploited_in_incident": exploited, "incident_date": item.get("incident_date"),
            "matched_risk_surface": matched, "status": status,
            "evidence_status": ("cited" if cited and not fallback_only else
                                "placeholder" if evidence_status == "placeholder" else "unverified_mention"),
            "evidence_basis": "direct" if cited and not fallback_only else "inferred",
            "verified_by": verified_by if cited and not fallback_only else ("fallback" if fallback_only else "none"),
            "same_protocol_version": same_context,
            "confirmation": "confirmed" if cited and not fallback_only and not remediated and bool(matched) else "unverified",
            "contradiction": bool(not fallback_only and remediated and matched),
        })
        if cited or evidence_status == "placeholder":
            normalized.append(item)
    # A real provider result wins over a case-file placeholder for the same claim.
    real_titles = {item["title"].strip().lower() for item in normalized
                   if item.get("reference") and item.get("evidence_status") != "placeholder"}
    return [item for item in normalized
            if not (item.get("evidence_status") == "placeholder" and
                    item.get("title", "").strip().lower() in real_titles)]


def search_incidents(term: str, limit: int = 5, config: dict | None = None,
                     env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Search pluggable incident providers with a shared TTL cache.

    DefiLlama/Rekt are primary. RSS and GitHub are fallback evidence and can
    never become a confirmation through ``build_documented_vulnerabilities``.
    """
    enabled, ttl = _provider_config(config, env)
    cache_key = f"aggregate:{term}:{limit}:{sorted(enabled.items())}"
    cached = _cache_get(cache_key, ttl)
    if cached is not None:
        return cached
    persistent_storage = None
    if (env or {}).get("DEFI_RECON_STORAGE", "jsonl").lower() != "jsonl":
        try:
            from ..storage import get_storage
            persistent_storage = get_storage(env=env)
            cached = persistent_storage.cache_get(cache_key, ttl)
            if cached is not None:
                return cached
        except (RuntimeError, ValueError, OSError):
            persistent_storage = None
    results: list[dict[str, Any]] = []
    provider_log: list[dict[str, Any]] = []

    def query(name: str, fetcher, *args) -> list[dict[str, Any]]:
        if not enabled[name]:
            provider_log.append({"provider": name, "status": "disabled", "count": 0, "items": []})
            return []
        try:
            rows = fetcher(*args)
        except Exception as exc:  # providers must not break verification
            provider_log.append({"provider": name, "status": "unavailable",
                                 "count": None, "items": None,
                                 "error_type": type(exc).__name__})
            return []
        provider_log.append({"provider": name, "status": "ok" if rows else "empty",
                             "count": len(rows), "items": deepcopy(rows)})
        return rows

    results.extend(query("defillama", fetch_defillama_incidents, term, limit, ttl))
    if len(results) < limit:
        results.extend(query("rekt", fetch_rekt_incidents, term, limit - len(results), ttl))
    if not results and enabled["google_news"]:
        results.extend(query("google_news", fetch_google_news_incidents, term, limit, ttl))
    elif not enabled["google_news"]:
        provider_log.append({"provider": "google_news", "status": "disabled", "count": 0, "items": []})
    if len(results) < limit:
        repo = (env or {}).get("GITHUB_REPO", "")
        results.extend(query("github", fetch_github_incidents, repo,
                             (env or {}).get("GITHUB_TOKEN", ""), limit - len(results), ttl))
    if enabled["helius"] and results:
        for result in results:
            result["on_chain_verification"] = verify_incident_on_chain(result, env or {}, ttl)
        helius_items = [result.get("on_chain_verification") for result in results]
        usable = [item for item in helius_items if item and item.get("status") == "observed"]
        provider_log.append({"provider": "helius",
                             "status": "ok" if len(usable) == len(helius_items) else
                                      "partial" if usable else "unavailable",
                             "count": len(usable), "items": helius_items})
    elif not enabled["helius"]:
        provider_log.append({"provider": "helius", "status": "disabled", "count": 0, "items": []})
    else:
        provider_log.append({"provider": "helius", "status": "empty", "count": 0, "items": []})
    final = _cache_put(cache_key, results[:limit], ttl)
    _INCIDENT_PROVIDER_LOG[cache_key] = deepcopy(provider_log)
    if persistent_storage is not None:
        persistent_storage.cache_set(cache_key, final)
    return final


def incident_provider_log(term: str, limit: int = 5, config: dict | None = None,
                          env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Return the provider states from the last cached/search operation."""
    enabled, _ = _provider_config(config, env)
    key = f"aggregate:{term}:{limit}:{sorted(enabled.items())}"
    return deepcopy(_INCIDENT_PROVIDER_LOG.get(key, []))


def incident_to_candidates(incident: dict[str, Any], env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Extract only explicit Solana identities from an incident item.

    News text is not treated as proof of an address.  Resolution is delegated
    to discovery so the same read-only RPC checks and provenance rules apply
    to incident, event, and seed-based candidates.
    """
    text = " ".join(str(incident.get(key, "")) for key in
                    ("title", "text", "description", "summary", "note"))
    addresses: list[tuple[str, str]] = []
    for key, kind in (("program_id", "program"), ("programId", "program"),
                      ("mint", "mint"), ("pool", "pool"), ("address", "program")):
        value = incident.get(key)
        if value and isinstance(value, str):
            addresses.append((value, kind))
    for key in ("reference", "url", "link"):
        value = incident.get(key)
        if isinstance(value, str):
            match = re.search(r"/(?:account|token|address)/([1-9A-HJ-NP-Za-km-z]{32,44})(?:$|[/?#])", value)
            if match:
                addresses.append((match.group(1), "program" if "/account/" in value else "mint"))
    for value in re.findall(r"(?<![1-9A-HJ-NP-Za-km-z])[1-9A-HJ-NP-Za-km-z]{32,44}(?![1-9A-HJ-NP-Za-km-z])", text):
        addresses.append((value, "program"))
    deduped = []
    seen = set()
    title = str(incident.get("title") or "").strip()
    protocol = _extract_incident_protocol(incident)
    reference = incident.get("reference") or incident.get("url") or incident.get("link")
    date = incident.get("date") or incident.get("published")
    provider = incident.get("provider", "incident")
    if not addresses:
        generic = str(protocol or "").strip().lower() in {"solana", "exploit", "hack", "incident", "vulnerability"}
        clean_protocol = protocol or "unknown"
        return [{"id": incident.get("id") or _incident_candidate_id(clean_protocol, title),
                 "protocol": clean_protocol, "source": "incident",
                 "title": title,
                 "reference": reference, "date": date, "provider": provider,
                 "verified_by": "fallback" if incident.get("verified_by") == "fallback" else "none",
                 "evidence_basis": "inferred", "resolution": "unresolved",
                 "low_confidence": generic,
                 "provenance": {"provider": provider, "protocol_name": protocol or None,
                                 "reference": reference, "extraction": "protocol_name_only",
                                 "text_present": bool(text)}}]
    for address, kind in addresses:
        if (kind, address) in seen:
            continue
        seen.add((kind, address))
        deduped.append({"kind": kind, "id": address, "source": "incident",
                        "reference": reference, "date": date,
                        "provenance": {"provider": incident.get("provider", "incident"),
                                        "protocol_name": protocol or None,
                                        "reference": reference, "extraction": "explicit_address",
                                        "text_present": bool(text)}})
    return deduped


def _extract_incident_protocol(incident: dict[str, Any]) -> str:
    """Extract a stable protocol label without treating headline prose as identity."""
    explicit = incident.get("protocol") or incident.get("project") or incident.get("name")
    title = str(incident.get("title") or "")
    haystack = " ".join(str(value or "") for value in (explicit, title,
                                                          incident.get("text"),
                                                          incident.get("description")))
    normalized = re.sub(r"[^a-z0-9.]+", " ", haystack.lower())
    for alias, canonical in sorted(_KNOWN_PROTOCOL_ALIASES.items(),
                                   key=lambda item: len(item[0]), reverse=True):
        alias_pattern = re.escape(alias.lower()).replace(r"\.", r"(?:\.|\\s+)")
        if re.search(rf"(?<![a-z0-9]){alias_pattern}(?![a-z0-9])", normalized):
            return canonical
    candidate = _clean_protocol_name(str(explicit or title))
    words = candidate.split()
    if len(words) == 1 and words[0].lower() in _PROTOCOL_TITLE_NOISE:
        return ""
    if words and words[0].lower() in _PROTOCOL_TITLE_NOISE:
        candidate = " ".join(words[1:])
    return candidate.strip()


def _incident_candidate_id(protocol: str, title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", str(protocol or "unknown").lower()).strip("_") or "unknown"
    digest = hashlib.sha256(str(title or protocol or "unknown").strip().lower().encode()).hexdigest()[:10]
    return f"{slug}_{digest}"


def _identity_from_payload(payload: Any) -> str | None:
    if isinstance(payload, dict):
        for key in ("program_id", "programId", "mint", "address", "pubkey", "id"):
            value = payload.get(key)
            if isinstance(value, str) and 32 <= len(value) <= 44:
                return value
        for value in payload.values():
            identity = _identity_from_payload(value)
            if identity:
                return identity
    if isinstance(payload, list):
        for value in payload:
            identity = _identity_from_payload(value)
            if identity:
                return identity
    return None


def _clean_protocol_name(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip(" -:|—–")
    text = re.split(r"\s+(?:exploit|hack|incident|vulnerability|attack|breach|drained)\b",
                   text, maxsplit=1, flags=re.I)[0]
    text = re.split(r"\s*[:|—–-]\s*", text, maxsplit=1)[0]
    return text.strip(" -:|—–")


def _github_tokens(value: Any) -> list[str]:
    return [token.strip() for token in str(value or "").split(",") if token.strip()]


def _github_request(url: str, params: dict[str, Any], headers: dict[str, str],
                    timeout: int, limit: int = 30, token_index: int | None = None) -> tuple[Any | None, dict[str, Any] | None]:
    """Perform a rate-budgeted GitHub request without sleeping the pipeline."""
    now = time.monotonic()
    state = (_GITHUB_TOKEN_STATES.setdefault(token_index, {"window_start": now,
                                                            "requests": 0.0,
                                                            "blocked_until": 0.0})
             if token_index is not None else _GITHUB_RATE_STATE)
    # Keep the callable itself, rather than ``id(callable)``.  Test doubles and
    # short-lived adapters can otherwise reuse an object id and inherit stale
    # rate/cache state from an unrelated requester.
    requester = requests.get
    previous_requester = _GITHUB_RATE_STATE["requester"]
    if previous_requester is not None and previous_requester is not requester:
        _GITHUB_RATE_STATE.update(window_start=now, requests=0, blocked_until=0.0)
        _GITHUB_TOKEN_STATES.clear()
    _GITHUB_RATE_STATE["requester"] = requester
    if now - state["window_start"] >= 60:
        state.update(window_start=now, requests=0.0, blocked_until=0.0)
    if now < state["blocked_until"] or state["requests"] >= limit:
        retry = max(0, int(state["blocked_until"] - now))
        return None, {"reason": "github_rate_limited", "retry_after": retry}
    state["requests"] += 1
    try:
        response = requests.get(url, params=params, headers=headers, timeout=timeout)
    except Exception as exc:
        return None, {"reason": "unavailable", "error_type": type(exc).__name__}
    status = getattr(response, "status_code", 200)
    if status in (403, 429):
        response_headers = getattr(response, "headers", {}) or {}
        reset = response_headers.get("x-ratelimit-reset")
        retry_value = response_headers.get("retry-after")
        try:
            retry = max(0, int(reset) - int(time.time())) if reset else int(retry_value or 0)
        except (TypeError, ValueError):
            retry = 0
        state["blocked_until"] = time.monotonic() + retry
        return None, {"reason": "github_rate_limited", "retry_after": retry,
                      "retry_after_seconds": retry, "rate_limit_reset": reset}
    if status == 503:
        return None, {"reason": "retry_later", "retry_after": 30, "http_status": status}
    try:
        response.raise_for_status()
    except Exception as exc:
        return None, {"reason": "unavailable", "error_type": type(exc).__name__,
                      "http_status": status}
    try:
        return response, None
    except Exception as exc:  # pragma: no cover
        return None, {"reason": "unavailable", "error_type": type(exc).__name__}


def _lookup_idl_catalog(protocol: str, env: dict[str, str]) -> dict[str, Any]:
    if requests is None:
        return {"reason": "unavailable",
                "search_evidence": [{"source": "idl_catalog", "status": "unavailable",
                                      "reason": "requests_unavailable"}]}
    url = str(env.get("SOLANA_IDLS_URL") or "").strip()
    if not url:
        return {"reason": "not_configured",
                "search_evidence": [{"source": "idl_catalog", "status": "not_configured"}]}
    # IDL catalog is an independent source. Do not consume GitHub token
    # budget or inherit GitHub rate-limit state while querying it.
    response, status = _onchain_cascade_request(url)
    if status.get("status") != "ok":
        return {"reason": status.get("reason", "unavailable"),
                "search_evidence": [{"source": "idl_catalog", **status}]}
    payload = response or {}
    entries = payload.get("items", payload) if isinstance(payload, dict) else payload
    if isinstance(entries, dict):
        entries = list(entries.values())
    for entry in entries or []:
        if not isinstance(entry, dict):
            continue
        names = " ".join(str(entry.get(key, "")) for key in ("name", "protocol", "slug", "title")).lower()
        if protocol.lower() not in names:
            continue
        identity = _identity_from_payload(entry)
        if identity:
            return {"id": identity, "method": "idl_catalog", "resolution_source": "idl_catalog",
                    "search_evidence": [{"source": "idl_catalog", "status": "ok",
                                          "program_id": identity}]}
    return {"reason": "empty", "search_evidence": [{"source": "idl_catalog", "status": "empty"}]}


def _github_repo_candidate_is_third_party(repo: str, protocol: str) -> bool:
    """Reject common derivative/tool repositories as protocol identity proof."""
    text = str(repo or "").lower().replace("_", "-")
    protocol_name = re.sub(r"[^a-z0-9]+", "-", str(protocol or "").lower()).strip("-")
    derivative_markers = ("rebalancer", "-tools", "-tool", "-sdk", "-bot", "-scanner",
                          "-fork", "-clone", "-indexer")
    return any(marker in text for marker in derivative_markers) and protocol_name in text


def _github_search(query: str, token: str, ttl: int, evidence: list[dict[str, Any]],
                   cache_key: str | None = None, rate_limit: int = 30,
                   protocol: str = "") -> dict[str, Any]:
    cache_key = cache_key or query
    cached = _GITHUB_SEARCH_CACHE.get(cache_key)
    if cached and time.monotonic() - cached[0] < ttl:
        evidence.extend(deepcopy(cached[1].get("search_evidence", [])))
        return deepcopy(cached[1])
    if requests is None:
        return {"reason": "github_search_inconclusive"}
    tokens = _github_tokens(token)
    if not tokens:
        return {"reason": "github_token_missing"}
    global _GITHUB_TOKEN_CURSOR
    start = _GITHUB_TOKEN_CURSOR % len(tokens)
    _GITHUB_TOKEN_CURSOR = (start + 1) % len(tokens)
    ordered_tokens = [(start + offset) % len(tokens) for offset in range(len(tokens))]
    result = {"reason": "github_rate_limited"}
    rate_errors = []
    response = None
    for token_index in ordered_tokens:
        current_token = tokens[token_index]
        response, error = _github_request(
            "https://api.github.com/search/code", {"q": query, "per_page": 10},
            {"Authorization": f"token {current_token}", "Accept": "application/vnd.github+json"},
            20, rate_limit, token_index=token_index)
        if error:
            evidence.append({"query": query, "token_index": token_index,
                             "status": error.get("reason"),
                             "retry_after": error.get("retry_after"),
                             "rate_limit_reset": error.get("rate_limit_reset")})
            if error.get("reason") == "github_rate_limited":
                rate_errors.append(error)
                continue
            result = error
            break
        try:
            payload = response.json() or {}
            items = payload.get("items") or []
            repository = (items[0].get("repository") or {}).get("full_name") if items else None
            third_party = _github_repo_candidate_is_third_party(repository, protocol)
            evidence_item = {"query": query, "token_index": token_index,
                             "repo": repository,
                             "path": items[0].get("path") if items else None,
                             "score": items[0].get("score") if items else None,
                             "official_candidate": not third_party,
                             "incomplete_results": bool(payload.get("incomplete_results")),
                             "total_count": payload.get("total_count", 0)}
            evidence.append(evidence_item)
            if payload.get("incomplete_results") or (payload.get("total_count", 0) > 0 and not items):
                result = {"reason": "github_search_inconclusive"}
            else:
                identity = None if third_party else _identity_from_payload(items)
                result = ({"id": identity, "method": "github_code_search",
                           "resolution_source": "github"}
                          if identity and items else {"reason": "github_search_inconclusive" if items else "empty"})
        except Exception:
            result = {"reason": "unavailable"}
        break
    if rate_errors and not response:
        result = {"reason": "github_rate_limited",
                  "retry_after": min(error.get("retry_after", 0) for error in rate_errors),
                  "retry_after_seconds": min(error.get("retry_after", 0) for error in rate_errors)}
    _GITHUB_SEARCH_CACHE[cache_key] = (time.monotonic(), deepcopy({**result, "search_evidence": evidence[-1:]}))
    return result


def resolve_protocol_identity(protocol: str, env: dict[str, str], github_only: bool = False) -> dict[str, Any]:
    """Layered GitHub identity lookup with bounded, cached code searches."""
    if not protocol or requests is None:
        return {}
    clean_protocol = _clean_protocol_name(protocol).lower()
    try:
        ttl = int(env.get("GITHUB_SEARCH_CACHE_TTL", "3600") or 3600)
        budget = int(env.get("GITHUB_CODE_SEARCH_MAX", "4") or 4)
        rate_limit = int(env.get("GITHUB_REQUESTS_PER_MINUTE", "30") or 30)
    except ValueError:
        ttl, budget, rate_limit = 3600, 4, 30
    # Keep incident suffixes in the cache key; the display-name cleaner may
    # intentionally collapse them for lookup, but must not cross-contaminate
    # deterministic results for distinct queries.
    cache_key = f"{str(protocol).strip().lower()}:{clean_protocol}:github={github_only}"
    cached_identity = _PROTOCOL_IDENTITY_CACHE.get(cache_key)
    if cached_identity and time.monotonic() - cached_identity[0] < ttl:
        return deepcopy(cached_identity[1])

    def cache_identity(value: dict[str, Any]) -> dict[str, Any]:
        if value.get("reason") not in {"github_rate_limited", "retry_later", "unavailable"}:
            _PROTOCOL_IDENTITY_CACHE[cache_key] = (time.monotonic(), deepcopy(value))
        return value
    evidence: list[dict[str, Any]] = []
    token = env.get("GITHUB_TOKEN", "")
    repo_names: list[str] = []
    tokens = _github_tokens(token)
    if not tokens and github_only:
        return {"reason": "github_token_missing", "search_evidence": []}
    for token_index, current_token in enumerate(tokens):
        response, error = _github_request(
            "https://api.github.com/search/repositories",
            {"q": f"{protocol} solana", "per_page": 10},
            {"Authorization": f"token {current_token}"}, 20, rate_limit,
            token_index=token_index)
        if error:
            evidence.append({"query": f"{protocol} solana", "token_index": token_index,
                             "status": error.get("reason"), "retry_after": error.get("retry_after")})
            if error.get("reason") == "github_rate_limited":
                continue
            break
        try:
            repositories = (response.json() or {}).get("items", [])
        except Exception:
            repositories = []
        repo_names = [item.get("full_name") for item in repositories
                      if item.get("full_name") and
                      not _github_repo_candidate_is_third_party(item.get("full_name"), protocol)]
        evidence.extend({"query": f"{protocol} solana", "token_index": token_index,
                         "repo": item.get("full_name"), "path": None,
                         "score": item.get("score")} for item in repositories[:3])
        break
    queries = []
    for repo in repo_names[:2]:
        queries.extend([f"repo:{repo} language:rust in:file", f"repo:{repo} filename:Anchor.toml"])
    if repo_names:
        org = repo_names[0].split("/", 1)[0]
        queries.append(f"org:{org} language:rust filename:Anchor.toml")
    queries.append(f'"{protocol}" language:rust solana in:file')
    for query in queries[:budget]:
        result = _github_search(query, token, ttl, evidence,
                                cache_key=f"{protocol.lower()}:{query}", rate_limit=rate_limit,
                                protocol=protocol)
        if result.get("id"):
            return cache_identity({**result, "search_evidence": evidence})
    rate_limited = next((item for item in reversed(evidence)
                         if item.get("status") == "github_rate_limited" or
                         item.get("reason") == "github_rate_limited"), None)
    transient = next((item for item in reversed(evidence)
                      if item.get("status") in {"retry_later", "unavailable"} or
                      item.get("reason") in {"retry_later", "unavailable"}), None)
    github_inconclusive = bool(evidence and any(
        item.get("incomplete_results") or item.get("total_count", 0) > 0
        for item in evidence if "total_count" in item))
    # Independent IDL lookup remains available even when GitHub search is
    # rate-limited or this discovery mode was explicitly GitHub-oriented.
    idl = _lookup_idl_catalog(protocol, env)
    if idl.get("id"):
        result = {**idl, "search_evidence": evidence + idl.get("search_evidence", [])}
        _merge_evidence_provenance(result, result["search_evidence"])
        return cache_identity(result)
    # Preserve the historical GitHub-only result classification after all
    # independent IDL fallback attempts have completed.
    if github_inconclusive and not rate_limited and not transient:
        return cache_identity({"reason": "github_search_inconclusive", "search_evidence": evidence})
    if github_only:
        return cache_identity({"reason": "github_rate_limited", "retry_after": rate_limited.get("retry_after"),
                               "search_evidence": evidence} if rate_limited else
                              {"reason": transient.get("status") if transient else "github_search_inconclusive",
                               "retry_after": transient.get("retry_after") if transient else None,
                               "search_evidence": evidence} if transient else
                               {"reason": "github_search_inconclusive" if github_inconclusive or (token and evidence) else "",
                               "search_evidence": evidence})
    rpc_url = env.get("SOLANA_RPC_URL", "")
    if rpc_url:
        try:
            response = _rpc(rpc_url, "getAssetsBySearch", [{"searchString": protocol,
                                                             "page": 1, "limit": 10}])
            identity = _identity_from_payload((response.get("result") or {}).get("items", []))
            if identity:
                return cache_identity({"id": identity, "method": "metaplex", "resolution_source": "metaplex"})
        except Exception:
            pass
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,44}", protocol):
        try:
            response = requests.get("https://public-api.solscan.io/account/search",
                                   params={"keyword": protocol}, timeout=20)
            response.raise_for_status()
            identity = _identity_from_payload(response.json())
            if identity:
                return cache_identity({"id": identity, "method": "solscan_search", "resolution_source": "solscan"})
        except Exception:
            pass
    if rate_limited:
        return cache_identity({"reason": "github_rate_limited", "retry_after": rate_limited.get("retry_after"),
                               "search_evidence": evidence})
    if transient:
        return cache_identity({"reason": transient.get("status"),
                               "retry_after": transient.get("retry_after"),
                               "search_evidence": evidence})
    if not tokens:
        return cache_identity({"reason": "github_token_missing", "search_evidence": evidence,
                               "resolution_source": "none"})
    return cache_identity({"reason": "github_search_inconclusive" if github_inconclusive or (token and evidence) else "",
                           "search_evidence": evidence, "resolution_source": "none"})


def _resolve_protocol_identity(protocol: str, env: dict[str, str], github_only: bool) -> dict[str, Any]:
    try:
        return resolve_protocol_identity(protocol, env, github_only=github_only)
    except TypeError:
        return resolve_protocol_identity(protocol, env)


def enrich_unresolved_candidate(candidate: dict[str, Any], env: dict[str, str] | None = None,
                                github_only: bool = False,
                                config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Resolve an unresolved candidate without classifying missing data as a token."""
    result = dict(candidate)
    if result.get("resolution") != "unresolved":
        return result
    raw_provenance = result.get("provenance") or {}
    provenance_items = raw_provenance if isinstance(raw_provenance, list) else [raw_provenance]
    provenance_items = [item for item in provenance_items if isinstance(item, dict)]
    provenance_reference = next((item.get("reference") or item.get("url")
                                 for item in provenance_items
                                 if item.get("reference") or item.get("url")), None)
    reference = str(result.get("reference") or provenance_reference or "")
    match = re.search(r"/(?:account|token|address)/([1-9A-HJ-NP-Za-km-z]{32,44})(?:$|[/?#])", reference)
    identity = match.group(1) if match else None
    method = "solscan_reference" if identity and "solscan" in reference.lower() else None
    lookup_reason = None
    if not identity:
        for provenance in provenance_items:
            identity = provenance.get("program_id") or provenance.get("mint") or provenance.get("id")
            if identity:
                method = "provenance"
                break
    if not identity and result.get("protocol") and any(
            item.get("extraction") == "protocol_name_only" for item in provenance_items):
        lookup = ({"reason": result.get("resolution_reason", "github_search_inconclusive"),
                   "search_evidence": result.get("search_evidence", [])}
                  if result.get("search_evidence") else
                     _resolve_protocol_identity(str(result["protocol"]), env or {}, github_only))
        identity, method = lookup.get("id"), lookup.get("method")
        lookup_reason = lookup.get("reason")
        result.update({key: value for key, value in lookup.items() if key not in {"id", "method"}})
    if not identity and env:
        mappings = {}
        for entry in str(env.get("PROTOCOL_PROGRAM_IDS", "")).split(","):
            if "=" in entry:
                name, value = entry.split("=", 1)
                mappings[name.strip().lower()] = value.strip()
        identity = mappings.get(str(result.get("protocol", "")).lower())
        method = "protocol_map" if identity else method
    if identity and not is_valid_solana_address(identity):
        result["resolution"] = "unresolved"
        result["resolution_reason"] = "invalid_program_id"
        result["search_evidence"] = [{"source": "program_id_validation",
                                       "status": "invalid_program_id"}]
        return result
    if identity and env:
        # Once a program id is known, query independent on-chain/source
        # registries even if GitHub was rate-limited or returned candidates.
        cascade = resolve_rpc_program_cascade(str(identity), env,
                                              next((item.get("mint") for item in provenance_items
                                                    if item.get("mint")), None), config=config)
        cascade_evidence = cascade.get("search_evidence") or []
        merged_evidence = []
        for item in [*(result.get("search_evidence") or []), *cascade_evidence]:
            if item not in merged_evidence:
                merged_evidence.append(item)
        result["search_evidence"] = merged_evidence
        _merge_evidence_provenance(result, merged_evidence)
        if cascade.get("resolution_source") not in (None, "none"):
            result.update({key: value for key, value in cascade.items()
                           if key in {"resolution_source", "repo_url", "commit_hash", "idl"}
                           and value not in (None, "")})
        elif cascade.get("resolution_reason"):
            result["resolution_reason"] = cascade["resolution_reason"]
    if not identity:
        result["resolution_reason"] = (lookup_reason if lookup_reason in {"github_rate_limited", "github_search_inconclusive", "retry_later", "unavailable", "all_fallbacks_failed"}
                                        else "no_identity_in_provenance" if raw_provenance and provenance_items and
                                        not any(item.get("extraction") == "protocol_name_only"
                                                for item in provenance_items)
                                        else "no_program_id_found")
        return result
    has_mint = any(item.get("mint") == identity for item in provenance_items)
    kind = "mint" if "/token/" in reference.lower() or has_mint else "program"
    evidence = {"resolution": method, "resolved_id": identity}
    merged = ([*raw_provenance, evidence] if isinstance(raw_provenance, list)
              else {**raw_provenance, **evidence})
    result.update({"kind": kind, "id": identity, "resolution": "resolved",
                   "reference": result.get("reference") or provenance_reference,
                   "resolution_source": result.get("resolution_source") or
                   (lookup.get("resolution_source") if 'lookup' in locals() else method),
                   "provenance": merged, "architecture": result.get("architecture", "financial"),
                   "fork_accounts": list(dict.fromkeys((result.get("fork_accounts") or []) + [identity])),
                   "risk_surface": result.get("risk_surface") or
                   {"inference": "protocol identity resolved; financial surface requires verification"}})
    declared_origins = result.get("evidence_origins") or {}
    declared_direct = declared_origins.get("direct", []) if isinstance(declared_origins, dict) else []
    result["resolution_evidence"] = (result.get("resolution_source") in _INDEPENDENT_RESOLUTION_SOURCES or
                                      bool(declared_direct))
    result.pop("resolution_reason", None)
    return result


def attach_source_intel(record: dict[str, Any], env: dict[str, str], config: dict | None = None) -> dict[str, Any]:
    for prog in record.get("programs", []):
        program_id = prog.get("program_id") or prog.get("id", "")
        cascade = resolve_rpc_program_cascade(program_id, env, None, config=config) if program_id else {}
        cascade_evidence = cascade.get("search_evidence") or []
        if cascade_evidence:
            existing = prog.get("source_evidence") or []
            prog["source_evidence"] = existing + [item for item in cascade_evidence if item not in existing]
            record["search_evidence"] = (record.get("search_evidence") or []) + [
                item for item in cascade_evidence if item not in (record.get("search_evidence") or [])]
            _merge_evidence_provenance(record, cascade_evidence)
        if (cascade.get("resolution_source") not in (None, "none") and
                record.get("resolution_source") in (None, "none", "unresolved")):
            record["resolution_source"] = cascade["resolution_source"]
            record["resolution_evidence"] = True
        # Autonomous/manual inputs carry the repository on the parent record;
        # do not mark provenance unavailable merely because the normalized
        # program entry does not duplicate that field.
        source_repo = prog.get("repo_url") or record.get("repo_url")
        result = inspect_public_source(source_repo, prog.get("program_id") or prog.get("id", ""), env)
        prog["source_status"] = result["status"]
        repository_evidence = next((item for item in result.get("evidence", [])
                                    if isinstance(item, dict) and item.get("type") == "repository"), {})
        prog["source_commit"] = repository_evidence.get("commit_hash")
        prog["source_evidence"] = result["evidence"] + [
            item for item in cascade_evidence if item not in result["evidence"]]
        prog["deployment_evidence"] = ([result["deployment"]]
                                        if result.get("deployment") else [])
        prog["source_available"] = (True if result["status"] == "available"
                                     else False if result["status"] == "unavailable" else None)
        prog["verified_source"] = False
        deployment = inspect_program_deployment(env.get("SOLANA_RPC_URL", ""),
                                                prog.get("program_id", ""),
                                                prog.get("program_data"),
                                                int(env["FORK_SLOT"]) if str(env.get("FORK_SLOT", "")).isdigit() else None)
        if deployment.get("bytecode_hash"):
            prog["bytecode_hash"] = deployment["bytecode_hash"]
        if deployment.get("program_account_hash"):
            prog["program_account_hash"] = deployment["program_account_hash"]
        prog["program_data"] = deployment.get("program_data", prog.get("program_data"))
        prog["upgrade_authority"] = deployment.get("upgrade_authority", prog.get("upgrade_authority"))
        prog["deployment_evidence"].append(deployment)
        verifier_repo = source_repo or record.get("source_repo_url")
        if deployment.get("account_type") != "program_account":
            # A Mint, Token Account, ProgramData account, or arbitrary account
            # is not an executable deployment. Never clone/build source for it
            # and never let a verifier result turn it into a program finding.
            drift = {"status": "unavailable", "reason": "not_program_account",
                     "verifier": "local-build"}
            # A non-executable account is not a source/build target. Do not
            # present an operator repository as source intake for it.
            prog["source_status"] = "not_applicable"
            prog["source_available"] = False
            prog["source_commit"] = None
            prog["source_evidence"] = [deployment]
            prog["verified_source"] = False
            source_repo = None
        else:
            drift = run_solana_verify_from_repo(
                prog.get("program_id", ""), verifier_repo, deployment, env)
        if drift.get("source_bytecode_hash"):
            prog["source_bytecode_hash"] = drift["source_bytecode_hash"]
        prog["idl_compatibility"] = bind_idl_to_deployment(
            prog.get("program_id", ""), record.get("idl"), deployment,
            None, drift)
        prog["evidence_provenance"] = assess_evidence_provenance(
            prog.get("program_id", ""), record.get("idl"), deployment,
            {**result, "repo_url": source_repo, "commit_hash": prog.get("source_commit")},
            prog["idl_compatibility"])
        record["evidence_provenance"] = prog["evidence_provenance"]
        prog["verified_deployment"] = bool(
            result["status"] == "available"
            and prog.get("source_bytecode_hash")
            and prog.get("source_bytecode_hash") == prog.get("bytecode_hash")
        )
    if not record.get("news"):
        record["news"] = search_incidents(record.get("id", ""), config=config, env=env)
    record["incident_providers"] = incident_provider_log(record.get("id", ""), config=config, env=env)
    record["documented_vulnerabilities"] = build_documented_vulnerabilities(record)
    return record
