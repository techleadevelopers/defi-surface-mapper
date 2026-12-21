"""CLI entrypoint for DeFi Recon."""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
import re
import hashlib
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(dotenv_path=None, *args, **kwargs):
        """Small dependency-free fallback for the CLI's `.env` contract.

        The CLI must be usable in a clean worker/container where python-dotenv
        is not installed.  Keep existing process variables authoritative, just
        like python-dotenv's default ``override=False`` behavior.
        """
        path = Path(dotenv_path) if dotenv_path else Path.cwd() / ".env"
        if not path.is_file():
            return False
        loaded = False
        for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                continue
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if key not in os.environ:
                os.environ[key] = value
                loaded = True
        return loaded

from .phase1.discovery import run_discovery
from .phase1.entity_resolver import build_entity, resolve_relationships, resolve_pool_account
from .phase1.source_intel import (attach_source_intel, enrich_unresolved_candidate,
                                  is_valid_solana_address, resolve_rpc_program_cascade)
from .phase1.protocol_artifacts import enrich_protocol_artifacts
from .phase1.architecture import classify_architecture
from .phase1.token_analysis import analyze_token_contract
from .phase1.risk_surface import extract_risk_surface
from .phase1.graph import build_dependency_graph
from .phase1.temporal import snapshot, diff_snapshots, state_freshness
from .phase1.queue import apply_queue
from .phase1.precision import score_precision
from .phase2.hypothesis import generate_hypotheses
from .phase2.token_contract_catalog import build_architecture_catalog, catalog_hypotheses
from .phase2.hypothesis_engine import build_hypothesis_inventory, executable_p3_from_inventory
from .phase2.p3_generator import generate_security_hypotheses, generate_executable_p3_batch
from .phase2.autonomous_sequence import build_sequence_plan
from .phase2.static_analysis import analyze_static
from .phase2.fork_sim import run_simulation, _fork_rpc_url
from .rpc_client import configured_rpc_sources, provider_health
from .phase2.hylo_runtime import attach_hylo_runtime, runtime_preflight
from .phase2.cap_check import check_caps
from .phase2.scorer import finalize_finding
from .phase2.verification import verify_finding
from .phase2.wallet_hardening import redact_secrets
from .storage import get_storage, write_jsonl, load_jsonl
from .metrics import calculate_metrics_from_paths
from .report import finding_report, terminal_scan_progress, terminal_scan_report
from .models import ReconRecord, RiskSurface, MintInfo, ProgramInfo, PoolInfo, AuditFinding, PublicIncident


_TERMINAL_SYMBOL_FALLBACKS = {
    "\u2b22": "*", "\u2b21": "*", "\u26a0": "!", "\u26a1": "*", "\u25c7": "~",
    "\u2219": "-", "\u2014": "-", "\u00b7": "|", "\u2500": "-",
}


def _terminal_safe_text(value: str) -> str:
    """Keep the rich UI on UTF-8 terminals and fall back on Windows charmap."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        value.encode(encoding)
        return value
    except UnicodeEncodeError:
        for source, target in _TERMINAL_SYMBOL_FALLBACKS.items():
            value = value.replace(source, target)
        return value.encode(encoding, errors="replace").decode(encoding, errors="replace")

def _print_animated_progress(
    finding: dict[str, Any], env: dict[str, str], *, step_delay_ms: int = 1000,
    no_animation: bool = False,
) -> None:
    """Render milestones progressively only when stdout is an interactive TTY."""
    is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    stream_progress = str(env.get("DEFI_RECON_PROGRESS_STREAM", "")).strip().lower() in {
        "1", "true", "yes", "on"
    }
    delay = max(0.0, min(int(step_delay_ms), 10000) / 1000.0)
    if no_animation or (not is_tty and not stream_progress):
        for line in terminal_scan_progress(finding, include_start=False).splitlines():
            print(_terminal_safe_text(line), flush=True)
        return
    if not is_tty:
        # SSE/pipe clients cannot render carriage-return spinner frames. Keep
        # the canonical terminal lines, but emit them one-by-one with the same
        # configured pacing so the browser can animate the current stage.
        for line in terminal_scan_progress(finding, include_start=False).splitlines():
            print(_terminal_safe_text(line), flush=True)
            if delay:
                time.sleep(delay)
        return
    frames = ("\u2b22", "\u2b21", "\u2b22")
    for line in terminal_scan_progress(finding, include_start=False).splitlines():
        if line.startswith(("\u2b22", "\u26a0", "\u26a1", "\u25c7")):
            body = line[1:]
            for frame in frames:
                print(_terminal_safe_text(frame + body), end="\r", flush=True)
                time.sleep(0.45 / len(frames))
            print(_terminal_safe_text(line), flush=True)
        else:
            print(_terminal_safe_text(line), flush=True)
        if delay:
            time.sleep(delay)


SOLANA_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def _validate_solana_address(value: str, field: str) -> str:
    value = str(value or "").strip()
    if value.lower().startswith("0x"):
        raise ValueError(f"{field} must be a Solana base58 address; EVM 0x... values are not accepted")
    if not SOLANA_BASE58_RE.fullmatch(value):
        raise ValueError(f"{field} must be a valid Solana base58 address (32-44 characters)")
    return value


def _sanitize_invalid_program_ids(candidate: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Drop untrusted program placeholders before enrichment or verification."""
    result = dict(candidate)
    invalid = False
    programs = []
    for item in result.get("programs", []) or []:
        if not isinstance(item, dict):
            continue
        program_id = item.get("program_id") or item.get("id")
        if program_id and not is_valid_solana_address(program_id):
            invalid = True
            continue
        programs.append(item)
    if "programs" in result:
        result["programs"] = programs
    provenance = result.get("provenance")
    if isinstance(provenance, list):
        cleaned = []
        for item in provenance:
            if not isinstance(item, dict):
                cleaned.append(item)
                continue
            item = dict(item)
            for key in ("program_id", "owner"):
                if item.get(key) and not is_valid_solana_address(item[key]):
                    invalid = True
                    item.pop(key, None)
            cleaned.append(item)
        result["provenance"] = cleaned
    elif isinstance(provenance, dict):
        item = dict(provenance)
        for key in ("program_id", "owner"):
            if item.get(key) and not is_valid_solana_address(item[key]):
                invalid = True
                item.pop(key, None)
        result["provenance"] = item
    for item in result.get("search_evidence", []) or []:
        if isinstance(item, dict):
            for key in ("program_id", "owner"):
                if item.get(key) and not is_valid_solana_address(item[key]):
                    invalid = True
    if result.get("kind") == "program" and result.get("id") and not is_valid_solana_address(result["id"]):
        invalid = True
        result.pop("id", None)
    if invalid:
        result["resolution"] = "unresolved"
        result["resolution_reason"] = "invalid_program_id"
        result["search_evidence"] = [{"source": "program_id_validation",
                                       "status": "invalid_program_id"}]
    return result, invalid


def _override_entity_status(record: dict[str, Any]) -> dict[str, Any]:
    """Return the stable, frontend-facing entity contract."""
    status = dict(record)
    status["program_ids"] = list(dict.fromkeys(
        [item for item in record.get("program_ids", []) if isinstance(item, str) and item] +
        [p.get("program_id") or p.get("id") for p in record.get("programs", [])
         if isinstance(p, dict) and (p.get("program_id") or p.get("id"))]))
    status["mints"] = [m.get("mint") or m.get("id") for m in record.get("mints", [])
                       if isinstance(m, dict) and (m.get("mint") or m.get("id"))]
    origins = record.get("evidence_origins")
    if not isinstance(origins, dict):
        origins = {"direct": [], "inferred": ["manual_override"]}
    status["evidence_origins"] = {
        "direct": list(dict.fromkeys(origins.get("direct", []) or [])),
        "inferred": list(dict.fromkeys(origins.get("inferred", []) or [])),
    }
    basis = record.get("evidence_basis")
    if not isinstance(basis, dict):
        basis = {"direct": [], "inferred": ["manual_override"]}
    status["evidence_basis"] = {
        "direct": list(dict.fromkeys(basis.get("direct", []) or [])),
        "inferred": list(dict.fromkeys(basis.get("inferred", []) or [])),
    }
    defaults = {
        "protocol": None, "architecture": None, "resolution": None,
        "resolution_source": None, "precision_score": 0,
        "precision_breakdown": {}, "confidence": "low", "gates_passed": False,
        "risk_surface": {}, "queue": "inventory", "scheduler_priority": "P3",
    }
    for key, value in defaults.items():
        status.setdefault(key, value)
    status.setdefault("blocking_reasons", [])
    status.setdefault("state", "candidate")
    return status


def _finding_json(finding: Any) -> dict[str, Any]:
    result = finding.to_dict() if hasattr(finding, "to_dict") else dict(finding)
    gates = result.get("verification_gates") or {}
    result["blocking_reasons"] = list(gates.get("blocking_reasons", []) or [])
    result.setdefault("economic_impact", {})
    return redact_secrets(result)


def _override_id(payload: dict[str, Any]) -> str:
    protocol = _clean_protocol(payload.get("protocol")) or "entity"
    slug = re.sub(r"[^a-z0-9]+", "_", protocol).strip("_") or "entity"
    identity = {"programs": payload.get("programs", []), "mints": payload.get("mints", []),
                "pool": payload.get("pools", [])}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:10]
    return f"{slug}_{digest}"


def _merge_override(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    merged = dict(old)
    for key, value in new.items():
        if key in {"programs", "mints", "pools"}:
            names = {"programs": ("program_id", "id"), "mints": ("mint", "id"),
                     "pools": ("account", "id")}[key]
            merged[key] = _union_entities(merged.get(key, []), value, names)
        elif key == "program_ids":
            merged[key] = list(dict.fromkeys(
                [item for item in (merged.get(key) or []) if isinstance(item, str) and item] +
                [item for item in (value or []) if isinstance(item, str) and item]))
        elif value not in (None, "", [], {}):
            merged[key] = value
    merged["evidence_origins"] = {
        "direct": list(dict.fromkeys((old.get("evidence_origins", {}) or {}).get("direct", []) +
                                      (new.get("evidence_origins", {}) or {}).get("direct", []))),
        "inferred": list(dict.fromkeys((old.get("evidence_origins", {}) or {}).get("inferred", []) +
                                        (new.get("evidence_origins", {}) or {}).get("inferred", []))),
    }
    merged["evidence_basis"] = {"direct": [], "inferred": list(merged["evidence_origins"]["inferred"])}
    if merged["evidence_origins"]["direct"]:
        merged["evidence_basis"]["direct"] = list(merged["evidence_origins"]["direct"])
    return merged


def cmd_override(args, cfg, env):
    command = getattr(args, "override_cmd", None)
    if command == "research":
        if getattr(args, "research_cmd", None) != "add":
            raise ValueError("research command must be add")
        return _cmd_override_research_add(args)
    path = getattr(args, "out", None) or "manual_overrides.jsonl"
    records = load_jsonl(path) if os.path.exists(path) else []
    if command == "list":
        result = records
        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        else:
            for item in result:
                print(f"{item.get('id')}\t{item.get('protocol', '')}")
        return result
    if command == "remove":
        remaining = [item for item in records if item.get("id") != args.id]
        if len(remaining) == len(records):
            raise ValueError(f"override id not found: {args.id}")
        write_jsonl(path, remaining)
        result = {"removed": args.id}
        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return result
    if command != "add":
        raise ValueError("override command must be add, list, or remove")

    programs = [{"program_id": _validate_solana_address(item, "program-id")} for item in (args.program_id or [])]
    mints = [{"mint": _validate_solana_address(item, "mint")} for item in (args.mint or [])]
    payload: dict[str, Any] = {"protocol": _clean_protocol(args.protocol), "programs": programs,
                               "program_ids": [item["program_id"] for item in programs],
                               "mints": mints, "resolution": "resolved",
                               "resolution_source": "manual_override",
                               "evidence_basis": {"direct": [], "inferred": ["manual_override"]},
                               "evidence_origins": {"direct": [], "inferred": ["manual_override"]}}
    if args.architecture:
        payload["architecture"] = args.architecture
    if args.repo:
        payload["repo_url"] = args.repo
    if args.risk_surface:
        try:
            payload["risk_surface"] = json.loads(args.risk_surface)
        except json.JSONDecodeError as exc:
            raise ValueError(f"risk-surface must be valid JSON: {exc.msg}") from exc
        if not isinstance(payload["risk_surface"], dict):
            raise ValueError("risk-surface must be a JSON object")
    if args.pool:
        pool = _validate_solana_address(args.pool, "pool")
        parsed = resolve_pool_account(env.get("SOLANA_RPC_URL", ""), pool)
        if parsed.get("status") != "resolved":
            reason = parsed.get("reason") or parsed.get("status") or "unrecognized layout"
            raise ValueError(f"unable to resolve pool {pool}: {reason}")
        owner = parsed.get("owner")
        parsed_mints = [_validate_solana_address(item, "pool mint") for item in parsed.get("mints", [])]
        if not owner or len(parsed_mints) < 2:
            raise ValueError("pool parser returned incomplete owner/mint data")
        payload["pools"] = [{"account": pool, "type": "amm", "owner_program": owner}]
        payload["programs"] = _union_entities(payload["programs"], [{"program_id": owner, "label": "amm"}], ("program_id", "id"))
        payload["mints"] = _union_entities(payload["mints"], [{"mint": item} for item in parsed_mints], ("mint", "id"))
        payload["architecture"] = "amm"
        if parsed.get("vaults"):
            payload["fork_accounts"] = [pool, owner, *parsed["mints"], *parsed["vaults"]]
    if not payload["programs"] and not payload["mints"] and not payload.get("pools"):
        raise ValueError("provide at least one --program-id, --mint, or resolvable --pool")
    payload["program_ids"] = list(dict.fromkeys(
        [item.get("program_id") or item.get("id") for item in payload.get("programs", [])
         if isinstance(item, dict) and (item.get("program_id") or item.get("id"))]))
    payload["id"] = args.id or _override_id(payload)
    match_indices = [i for i, item in enumerate(records) if item.get("id") == payload["id"] or
                     set(_entity_values(item, "programs", "program_id")) & set(_entity_values(payload, "programs", "program_id")) or
                     set(_entity_values(item, "mints", "mint")) & set(_entity_values(payload, "mints", "mint"))]
    if not match_indices:
        records.append(payload)
        result = payload
    else:
        match_index = match_indices[0]
        payload["id"] = records[match_index].get("id") or payload["id"]
        result = records[match_index]
        for duplicate_index in reversed(match_indices[1:]):
            result = _merge_override(result, records[duplicate_index])
            del records[duplicate_index]
        result = _merge_override(result, payload)
        records[match_index] = result
    write_jsonl(path, records)
    output = _override_entity_status(result)
    if getattr(args, "json", False):
        print(json.dumps(output, ensure_ascii=False, sort_keys=True))
    else:
        print(f"[override] {output['id']} -> {path}")
    return output


def _entity_values(record: dict[str, Any], collection: str, key: str) -> list[str]:
    values = [item.get(key) for item in record.get(collection, [])
              if isinstance(item, dict) and item.get(key)]
    if collection == "programs" and key == "program_id":
        values.extend(item for item in (record.get("program_ids") or [])
                      if isinstance(item, str) and item)
    return list(dict.fromkeys(values))


def _research_reference_available(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    value = value.strip()
    if re.match(r"^https?://", value, re.IGNORECASE):
        return True
    return Path(value).is_file()


def _research_script_text(manifest: dict[str, Any]) -> str:
    encoded = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2)
    return f'''"""Generated protocol-research runner (fail-closed).

The manifest is complete, but this file does not invent protocol instructions.
An operator/Codex must implement execute_real_sequence() from the cited IDL and
source before this runner can produce executor-observable evidence.
"""
import json
import os
from pathlib import Path

SIMULATION_SCRIPT_VERSION = "research-runner-1"
RESEARCH_MANIFEST = {encoded}


def execute_real_sequence():
    raise NotImplementedError(
        "real protocol instructions must be implemented from RESEARCH_MANIFEST"
    )


def _fail_closed(error="real_protocol_sequence_required"):
    return {{
        "status": "inconclusive",
        "error": error,
        "reference_only": False,
        "data_source": "operator_script",
        "reproduction": False,
        "invariant_violated": False,
        "caps_bypassed": None,
        "pnl_usd": None,
        "fees_costs_usd": None,
        "net_usd": None,
    }}


def main():
    try:
        result = execute_real_sequence()
    except NotImplementedError:
        result = _fail_closed()
    except Exception:
        result = _fail_closed("real_protocol_sequence_execution_failed")
    if not isinstance(result, dict):
        result = _fail_closed("real_protocol_sequence_invalid_result")
    else:
        result.setdefault("data_source", "operator_script")
        result.setdefault("reference_only", False)
    path = Path(os.environ.get("DEFI_RECON_SIMULATION_RESULT_PATH", "simulation_result.json"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    main()
'''


def _cmd_override_research_add(args):
    protocol = _clean_protocol(args.protocol)
    architecture = str(args.architecture or "").strip().lower()
    if not protocol or not architecture:
        raise ValueError("research requires --protocol and --architecture")
    fields = {
        "idl": getattr(args, "idl", None),
        "source": getattr(args, "source", None),
        "invariant": getattr(args, "invariant", None),
        "exploit": getattr(args, "exploit", None),
    }
    complete = (_research_reference_available(fields["idl"]) and
                _research_reference_available(fields["source"]) and
                all(isinstance(fields[key], str) and fields[key].strip()
                    for key in ("invariant", "exploit")))
    research_path = Path(getattr(args, "research_out", None) or
                         Path("research") / f"{protocol}_{architecture}.json")
    research_path.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"protocol": protocol, "architecture": architecture, **fields}
    record = {**manifest, "status": "complete" if complete else "insufficient",
              "generated_script": None, "reason": None}
    if not complete:
        record["reason"] = f"pesquisa insuficiente para {protocol}; operador fornece o script (modo A)"
        research_path.write_text(json.dumps(record, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                                 encoding="utf-8")
    else:
        script_path = Path(getattr(args, "script_out", None) or
                           Path("scripts") / f"{protocol}_{architecture}.py")
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(_research_script_text(manifest), encoding="utf-8")
        record["generated_script"] = str(script_path)
        record["data_source"] = "operator_script"
        record["reference_only"] = False
        record["reason"] = "generated_fail_closed_runner_requires_real_sequence_implementation"
        research_path.write_text(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n",
                                 encoding="utf-8")
    output = {**record, "research_path": str(research_path)}
    if getattr(args, "json", False):
        print(json.dumps(output, ensure_ascii=False, sort_keys=True))
    return output


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_env() -> dict:
    load_dotenv()
    keys = (
        "SOLANA_RPC_URL", "HELIUS_API_KEY", "DUNE_API_KEY", "DUNE_QUERY_ID", "BITQUERY_API_KEY",
        "GITHUB_TOKEN", "GITHUB_REPO", "GITHUB_REQUESTS_PER_MINUTE",
        "SOLANA_TEST_VALIDATOR_BIN", "FORK_START_TIMEOUT_S", "FORK_URL", "FORK_CLONE_ACCOUNTS", "FORK_SCRIPT_TIMEOUT_S",
        "FORK_RPC_URL", "FORK_ACCOUNTS_JSON", "FORK_LIQUIDITY_COMMAND", "FORK_RESET_COMMAND",
        "HYLO_ACCOUNTS_JSON", "HYLO_LIQUIDITY_COMMAND", "HYLO_FORK_RESET_COMMAND",
        "FORK_SCRIPT_MEMORY_MB", "LAUNCHPAD_PROGRAM_ID",
        "HELIUS_WEBHOOK_FILE", "LAUNCHPAD_PROGRAM_IDS", "INCIDENT_CACHE_TTL",
        "HELIUS_LOGS_WS_URL", "DISCOVERY_LOGS_MAX_MESSAGES", "DISCOVERY_LOGS_TIMEOUT",
        "RAYDIUM_PROGRAM_IDS", "ORCA_PROGRAM_IDS", "METEORA_PROGRAM_IDS",
        "INCIDENT_DISCOVERY_TERMS", "PROTOCOL_PROGRAM_IDS",
        "GITHUB_SEARCH_CACHE_TTL", "GITHUB_CODE_SEARCH_MAX", "SURFPOOL_BIN", "SURFPOOL_ENABLED",
        "SOLANA_IDLS_URL", "SOLSCAN_VERIFICATION_URL", "SOLSCAN_IDL_URL",
        "OPENROUTER_API_KEY", "OPENROUTER_BASE_URL", "OPENROUTER_MODEL",
        "OPENROUTER_HTTP_REFERER", "OPENROUTER_TITLE", "OPENROUTER_TIMEOUT_S",
        "OPENROUTER_MAX_TOKENS", "OPENROUTER_TEMPERATURE", "OPENROUTER_MAX_EXPLOITS",
        "OPENROUTER_JSON_MODE",
        "OPENROUTER_MAX_HYPOTHESES",
        "AI_FALLBACK_ORDER", "GEMINI_API_KEY", "GEMINI_MODEL", "GEMINI_BASE_URL",
        "GROQ_API_KEY", "GROQ_MODEL", "GROQ_BASE_URL",
        "MISTRAL_API_KEY", "MISTRAL_MODEL", "MISTRAL_BASE_URL",
        "SAMBANOVA_API_KEY", "SAMBANOVA_MODEL", "SAMBANOVA_BASE_URL",
        "GITHUB_MODELS_API_KEY", "GITHUB_MODELS_MODEL", "GITHUB_MODELS_BASE_URL",
        "IA",
        "DETERMINISTIC_FORK_ENABLED",
        "FORK_SLOT", "IDL_CACHE_DIR", "IDL_CACHE_TTL", "IDL_VERIFY_BIN", "IDL_DRIFT_BIN",
        "SOLANA_VERIFY_BIN", "SOLANA_VERIFY_TIMEOUT", "SOLANA_VERIFY_LIBRARY_NAME",
        "SOLANA_VERIFY_IMAGE", "SOLANA_VERIFY_IMAGE_EXECUTABLE", "SOLANA_VERIFY_BASE_IMAGE",
        "SOLANA_CONFIG_PATH", "SOLANA_CONFIG", "SOLANA_VERIFY_DISABLE", "DOCKER_BIN", "DOCKER_CHECK_TIMEOUT_S",
        "SOLANA_VERIFY_MANIFEST_PATH", "CARGO_BUILD_SBF_BIN", "CARGO_BIN",
        "CARGO_HOME", "RUSTUP_HOME", "SOLANA_PLATFORM_TOOLS_DIR", "SBF_SDK_PATH", "HOME", "XDG_CACHE_HOME",
        "SOLANA_ROOT", "PATH",
        "SOLSCAN_API_KEY", "SOLSCAN_AUTH_HEADER",
        "ENRICHMENT_FALLBACK_ORDER",
        "INCIDENT_DEFILLAMA_ENABLED", "INCIDENT_REKT_ENABLED", "INCIDENT_GOOGLE_NEWS_ENABLED",
        "INCIDENT_GITHUB_ENABLED", "INCIDENT_HELIUS_ENABLED",
        "DEFI_RECON_STORAGE", "DEFI_RECON_SQLITE_PATH", "DATABASE_URL", "DRY_RUN", "LOG_LEVEL",
        "DEFI_RECON_UI_DELAY",
        "DEFI_RECON_PROGRESS_STREAM",
        "TEMPORAL_ENABLED", "TEMPORAL_SLOT_RANGE", "TEMPORAL_LOOKBACK_SLOTS",
        "PRECISION_VERIFY_THRESHOLD", "PRECISION_EVIDENCE_QUALITY_MIN", "PRECISION_VERIFIABILITY_MIN",
        "RPC_MAX_RETRIES", "SOLANA_RPC_PUBLIC_URL",
        "ADMIN_EMAIL", "ADMIN_PASSWORD_HASH", "AUTH_SECRET", "ADMIN_SESSION_TTL_SECONDS", "FORK_TEST_TOKEN",
        "VISITOR_HASH_SALT", "VISITOR_AUDIT_LOG", "VISITOR_RATE_LIMIT_PER_MINUTE",
        "AUTH_RATE_LIMIT_PER_MINUTE", "FORK_RATE_LIMIT_PER_MINUTE", "FORK_READ_RATE_LIMIT_PER_MINUTE",
        "FORK_RUN_TTL_SECONDS", "FORK_RUNS_DB_PATH", "VISITOR_THROTTLE_SECONDS",
        "VISITOR_BLOCK_SECONDS", "VISITOR_IDENTITY_VARIANTS_PER_HOUR",
    ) + tuple(f"SOLANA_RPC_URL_{i}" for i in range(1, 8))
    values = {k: os.environ.get(k, "") for k in keys}
    # Colab/notebook environments may contain an empty variable inherited from
    # a prior cell. Empty values must not disable safe local defaults.
    values["DEFI_RECON_STORAGE"] = values["DEFI_RECON_STORAGE"] or "jsonl"
    values["DEFI_RECON_SQLITE_PATH"] = values["DEFI_RECON_SQLITE_PATH"] or "defi_recon.db"
    values["DRY_RUN"] = values["DRY_RUN"] or "true"
    values["IA"] = values["IA"] or "true"
    return values


def _persist_records(env: dict[str, str], collection: str, out: str, records: list[Any]) -> int:
    """Use the selected backend while retaining the historical JSONL artifact."""
    backend = env.get("DEFI_RECON_STORAGE", "jsonl").lower()
    if backend == "jsonl":
        return write_jsonl(out, records)
    count = get_storage(backend, env).write(collection, records)
    if out:
        write_jsonl(out, records)
    return count


def _summary(records: list[Any], diagnostics: list[dict] | None = None) -> dict:
    values = []
    for record in records:
        value = record.to_dict() if hasattr(record, "to_dict") else record
        values.append(value)
    def counts(field: str) -> dict[str, int]:
        return dict(sorted(Counter(str(value.get(field) or "unknown") for value in values).items()))
    groups = Counter()
    resolution_sources = Counter()
    for value in values:
        source = str(value.get("discovery_source") or value.get("source") or "unknown")
        groups["pool_provider" if source.startswith("pool_provider:") else
               "event" if "event" in source else
               "incident" if source == "incident" else "other"] += 1
        provenance = value.get("provenance") or value.get("discovery_provenance") or []
        if isinstance(provenance, dict):
            provenance = [provenance]
        methods = {str(item.get("resolution", "")).lower() for item in provenance
                   if isinstance(item, dict)}
        if source.startswith("pool_provider:") or methods & {"onchain", "rpc", "pool_parser", "rpc_pool"}:
            resolution_sources["rpc_resolved"] += 1
        elif methods & {"github_code_search", "github_repo_search", "github"}:
            resolution_sources["github_resolved"] += 1
        elif value.get("resolution") == "resolved":
            resolution_sources["resolved_other"] += 1
        else:
            resolution_sources["unresolved"] += 1
    return {"total": len(values), "by_queue": counts("queue"),
            "by_architecture": counts("architecture"), "by_source": counts("discovery_source" if values and "discovery_source" in values[0] else "source"),
            "by_resolution": counts("resolution"),
            "by_risk_score": dict(sorted(Counter(str(value.get("risk_score", "unknown")) for value in values).items())),
            "by_confidence": counts("confidence"),
            "by_precision": dict(sorted(Counter(str(value.get("precision_score", "unknown")) for value in values).items())),
            "by_state": counts("state"),
            "by_priority": counts("scheduler_priority"),
            "by_scheduler_queue": counts("scheduler_queue"),
            "by_candidate_group": dict(sorted(groups.items())),
            "by_resolution_source": dict(sorted(resolution_sources.items())),
            "verify_ready": sum(1 for value in values if value.get("queue") == "verify"),
            "discovery_diagnostics": diagnostics or []}


def _write_summary(records: list[Any], diagnostics: list[dict] | None = None,
                   path: str = "recon_summary.json") -> dict:
    summary = _summary(records, diagnostics)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, ensure_ascii=False, indent=2)
    print(f"[summary] {json.dumps(summary, ensure_ascii=False, sort_keys=True)}")
    return summary


def _limit_candidates(candidates: list[dict], max_candidate: int | None, quiet: bool = False) -> list[dict]:
    limit = max_candidate or 0
    if limit < 0:
        raise ValueError("max_candidate must be zero or greater")
    if limit and len(candidates) > limit:
        if not quiet:
            print(f"[limit] processando {limit}/{len(candidates)} candidatos")
        return candidates[:limit]
    return candidates


def _candidate_identity(candidate: dict[str, Any]) -> tuple:
    candidate_id = candidate.get("id")
    if candidate_id not in (None, "", "unknown"):
        return ("id", str(candidate_id))

    def values(collection: str, keys: tuple[str, ...]) -> tuple[str, ...]:
        found = []
        for item in candidate.get(collection, []) or []:
            if isinstance(item, str):
                found.append(item)
            elif isinstance(item, dict):
                value = next((item.get(key) for key in keys if item.get(key)), None)
                if value:
                    found.append(str(value))
        return tuple(sorted(set(found)))

    return ("content", _clean_protocol(candidate.get("protocol")),
            tuple(sorted(set(values("programs", ("program_id", "id"))) |
                         {str(item) for item in (candidate.get("program_ids") or [])
                          if isinstance(item, str) and item})),
            values("mints", ("mint", "id")),
            values("pools", ("account", "id")))


def _dedupe_candidates(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    seen = set()
    for candidate in candidates:
        identity = _candidate_identity(candidate)
        if identity in seen:
            continue
        seen.add(identity)
        result.append(candidate)
    return result


def _clean_protocol(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip().lower()
    return re.split(r"\s+(?:exploit|hack|incident|vulnerability|attack|breach)\b", text,
                    maxsplit=1)[0].strip(" -:|")


def _candidate_unique_id(candidate: dict[str, Any], fallback: Any = None) -> str:
    protocol = _clean_protocol(candidate.get("protocol") or fallback or "unknown")
    slug = re.sub(r"[^a-z0-9]+", "_", protocol.lower()).strip("_") or "unknown"
    title = candidate.get("title") or candidate.get("incident_title") or candidate.get("id") or protocol
    digest = hashlib.sha256(str(title).strip().lower().encode()).hexdigest()[:10]
    return f"{slug}_{digest}"


def _union_entities(current: list[Any], override: list[Any], key_names: tuple[str, ...]) -> list[Any]:
    def normalize(item: Any) -> Any:
        if isinstance(item, str):
            return {key_names[-1]: item}
        return item

    current = [normalize(item) for item in (current or [])]
    override = [normalize(item) for item in (override or [])]
    result = list(current or [])
    seen = {next((str(item.get(key)) for key in key_names if isinstance(item, dict) and item.get(key)), str(item))
            for item in result}
    for item in override or []:
        identity = next((str(item.get(key)) for key in key_names if isinstance(item, dict) and item.get(key)), str(item))
        if identity not in seen:
            result.append(item)
            seen.add(identity)
    return result


def _apply_manual_overrides(candidates: list[dict], path: str | None, quiet: bool = False) -> list[dict]:
    if not path or not os.path.exists(path):
        return candidates
    overrides = load_jsonl(path)
    for candidate in candidates:
        match = next((item for item in overrides
                      if (item.get("id") and item.get("id") == candidate.get("id")) or
                      (item.get("protocol") and _clean_protocol(item.get("protocol")) ==
                       _clean_protocol(candidate.get("protocol")))), None)
        if not match:
            continue
        if candidate.get("id") in (None, "", "unknown") or (
                candidate.get("source") == "incident" and
                re.fullmatch(r"[a-z0-9_]+", str(candidate.get("id", "")))):
            candidate["id"] = match.get("id") or _candidate_unique_id(candidate, match.get("protocol"))
        candidate["programs"] = _union_entities(candidate.get("programs", []), match.get("programs", []), ("program_id", "id"))
        override_program_ids = [item for item in (match.get("program_ids") or [])
                                if isinstance(item, str) and item]
        if not candidate.get("programs") and override_program_ids:
            candidate["programs"] = [{"program_id": item} for item in override_program_ids]
        candidate["program_ids"] = list(dict.fromkeys(
            [item.get("program_id") or item.get("id") for item in candidate.get("programs", [])
             if isinstance(item, dict) and (item.get("program_id") or item.get("id"))] +
            override_program_ids))
        candidate["mints"] = _union_entities(candidate.get("mints", []), match.get("mints", []), ("mint", "id"))
        if match.get("architecture"):
            candidate["architecture"] = match["architecture"]
        current_surface = candidate.get("risk_surface") or {}
        override_surface = match.get("risk_surface") or {}
        merged_surface = dict(current_surface)
        protected_evidence = {
            "reproduction_method", "refutation_criterion",
            "collateral_valuation_consistent", "liquidity_accounting_consistent",
            "cache_window", "attestation_consistent", "bridge_state_consistent",
            "launch_state_consistent", "pool_reserves",
        }
        for key, value in override_surface.items():
            if value is None or value == "":
                continue
            if key in protected_evidence and merged_surface.get(key) not in (None, ""):
                continue
            merged_surface[key] = value
        candidate["risk_surface"] = merged_surface
        # An operator may explicitly attest to a source, but an override with
        # no provenance remains inferred/manual_override by default. Merge
        # provenance monotonically so a weaker override cannot erase direct
        # enrichment already collected.
        override_origins = match.get("evidence_origins")
        current_origins = candidate.get("evidence_origins")
        if override_origins is not None or current_origins is not None:
            def _origin_values(value: Any, key: str) -> list[Any]:
                if isinstance(value, dict):
                    value = value.get(key) or []
                if isinstance(value, list):
                    return value
                return [value] if value not in (None, "") else []
            merged_origins = {}
            for key in ("direct", "inferred"):
                merged_origins[key] = list(dict.fromkeys(
                    _origin_values(current_origins, key) + _origin_values(override_origins, key)))
            candidate["evidence_origins"] = merged_origins
        if match.get("evidence_basis") is not None and not candidate.get("evidence_basis"):
            candidate["evidence_basis"] = match["evidence_basis"]
        if match.get("fork_accounts"):
            candidate["fork_accounts"] = list(dict.fromkeys(
                (candidate.get("fork_accounts") or []) + match["fork_accounts"]))
        if match.get("simulation_script"):
            candidate["simulation_script"] = match["simulation_script"]
        candidate["resolution"] = "resolved"
        candidate["resolution_source"] = "manual_override"
        candidate["queue"] = "verify"
        # Carry the operator's routing decision through recon's later scoring
        # pass.  The marker is internal and is not serialized; the resulting
        # ReconRecord.queue is the durable contract between recon and verify.
        candidate["_manual_override_queue"] = "verify"
        candidate.pop("resolution_reason", None)
        if not quiet:
            print(f"[manual_override] {candidate.get('id') or candidate.get('protocol')} -> resolved")
    return candidates


def _write_manual_todo(candidates: list[dict], path: str = "manual_overrides.todo.jsonl", quiet: bool = False) -> None:
    pending = []
    for candidate in candidates:
        if candidate.get("resolution") == "unresolved" and (
                candidate.get("resolution_reason") in {
                    "github_rate_limited", "no_program_id_found", "github_token_missing",
                    "github_search_inconclusive"} or
                not candidate.get("programs") and not candidate.get("mints")):
            pending.append({"id": candidate.get("id"), "protocol": candidate.get("protocol"),
                            "programs": [], "mints": []})
    if pending:
        write_jsonl(path, pending)
        if not quiet:
            print(f"[manual_override] {len(pending)} candidatos sem resolução; preencha {path} e salve como manual_overrides.jsonl")


def _normalize_case(case: dict) -> dict:
    """Turn a case JSON into the internal record shape."""
    rec = dict(case)
    rec["mints"] = [MintInfo(**m).__dict__ if isinstance(m, dict) else m for m in case.get("mints", [])]
    rec["programs"] = [ProgramInfo(**p).__dict__ if isinstance(p, dict) else p for p in case.get("programs", [])]
    rec["pools"] = [PoolInfo(**p).__dict__ if isinstance(p, dict) else p for p in case.get("pools", [])]
    rec["audit"] = [AuditFinding(**a).__dict__ if isinstance(a, dict) else a for a in case.get("audit", [])]
    rec["public_incidents"] = [PublicIncident(**i).__dict__ if isinstance(i, dict) else i for i in case.get("public_incidents", [])]
    return rec


def _non_program_reason(record: dict[str, Any]) -> str | None:
    """Return a terminal reason when RPC proved the target is not executable."""
    for program in record.get("programs") or []:
        if not isinstance(program, dict):
            continue
        for evidence in program.get("deployment_evidence") or []:
            if not isinstance(evidence, dict):
                continue
            account_type = evidence.get("account_type")
            status = str(evidence.get("status") or "")
            executable = evidence.get("program_account_executable")
            if (account_type and account_type != "program_account" and
                    (status in {"missing", "not_program", "invalid_elf"} or executable is False)):
                return "program_account_missing" if (status == "missing" or account_type == "missing_account") else "not_program_account"
    return None


def _apply_non_program_gate(record: dict[str, Any], reason: str) -> None:
    """Clear program-only analysis after an explicit non-program observation."""
    record["non_program_target"] = True
    record["non_program_reason"] = reason
    record["architecture"] = "unknown"
    record["architecture_basis"] = "onchain_not_program"
    record["architecture_verified"] = False
    record["risk_surface"] = {}
    record["contract_analysis"] = {}
    record["source_snapshot"] = {}
    record["repo_url"] = None
    record["source_repo_url"] = None
    record["idl_url"] = None
    record["idl_repo_url"] = None
    record["artifact_source"] = None
    record["idl"] = {}
    record["idl_resolution_status"] = "not_applicable"
    record["artifact_blocking_reasons"] = [reason]
    record["ai_enabled"] = False
    record["_ai_enabled"] = False
    record["ai_disabled_reason"] = reason
    record["execution_blocking"] = [reason]
    record["autonomous_mode"] = "ANALYSIS_READY"


def _known_fork_accounts(candidate: dict, entity: dict) -> list[str]:
    """Collect explicitly identified accounts; never synthesize addresses."""
    values = list(candidate.get("fork_accounts") or [])
    values.extend(item for item in (candidate.get("program_ids") or [])
                  if isinstance(item, str) and item)
    for collection, keys in ((entity.get("programs", []), ("program_id", "id")),
                             (entity.get("mints", []), ("mint", "id")),
                             (entity.get("pools", []), ("account", "id", "address"))):
        for item in collection:
            if isinstance(item, dict):
                values.extend(item.get(key) for key in keys if item.get(key))
                for nested in ("vaults", "oracles", "oracle_accounts", "vault_accounts"):
                    nested_values = item.get(nested) or []
                    if isinstance(nested_values, str):
                        nested_values = [nested_values]
                    if isinstance(nested_values, list):
                        values.extend(
                            value.get("address") or value.get("id")
                            if isinstance(value, dict) else value
                            for value in nested_values
                        )
            elif isinstance(item, str):
                values.append(item)
    risk = candidate.get("risk_surface") or {}
    for key in ("oracle_account", "pool_account", "vault_account", "attestation_account"):
        value = risk.get(key)
        if isinstance(value, str) and value:
            values.append(value)
    for key in ("oracle_accounts", "vault_accounts", "attestation_accounts"):
        value = risk.get(key) or []
        if isinstance(value, list):
            values.extend(item for item in value if isinstance(item, str) and item)
    return list(dict.fromkeys(value for value in values if isinstance(value, str) and value))


def _fork_accounts_reason(candidate: dict, accounts: list[str]) -> str | None:
    if accounts:
        return None
    has_entities = any(candidate.get(key) for key in ("programs", "pools", "mints"))
    return ("explicit_program_pool_mint_or_supporting_account_missing" if has_entities
            else "program_pool_mint_data_missing")


def cmd_discover(args, cfg, env):
    diagnostics = []
    mode = getattr(args, "mode", "all") or "all"
    selected_source = getattr(args, "source", None)
    if selected_source is None:
        cands = run_discovery(cfg, env, diagnostics, mode=mode)
    else:
        cands = run_discovery(cfg, env, diagnostics, mode=mode, source=selected_source)
    for candidate in cands:
        candidate["discovery_diagnostics"] = diagnostics
        candidate["discovery_source_mode"] = selected_source or "all"
    default_outputs = {"all": "recon_candidates.jsonl",
                       "incident": "recon_candidates_incident.jsonl",
                       "new-mints": "recon_candidates_new_mints.jsonl"}
    out = args.out or default_outputs[mode]
    n = _persist_records(env, "recon", out, cands)
    if getattr(args, "json", False):
        print(json.dumps({"candidates": cands, "discovery_diagnostics": diagnostics}, ensure_ascii=False, sort_keys=True, default=str))
    else:
        print(f"[discover] {n} candidatos -> {out}")
        _write_summary(cands, diagnostics)
    if not cands and not getattr(args, "json", False):
        print(json.dumps({"discovery_diagnostics": diagnostics}, ensure_ascii=False))


def cmd_recon(args, cfg, env):
    json_mode = getattr(args, "json", False)
    source_env = dict(env)
    enrichment_cfg = cfg.get("phase1", {}).get("enrichment", {})
    sources = args.input or ["recon_candidates.jsonl"]
    if isinstance(sources, str):
        sources = [sources]
    input_paths = []
    for source in sources:
        input_paths.extend(item for item in source.split(",") if item)
    cands = []
    for source in input_paths:
        cands.extend(load_jsonl(source))
    cands = _limit_candidates(cands, getattr(args, "max_candidate", 0), quiet=json_mode)
    cands = _apply_manual_overrides(cands, getattr(args, "manual_overrides", "manual_overrides.jsonl"), quiet=json_mode)
    cands = _dedupe_candidates(cands)
    records = []
    for c in cands:
        c, invalid_program_id = _sanitize_invalid_program_ids(c)
        is_pool_provider = str(c.get("source", "")).startswith("pool_provider:")
        runtime_rpc = c.get("discovery_source_mode") == "rpc"
        temporal_cfg = cfg.get("phase1", {}).get("temporal", {})
        if temporal_cfg.get("enabled"):
            accounts = c.get("fork_accounts") or ([c.get("id")] if c.get("id") else [])
            accounts = [item for item in accounts if isinstance(item, str) and item]
            current_snapshot = snapshot(accounts, c.get("slot") or c.get("discovered_slot"),
                                       env.get("SOLANA_RPC_URL"),
                                       slot_range=temporal_cfg.get("slot_range", 0))
            previous_snapshot = c.get("previous_snapshot") or (c.get("temporal_state") or {}).get("current")
            c["temporal_state"] = {"current": current_snapshot,
                                    "previous": previous_snapshot,
                                    "state_freshness": state_freshness(
                                        current_snapshot, c.get("slot") or c.get("discovered_slot"))}
            c["temporal_anomalies"] = diff_snapshots(previous_snapshot, current_snapshot) \
                if previous_snapshot else []
            c["state_freshness"] = c["temporal_state"]["state_freshness"]
        pool_resolution = None
        if (c.get("resolution") == "unresolved" and not invalid_program_id and
                not is_pool_provider and not runtime_rpc):
            c = enrich_unresolved_candidate(c, source_env, config=cfg)
        c = enrich_protocol_artifacts(c, source_env)
        mints = [c["id"]] if c.get("kind") == "mint" else [
            item.get("mint") or item.get("id") for item in c.get("mints", [])
            if isinstance(item, dict) and (item.get("mint") or item.get("id"))]
        owner = None
        for provenance in c.get("provenance", []) if isinstance(c.get("provenance"), list) else [c.get("provenance")]:
            if isinstance(provenance, dict):
                owner = provenance.get("owner") or provenance.get("program_id") or owner
        if not owner and str(c.get("source", "")).startswith(("launchpad:", "program:")):
            owner = c["source"].split(":", 1)[1]
        if is_pool_provider:
            pool_resolution = resolve_pool_account(env.get("SOLANA_RPC_URL", ""), c.get("id", ""), owner)
            if pool_resolution.get("status") == "resolved":
                c = {**c, "resolution": "resolved", "architecture": "amm",
                     "risk_surface": {"price_sources": ["pool_reserves"],
                                       "liquidity_accounting_consistent": None},
                     "resolution_source": "rpc",
                     "fork_accounts": [pool_resolution["owner"], c.get("id", ""),
                                        *pool_resolution["mints"],
                                        *pool_resolution.get("vaults", [])]}
        runtime_program = owner or (c.get("id") if c.get("kind") == "program" else None)
        cascade = {}
        if runtime_rpc and runtime_program and not (
                pool_resolution and pool_resolution.get("status") == "resolved"):
            cascade = resolve_rpc_program_cascade(runtime_program, source_env,
                                                  mints[0] if mints else None, cfg)
            if cascade.get("resolution_source") not in (None, "none"):
                c = {**c, **{key: value for key, value in cascade.items()
                             if key in {"resolution_source", "repo_url", "commit_hash", "search_evidence"}}}
        programs = ([{"id": p.get("id") or p.get("program_id"), "label": p.get("label")}
                     for p in (c.get("programs") or []) if isinstance(p, dict) and
                     (p.get("id") or p.get("program_id"))] or
                    ([{"id": c.get("id"), "label": None}] if c.get("kind") == "program" and c.get("id")
                    else [{"id": owner, "label": None}] if owner else [])
                    )
        if is_pool_provider and pool_resolution and pool_resolution.get("status") == "resolved":
            ent = {"mints": [MintInfo(mint=mint) for mint in pool_resolution["mints"]],
                   "programs": [ProgramInfo(program_id=pool_resolution["owner"], label="amm")],
                   "pools": [PoolInfo(account=c["id"], type="amm",
                                      owner_program=pool_resolution["owner"])],
                   "relationships": []}
            ent["relationships"] = resolve_relationships("", ent["mints"], ent["programs"], ent["pools"])
        else:
            ent = build_entity(env.get("SOLANA_RPC_URL", ""), mints, programs)
        if c.get("kind") in ("program_account", "pool") and not (
                is_pool_provider and pool_resolution and pool_resolution.get("status") == "resolved"):
            ent["pools"].append(PoolInfo(account=c["id"],
                                          type="launchpad_candidate" if c.get("kind") == "program_account" else "event_candidate",
                                          owner_program=owner))
            ent["relationships"].extend(resolve_relationships(
                "", [], ent["programs"], ent["pools"][-1:]))
        rec = {
            "id": c.get("id", "unknown"),
            "discovery_source": c.get("source", "unknown"),
            "mints": [m.__dict__ for m in ent["mints"]],
            "programs": [p.__dict__ for p in ent["programs"]],
            "pools": [p.__dict__ for p in ent["pools"]],
            "relationships": ent.get("relationships", []),
            "discovery_provenance": c.get("provenance", []),
            "documented_vulnerabilities": c.get("documented_vulnerabilities", []),
            "p3_research": c.get("p3_research") or {},
            "candidate_kind": c.get("kind"),
            "discovered_slot": c.get("slot"),
            "architecture": c.get("architecture", "unknown"),
            "program_ids": list(dict.fromkeys(
                [item.get("program_id") or item.get("id") for item in (c.get("programs") or [])
                 if isinstance(item, dict) and (item.get("program_id") or item.get("id"))] +
                [item for item in (c.get("program_ids") or []) if isinstance(item, str) and item])),
            "risk_surface": c.get("risk_surface", {}),
            "fork_accounts": _known_fork_accounts(c, ent),
            "protocol": c.get("protocol"),
            "resolution": c.get("resolution"),
            "resolution_source": c.get("resolution_source") or (pool_resolution or {}).get("resolution_source"),
            "resolution_evidence": bool(c.get("resolution_evidence", False)),
            "resolution_reason": c.get("resolution_reason"),
            "repo_url": c.get("repo_url") or cascade.get("repo_url"),
            "source_repo_url": c.get("source_repo_url"),
            "idl_url": c.get("idl_url"),
            "idl_repo_url": c.get("idl_repo_url"),
            "artifact_source": c.get("artifact_source"),
            "idl_resolution_status": c.get("idl_resolution_status"),
            "artifact_blocking_reasons": list(c.get("artifact_blocking_reasons") or []),
            "evidence_provenance": c.get("evidence_provenance") or {},
            "idl": c.get("idl") or cascade.get("idl") or {},
            "idl_hash": c.get("idl_hash"),
            "source_snapshot": c.get("source_snapshot") or {},
            "contract_analysis": c.get("contract_analysis") or {},
            "search_evidence": c.get("search_evidence") or cascade.get("search_evidence", []),
            "evidence_basis": c.get("evidence_basis", {}),
            "evidence_origins": c.get("evidence_origins", {}),
            "discovery_source_mode": c.get("discovery_source_mode"),
            "temporal_state": c.get("temporal_state", {}),
            "temporal_anomalies": c.get("temporal_anomalies", []),
            "state_freshness": c.get("state_freshness", {}),
            "low_confidence": bool(c.get("low_confidence", False)),
            "discovery_diagnostics": c.get("discovery_diagnostics", []),
            "fork_accounts": _known_fork_accounts(c, ent),
            "fork_accounts_reason": None,
            # Leave automatic protocol/architecture script resolution to fork_sim;
            # storing an architecture-only template here would hide a more
            # specific scripts/<protocol>_<architecture>.py reference.
            "simulation_script": c.get("simulation_script"),
            "_manual_override_queue": c.get("_manual_override_queue"),
        }
        if not runtime_rpc and not (is_pool_provider and pool_resolution and pool_resolution.get("status") == "resolved"):
            rec = attach_source_intel(rec, source_env, cfg)
        classified_architecture = classify_architecture(rec)
        explicit_architecture = c.get("architecture") not in (None, "", "unknown")
        rec["architecture"] = c.get("architecture") if explicit_architecture \
            else classified_architecture
        rec["architecture_basis"] = ("operator_input_unverified" if explicit_architecture else
                                      "metadata_inference_unverified" if classified_architecture not in {"unknown", "token_only"}
                                      else "not_verified")
        rec["architecture_verified"] = bool(c.get("architecture_verified", False))
        rec["program_ids"] = list(dict.fromkeys(
            [item.get("program_id") or item.get("id") for item in (rec.get("programs") or [])
             if isinstance(item, dict) and (item.get("program_id") or item.get("id"))] +
            [item for item in (rec.get("program_ids") or []) if isinstance(item, str) and item]))
        rec["simulation_script"] = rec.get("simulation_script")
        rec["contract_analysis"] = analyze_token_contract(rec.get("idl"), rec.get("source_snapshot"))
        # Surface names are not an architecture proof. A generic executable
        # program may expose fees, authorities, or oracle pricing without
        # being a token contract. Keep the inventory and require an explicit
        # label/independent identity before assigning token_contract.
        rs = extract_risk_surface(rec)
        rec["risk_surface"] = rs.__dict__
        rec["dependency_graph"] = build_dependency_graph(rec)
        rec["risk_correlation"] = rs.risk_correlation
        rec["temporal_anomalies"] = rs.temporal_anomalies
        rec["state_freshness"] = rs.state_freshness
        # Recompute after enrichment/risk extraction so explicit pool, mint,
        # oracle and vault accounts discovered later are propagated to recon.
        rec["fork_accounts"] = _known_fork_accounts(rec, rec)
        rec["fork_accounts_reason"] = _fork_accounts_reason(rec, rec["fork_accounts"])
        records.append(rec)
    final = apply_queue(records, cfg)
    priority_order = {"P1": 0, "P2": 1, "P3": 2}
    final.sort(key=lambda record: priority_order.get(record.scheduler_priority, 3))
    _write_manual_todo([record.to_dict() for record in final], quiet=getattr(args, "json", False))
    _write_github_manual_todo(final, quiet=getattr(args, "json", False))
    out = args.out or "recon.jsonl"
    n = _persist_records(env, "recon", out, final)
    if getattr(args, "json", False):
        print(json.dumps({"records": [_override_entity_status(item.to_dict()) for item in final], "total": n}, ensure_ascii=False, sort_keys=True, default=str))
    else:
        print(f"[recon] {n} registros -> {out}")
        _write_summary(final)


def _write_github_manual_todo(records: list[Any], path: str = "github_manual.todo.jsonl", quiet: bool = False) -> None:
    pending = []
    for record in records:
        value = record.to_dict() if hasattr(record, "to_dict") else record
        if value.get("discovery_source_mode") != "rpc" or value.get("repo_url"):
            continue
        if value.get("resolution") != "resolved":
            pending.append({"id": value.get("id"), "protocol": value.get("protocol"),
                            "programs": [], "mints": [], "repo_url": None})
    if pending:
        write_jsonl(path, pending)
        print(f"[enrichment] {len(pending)} candidates sem repo URL (não verified/Sem PDA) — "
              "run GitHub batch manually; veja github_manual.todo.jsonl")


def _verification_slug(value: Any) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", str(value or "").strip().lower()).strip("_")


def _looks_like_synthetic_script(path: Path) -> bool:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "data_source" in text and "synthetic_fixture" in text and "reference_only" in text


def _select_verification_fallback(case: dict[str, Any]) -> dict[str, Any]:
    """Select B (research), A (operator), or C (safe template) deterministically."""
    selected = dict(case)
    protocol = _verification_slug(case.get("protocol") or case.get("protocol_id"))
    architecture = _verification_slug(case.get("architecture"))
    if not protocol or not architecture:
        selected["_fallback_used"] = "C"
        return selected
    stem = f"{protocol}_{architecture}"
    root = Path.cwd()
    research_path = root / "research" / f"{stem}.json"
    research_status = None
    generated_script = root / "scripts" / f"{stem}.py"
    if research_path.is_file():
        try:
            research = json.loads(research_path.read_text(encoding="utf-8"))
            research_status = research.get("status") if isinstance(research, dict) else None
            candidate = research.get("generated_script") if isinstance(research, dict) else None
            if isinstance(candidate, str) and candidate:
                generated_script = Path(candidate)
                if not generated_script.is_absolute():
                    generated_script = root / generated_script
        except (OSError, ValueError):
            research_status = "invalid"
    if research_status == "complete" and generated_script.is_file():
        selected.update({"simulation_script": str(generated_script),
                         "data_source": "operator_script", "reference_only": False,
                         "_fallback_used": "B", "_fallback_reason": "operator_research_complete"})
        return selected

    operator_script = case.get("simulation_script")
    if not isinstance(operator_script, str) or not Path(operator_script).is_file():
        operator_script = root / "scripts" / f"{stem}.py"
    operator_path = Path(operator_script) if isinstance(operator_script, (str, Path)) else None
    explicit_operator = case.get("data_source") == "operator_script"
    if (explicit_operator and operator_path and operator_path.is_file() and
            not _looks_like_synthetic_script(operator_path)):
        selected.update({"simulation_script": str(operator_script),
                         "data_source": "operator_script", "reference_only": False,
                         "_fallback_used": "A",
                         "_fallback_reason": (
                             "research_insufficient_fallback_operator_script"
                             if research_status == "insufficient" else "operator_script_observed")})
        return selected

    selected["_fallback_used"] = "C"
    selected["_fallback_reason"] = "real_protocol_sequence_required"
    return selected


def _ai_request_enabled(env: dict[str, str]) -> tuple[bool, str | None]:
    """Resolve the operator AI switch before any provider call."""
    if str(env.get("IA", "true")).strip().lower() in {"0", "false", "no", "off"}:
        return False, "ai_disabled_by_config"
    key_names = ("GEMINI_API_KEY", "GROQ_API_KEY", "OPENROUTER_API_KEY",
                 "MISTRAL_API_KEY", "SAMBANOVA_API_KEY", "GITHUB_MODELS_API_KEY")
    if not any(str(env.get(name) or "").strip() and
               not str(env.get(name)).strip().startswith(("<", "sk-or-v1-<"))
               for name in key_names):
        return False, "ai_disabled_no_key"
    return True, None


def _ai_provider_failed(result: dict[str, Any]) -> bool:
    return str(result.get("error") or "") in {
        "openrouter_api_key_missing", "openrouter_request_failed",
        "openrouter_http_error", "openrouter_provider_error",
        "provider_http_error", "provider_request_failed", "ai_provider_exhausted",
    }


def _ai_all_providers_failed(result: dict[str, Any]) -> bool:
    """Treat an exhausted provider cascade as disabled, while preserving it."""
    return (str(result.get("status") or "") in {"invalid", "unavailable"} and
            bool(result.get("provider_attempts")) and
            not bool(result.get("hypotheses")))


def _disabled_ai_result(reason: str, *, hypotheses: bool = False) -> dict[str, Any]:
    if hypotheses:
        return {"status": "disabled", "enabled": False, "error": reason,
                "reason": reason, "hypotheses": []}
    return {"status": "disabled", "enabled": False, "error": reason,
            "reason": reason, "count": 0}


def _deterministic_fork_enabled(env: dict[str, Any]) -> bool:
    return str(env.get("DETERMINISTIC_FORK_ENABLED", "false")).strip().lower() in {
        "1", "true", "yes", "on"
    }


def _verify_case(case: dict, cfg: dict, env: dict, dry_run: bool):
    sanitized_case, invalid_program_id = _sanitize_invalid_program_ids(case)
    sanitized_case = _select_verification_fallback(sanitized_case)
    rec = _normalize_case(sanitized_case)
    non_program_reason = _non_program_reason(rec)
    if non_program_reason:
        _apply_non_program_gate(rec, non_program_reason)
    if not rec.get("idl_resolution_status"):
        artifact_evidence = [item for item in (rec.get("search_evidence") or [])
                             if isinstance(item, dict) and item.get("source") == "protocol_idl"]
        statuses = [str(item.get("status")) for item in artifact_evidence]
        if statuses and all(status == "http_404" for status in statuses):
            rec["idl_resolution_status"] = "repo_unavailable"
            rec["artifact_blocking_reasons"] = ["repo_unavailable"]
        elif not rec.get("idl"):
            rec["idl_resolution_status"] = "idl_unavailable"
            rec["artifact_blocking_reasons"] = ["idl_unavailable"]
    if invalid_program_id:
        rec["resolution"] = "unresolved"
        rec["resolution_reason"] = "invalid_program_id"
        rec["search_evidence"] = [{"source": "program_id_validation",
                                    "status": "invalid_program_id"}]
    # Recon files may have been scored before manual enrichment. Re-score the
    # complete current record so stale failed gates cannot survive an override;
    # the scorer itself remains fail-closed and deterministic.
    rec.update(score_precision(rec, cfg))
    rec["evidence_sources"] = rec.get("evidence_sources") or [
        {"name": source.get("provider_id") or source.get("role"), "url": source.get("url", ""),
         "read_only": True, "role": source.get("role"), "env_var": source.get("env_var")}
        for source in configured_rpc_sources(env)
    ]
    if not isinstance(rec.get("idl_compatibility"), dict):
        bindings = [item.get("idl_compatibility") for item in (rec.get("programs") or [])
                    if isinstance(item, dict) and isinstance(item.get("idl_compatibility"), dict)]
        if bindings:
            rec["idl_compatibility"] = bindings[0]
    base_hypotheses = [] if non_program_reason else generate_hypotheses(rec)
    catalog_result = ({"enabled": False, "techniques": [], "scenarios": []}
                      if non_program_reason else build_architecture_catalog(rec))
    catalog_hs = catalog_hypotheses(catalog_result)
    rec["token_contract_catalog"] = catalog_result
    rec["_token_catalog_enabled"] = bool(catalog_result.get("enabled"))
    rec["_catalog_enabled"] = bool(catalog_result.get("enabled"))
    # Token-contract analysis starts from the versioned deterministic catalog;
    # legacy surface templates remain useful as supplemental hypotheses.
    # Catalog hypotheses remain complete and executable candidates, while the
    # structured risk-surface hypothesis stays primary for backwards-compatible
    # finding semantics and evidence scoring.
    hs = base_hypotheses + catalog_hs if rec["_token_catalog_enabled"] else base_hypotheses
    rec["autonomous_sequence_plan"] = build_sequence_plan(
        rec, hs, allow_unverified_binding=(str(rec.get("protocol") or "").lower() == "hylo")
    ).to_dict()
    if non_program_reason:
        rec["autonomous_sequence_plan"] = {
            "status": "insufficient", "reason": non_program_reason,
            "missing": ["executable_program"], "hypotheses": 0,
        }
    ev = analyze_static(rec, hs)
    ai_enabled, ai_reason = ((False, non_program_reason)
                             if non_program_reason else _ai_request_enabled(env))
    rec["ai_enabled"] = ai_enabled
    rec["_ai_enabled"] = ai_enabled
    rec["ai_disabled_reason"] = ai_reason
    # Dry-run is analysis-only, not AI-disabled.  Generate untrusted proposals
    # and hypotheses for the report, but never start a validator or execute a
    # transaction in this branch. Explicit IA=false/key absence skips calls.
    if ai_enabled:
        rec["ai_security_analysis"] = generate_security_hypotheses(
            idl=rec.get("idl") if isinstance(rec.get("idl"), dict) else {},
            contract_analysis=rec.get("contract_analysis") or {},
            risk_surface=rec.get("risk_surface") or {},
            source_snapshot=rec.get("source_snapshot") if isinstance(rec.get("source_snapshot"), dict) else {},
            env=env)
        if _ai_all_providers_failed(rec["ai_security_analysis"]):
            # Keep provider_attempts/finish_reason in the finding for
            # diagnosis, but stop the pipeline from pretending that an
            # unusable model response is a successful AI phase.
            ai_enabled, ai_reason = False, "all_providers_failed"
            rec["ai_enabled"] = False
            rec["_ai_enabled"] = False
            rec["ai_disabled_reason"] = ai_reason
            rec["ai_security_analysis"]["enabled"] = False
            rec["ai_security_analysis"]["error"] = "all_providers_failed"
            rec["ai_security_analysis"]["reason"] = "all_providers_failed"
        elif _ai_provider_failed(rec["ai_security_analysis"]):
            # Preserve the provider diagnostic and attempts. Replacing the
            # generated result here hid whether fallback providers were tried.
            ai_enabled, ai_reason = False, "ai_error"
            rec["ai_enabled"] = False
            rec["_ai_enabled"] = False
            rec["ai_disabled_reason"] = ai_reason
            rec["ai_security_analysis"]["enabled"] = False
            rec["ai_security_analysis"]["reason"] = ai_reason
    else:
        rec["ai_security_analysis"] = _disabled_ai_result(ai_reason or "ai_disabled", hypotheses=True)
    # Preserve every hypothesis in a materialisation inventory.  AI output is
    # untrusted: without exact IDL args and resolver-confirmed accounts it is
    # explicitly non-executable and cannot reach the signer.
    ai_hypotheses = rec.get("ai_security_analysis", {}).get("hypotheses") \
        if isinstance(rec.get("ai_security_analysis"), dict) else None
    llm_hypotheses = []
    if isinstance(ai_hypotheses, list):
        llm_hypotheses = [{**item, "source": "llm"} if isinstance(item, dict) else item
                          for item in ai_hypotheses]
    inventory_hypotheses = (catalog_hs + llm_hypotheses + base_hypotheses
                            if rec["_token_catalog_enabled"] else
                            (llm_hypotheses if llm_hypotheses else hs))
    account_bindings: dict[str, Any] = {}
    for source in (rec.get("accounts"), rec.get("fork_accounts")):
        if isinstance(source, dict):
            account_bindings.update(source)
    resolved_accounts = rec.get("resolved_accounts")
    rec["hypothesis_inventory"] = build_hypothesis_inventory(
        inventory_hypotheses,
        rec.get("idl") if isinstance(rec.get("idl"), dict) else {},
        account_bindings,
        resolved_accounts=resolved_accounts if isinstance(resolved_accounts, dict) else None,
        program_id=rec.get("program_id"),
    )
    deterministic_fork = (
        not ai_enabled and _deterministic_fork_enabled(env) and
        str(rec.get("protocol") or "").lower() == "hylo"
    )
    rec["_deterministic_fork_enabled"] = deterministic_fork
    if deterministic_fork:
        rec["p3_executables"] = executable_p3_from_inventory(rec["hypothesis_inventory"])
        rec["p3_executable"] = rec["p3_executables"][0] if rec["p3_executables"] else {}
        rec["deterministic_fork"] = {
            "enabled": True,
            "ready_count": len(rec["p3_executables"]),
            "source": "hypothesis_inventory",
        }
    if not ai_enabled:
        rec["ai_generation"] = _disabled_ai_result(ai_reason or "ai_disabled")
        if deterministic_fork:
            rec["ai_generation"].update({
                "source": "deterministic", "mode": "LOCAL_FORK_ONLY",
                "count": len(rec.get("p3_executables") or []),
            })
    # IDL compatibility and planner readiness are enrichment/provenance only.
    # Offensive execution is gated exclusively by the deployment and local
    # fork gates evaluated by the architecture catalog.
    rec["execution_blocking"] = []
    if dry_run and ai_enabled and str(rec.get("protocol") or "").lower() == "hylo":
        rec["autonomous_mode"] = "ANALYSIS_READY"
        raw_accounts: dict[str, str] = {}
        for source in (rec.get("accounts"), rec.get("hylo_accounts"), rec.get("fork_accounts")):
            if not isinstance(source, dict):
                continue
            for role, item in source.items():
                address = item.get("address") if isinstance(item, dict) else item
                if isinstance(address, str) and address:
                    raw_accounts[str(role)] = address
        generated = generate_executable_p3_batch(
            descriptive=rec.get("p3_research") if isinstance(rec.get("p3_research"), dict) else {},
            idl=rec.get("idl") if isinstance(rec.get("idl"), dict) else {},
            risk_surface=rec.get("risk_surface") or {},
            contract_analysis=rec.get("contract_analysis") or {},
            accounts=raw_accounts, env=env)
        if _ai_provider_failed(generated):
            ai_enabled, ai_reason = False, "ai_error"
            rec["ai_enabled"] = False
            rec["_ai_enabled"] = False
            rec["ai_disabled_reason"] = ai_reason
            rec["ai_security_analysis"] = _disabled_ai_result(ai_reason, hypotheses=True)
        rec["ai_generation"] = {
            "status": "disabled" if not ai_enabled else generated.get("status"),
            "enabled": ai_enabled, "source": generated.get("provider") or "ai_fallback",
            "mode": "ANALYSIS_READY", "error": (ai_reason if not ai_enabled else generated.get("error")),
            "count": len(generated.get("exploits") or []),
            **{key: generated[key] for key in ("provider", "provider_attempts",
                                               "finish_reason", "content_length")
               if key in generated},
        }
        rec["p3_executables"] = list(generated.get("exploits") or [])
        rec["p3_executable"] = rec["p3_executables"][0] if rec["p3_executables"] else {}
    elif dry_run and str(rec.get("protocol") or "").lower() == "hylo":
        rec["ai_generation"] = _disabled_ai_result(ai_reason or "ai_disabled")
        rec["p3_executables"] = []
        rec["p3_executable"] = {}
    if str(rec.get("protocol") or "").lower() == "hylo" and not dry_run:
        fork_rpc = _fork_rpc_url(cfg, env)
        rec = attach_hylo_runtime(rec, env, fork_rpc)
        rec["hylo_runtime_preflight"] = runtime_preflight(rec, env, fork_rpc)
        rec["autonomous_mode"] = ("EXECUTION_READY" if not rec["hylo_runtime_preflight"]
                                  else "ANALYSIS_READY")
        rec["_analysis_only"] = bool(rec["hylo_runtime_preflight"])
    sim = run_simulation(rec, cfg, env, dry_run=dry_run)
    # run_simulation intentionally returns immediately for dry-run. Preserve
    # analysis artifacts in the finding instead of silently serializing None.
    if dry_run:
        sim.ai_generation = dict(rec.get("ai_generation") or {})
        sim.ai_security_analysis = dict(rec.get("ai_security_analysis") or {})
        sim.p3_executable = dict(rec.get("p3_executable") or {})
        sim.p3_executables = list(rec.get("p3_executables") or [])
        sim.autonomous_mode = str(rec.get("autonomous_mode") or "ANALYSIS_READY")
        sim.autonomous_sequence_plan = dict(rec.get("autonomous_sequence_plan") or {})
        sim.ai_enabled = bool(rec.get("ai_enabled", True))
        sim.ai_disabled_reason = rec.get("ai_disabled_reason")
        if not sim.ai_enabled:
            sim.verification_level = "synthetic_simulation"
            sim.verification_level_reason = "real_protocol_sequence_required"
    # The planner is computed before provider execution. Preserve it even
    # when AI or fork execution fails, otherwise the final finding reports
    # Planner=N/A and hides a real planning decision.
    sim.autonomous_sequence_plan = dict(rec.get("autonomous_sequence_plan") or {})
    sim.ai_enabled = bool(rec.get("ai_enabled", True))
    sim.ai_disabled_reason = rec.get("ai_disabled_reason")
    sim.fallback_used = rec.get("_fallback_used")
    if (sim.fallback_used == "B" and not dry_run and
            sim.error in {"real_protocol_sequence_required",
                          "real_protocol_sequence_execution_failed",
                          "real_protocol_sequence_invalid_result"}):
        # Complete research is not itself an executable protocol sequence.
        # A generated runner that still fails closed belongs to C until the
        # operator implements and proves the real sequence.
        sim.fallback_used = "C"
        rec["_fallback_used"] = "C"
        rec["_fallback_reason"] = "real_protocol_sequence_required"
    if rec.get("_catalog_enabled") and not dry_run:
        sim.verification_level = "bytecode_only"
        sim.verification_level_reason = (
            "catalog_handlers_not_executable" if not any(
                item.get("status") == "confirmed" for item in (sim.exploit_results or [])
                if isinstance(item, dict)) else "catalog_execution_results")
    elif (sim.fallback_used == "C" and not dry_run and
          getattr(sim, "exploit_results", None)):
        sim.verification_level = "synthetic_simulation"
        sim.verification_level_reason = "real_protocol_sequence_required"
    elif sim.fallback_used == "C" and not dry_run:
        sim.verification_level = "recon_only"
        sim.verification_level_reason = "no_scenarios_executed"
    elif sim.fallback_used == "A" and sim.verification_level != "real_verification":
        sim.verification_level_reason = rec.get("_fallback_reason") or "operator_script_not_verified"
    elif sim.fallback_used == "B" and sim.verification_level != "real_verification":
        sim.verification_level_reason = rec.get("_fallback_reason") or "operator_research_complete"
    # Verifiability must include the result of this actual local execution;
    # an earlier recon-time score cannot be reused for that gate.
    rec["simulation"] = dict(sim.__dict__)
    rec.update(score_precision(rec, cfg))
    caps = check_caps(rec, sim)
    finding = finalize_finding(rec, hs, ev, sim, caps, cfg)
    finding.verification = verify_finding(rec, finding.evidence, env)
    finding.evidence_intelligence = rec.get("evidence_intelligence", {})
    finding.incident_providers = rec.get("incident_providers", [])
    finding.onchain_observation = rec.get("onchain_observation", {})
    finding.unverified_mentions = rec.get("unverified_mentions", [])
    return rec, finding


def cmd_verify(args, cfg, env):
    json_mode = getattr(args, "json", False)
    if args.from_recon:
        candidates = load_jsonl(args.from_recon)
        candidates = _apply_manual_overrides(candidates, getattr(args, "manual_overrides", "manual_overrides.jsonl"), quiet=json_mode)
        candidates = _dedupe_candidates(candidates)
        _write_manual_todo(candidates, quiet=json_mode)
        priority_order = {"P1": 0, "P2": 1, "P3": 2}
        selected = [candidate for candidate in candidates if candidate.get("queue") == "verify"]
        selected.sort(key=lambda candidate: priority_order.get(candidate.get("scheduler_priority", "P3"), 3))
        selected = _limit_candidates(selected, getattr(args, "max_candidate", 0), quiet=json_mode)
        used_targets = set()
        findings = []
        for candidate_index, candidate in enumerate(selected):
            rec, finding = _verify_case(
                candidate, cfg, env,
                dry_run=not getattr(args, "no_dry_run", False),
            )
            target = str(rec.get("id") or "unknown")
            if target == "unknown":
                protocol_slug = _clean_protocol(rec.get("protocol"))
                target = protocol_slug or "target"
            if target in used_targets:
                hash_input = {"index": candidate_index, "candidate": candidate}
                target = f"{target}_{hashlib.sha256(json.dumps(hash_input, sort_keys=True, default=str).encode()).hexdigest()[:10]}"
            used_targets.add(target)
            safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", target).strip("._") or "target"
            out = args.out if getattr(args, "out", None) and len(selected) == 1 \
                else f"findings_{safe_id}.jsonl"
            n = _persist_records(env, "findings", out, [finding])
            finding_json = _finding_json(finding)
            findings.append(finding_json)
            if not json_mode:
                print(terminal_scan_report(finding_json, out))
        if json_mode:
            print(json.dumps({"findings": findings, "total": len(findings)}, ensure_ascii=False, sort_keys=True, default=str))
        else:
            mode = "dry-run" if not getattr(args, "no_dry_run", False) else "local fork"
            print(f"[verify] {len(selected)} candidatos da fila verify processados em {mode}")
        if not selected and not json_mode:
            unresolved = sum(1 for candidate in candidates if candidate.get("resolution") == "unresolved")
            if unresolved:
                print(f"[verify] next: enrichment required ({unresolved} unresolved)")
        return
    path = args.case or "cases/hylo.json"
    with open(path, "r", encoding="utf-8") as f:
        case = json.load(f)
    run_env = dict(env)
    if getattr(args, "surfpool", False):
        run_env["SURFPOOL_ENABLED"] = "1"
    rec, finding = _verify_case(case, cfg, run_env, dry_run=args.dry_run)

    out = args.out or f"findings_{rec.get('id','target')}.jsonl"
    n = _persist_records(env, "findings", out, [finding])
    if json_mode:
        print(json.dumps(_finding_json(finding), ensure_ascii=False, sort_keys=True, default=str))
    else:
        finding_json = _finding_json(finding)
        print(terminal_scan_progress(finding_json))
        print(terminal_scan_report(finding_json, out))


def cmd_autonomous(args, cfg, env):
    """Inject the minimal frontend/CLI target into the complete existing flow."""
    program_id = _validate_solana_address(args.program_id, "program-id")
    if getattr(args, "verify_library_name", None):
        env = {**env, "SOLANA_VERIFY_LIBRARY_NAME": str(args.verify_library_name).strip()}
    if getattr(args, "verify_manifest_path", None):
        env = {**env, "SOLANA_VERIFY_MANIFEST_PATH": str(args.verify_manifest_path).strip()}
    architecture = str(args.architecture).strip()
    case = {"id": program_id, "kind": "program", "source": "cli:autonomous",
            "program_ids": [program_id], "programs": [{"program_id": program_id}],
            "architecture": architecture, "repo_url": args.repo_url,
            "protocol": args.protocol, "idl_url": args.source_url,
            "risk_surface": json.loads(args.risk_surface) if args.risk_surface else None,
            "resolution": "unresolved"}
    if args.case:
        with open(args.case, "r", encoding="utf-8") as handle:
            supplied = json.load(handle)
        if not isinstance(supplied, dict):
            raise ValueError("case must be a JSON object")
        case = {**supplied, **{key: value for key, value in case.items()
                              if value is not None and value != {}}}
    if not getattr(args, "json", False):
        print(f"Starting DeFi Surface Mapper for {program_id} on Solana", flush=True)
    # Keep all existing enrichment, IDL loading, planning, state resolution and
    # fail-closed verification gates. The command is only an input adapter.
    # Nested commands have standalone JSON output. Autonomous must emit one
    # target-scoped document, never a batch/report from the working directory.
    import contextlib
    import io

    with tempfile.TemporaryDirectory(prefix="defi-recon-autonomous-") as directory:
        root = Path(directory)
        input_path, recon_path, finding_path = root / "input.jsonl", root / "recon.jsonl", root / "findings.jsonl"
        input_path.write_text(json.dumps(case, ensure_ascii=False) + "\n", encoding="utf-8")
        overrides = root / "overrides.jsonl"
        overrides.write_text(json.dumps({"id": program_id, "program_ids": [program_id],
                                         "architecture": architecture, "protocol": args.protocol,
                                         "repo_url": args.repo_url}, ensure_ascii=False) + "\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_recon(argparse.Namespace(input=[str(input_path)], max_candidate=0,
                                         manual_overrides=str(overrides), out=str(recon_path), json=True), cfg, env)
            cmd_verify(argparse.Namespace(from_recon=str(recon_path), case=None, max_candidate=0,
                                          manual_overrides=str(overrides), out=str(finding_path),
                                          dry_run=args.dry_run, no_dry_run=(not args.dry_run),
                                          surfpool=args.surfpool, json=True), cfg, env)
        findings = load_jsonl(str(finding_path))
    # Defensive target isolation: stale batch artifacts must never be returned
    # as the result of this invocation.
    findings = [finding for finding in findings
                if finding.get("protocol_id") == program_id
                or program_id in (finding.get("program_ids") or [])
                or finding.get("id") == program_id]
    persisted_path = f"findings_{program_id}.jsonl"
    if findings:
        _persist_records(env, "findings", persisted_path, findings)
    output = {"input": case, "findings": findings, "fallback_policy": "B -> A -> C"}
    if getattr(args, "json", False):
        print(json.dumps(output, ensure_ascii=False, sort_keys=True, indent=None))
        return
    if findings:
        _print_animated_progress(
            findings[0], env,
            step_delay_ms=getattr(args, "step_delay_ms", 1000),
            no_animation=getattr(args, "no_animation", False),
        )
        print(_terminal_safe_text(terminal_scan_report(findings[0], persisted_path)), flush=True)
    else:
        print(f"Scan complete. No finding persisted for {program_id}.")


def cmd_storage_import(args, env):
    records = load_jsonl(args.source)
    collection = "findings" if any(
        isinstance(record, dict) and "protocol_id" in record and "hypothesis" in record
        for record in records
    ) else "recon"
    storage = get_storage(args.backend, env)
    count = storage.write(collection, records)
    print(f"[storage] {count} registros importados -> {args.backend}:{collection}")


def cmd_metrics(args):
    metrics = calculate_metrics_from_paths(args.recon, args.findings)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(metrics, handle, ensure_ascii=False, indent=2)
    print(json.dumps(metrics, ensure_ascii=False, sort_keys=True))


def cmd_rpc_health(args, env):
    result = provider_health(env, args.program_id)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return
    print("RPC Health")
    for source in result.get("sources", []):
        print(f"Provider: {source.get('provider_id')} role={source.get('role')} endpoint={source.get('endpoint')}")
    for check in result.get("checks", []):
        diagnostics = check.get("diagnostics") or [{}]
        diagnostic = diagnostics[-1]
        print(f"{check.get('provider_id')} {check.get('operation')}: "
              f"{'OK' if check.get('ok') else 'FAILED'} "
              f"category={diagnostic.get('error_class') or diagnostic.get('error_category', 'none')} "
              f"http={diagnostic.get('http_status', 'N/A')} latency_ms={diagnostic.get('elapsed_ms', 'N/A')}")
    print(f"Slot comparison: {result.get('slot_comparison')}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="defi-recon")
    ap.add_argument("--config", default="config.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover"); d.add_argument("--mode", choices=("all", "incident", "new-mints"), default="all"); d.add_argument("--source", choices=("rpc", "github", "all"), default=None); d.add_argument("--out"); d.add_argument("--json", action="store_true")
    r = sub.add_parser("recon"); r.add_argument("--input", action="append"); r.add_argument("--max-candidate", type=int, default=0); r.add_argument("--manual-overrides", default="manual_overrides.jsonl"); r.add_argument("--out"); r.add_argument("--json", action="store_true")
    v = sub.add_parser("verify"); v.add_argument("--case"); v.add_argument("--from-recon", dest="from_recon"); v.add_argument("--max-candidate", type=int, default=0); v.add_argument("--manual-overrides", default="manual_overrides.jsonl"); v.add_argument("--out"); v.add_argument("--dry-run", action="store_true"); v.add_argument("--no-dry-run", action="store_true", dest="no_dry_run"); v.add_argument("--surfpool", action="store_true"); v.add_argument("--json", action="store_true")
    au = sub.add_parser("autonomous", help="inject a minimal target into the complete recon/verify flow")
    au.add_argument("--program-id", required=True)
    au.add_argument("--architecture", choices=("token", "token_contract", "stablecoin", "meme", "amm", "lending_cdp", "stake_pool", "bridge", "launchpad"), required=True)
    au.add_argument("--repo-url", required=True)
    au.add_argument("--protocol")
    au.add_argument("--source-url")
    au.add_argument("--risk-surface")
    au.add_argument("--case")
    au.add_argument("--dry-run", action="store_true")
    au.add_argument("--no-dry-run", action="store_true")
    au.add_argument("--surfpool", action="store_true")
    au.add_argument("--json", action="store_true")
    au.add_argument("--step-delay-ms", type=int, default=1000,
                    help="delay between terminal milestones when stdout is a TTY")
    au.add_argument("--no-animation", action="store_true",
                    help="disable terminal animation and delays")
    au.add_argument("--verify-library-name",
                    help="target library for this repository; never inferred from architecture")
    au.add_argument("--verify-manifest-path",
                    help="Cargo manifest path for this execution")
    o = sub.add_parser("override")
    osub = o.add_subparsers(dest="override_cmd", required=True)
    oa = osub.add_parser("add")
    oa.add_argument("--protocol")
    oa.add_argument("--program-id", action="append", default=[])
    oa.add_argument("--mint", action="append", default=[])
    oa.add_argument("--pool")
    oa.add_argument("--architecture", choices=("token", "token_contract", "stablecoin", "meme", "amm", "lending_cdp", "stake_pool", "bridge", "launchpad"))
    oa.add_argument("--repo")
    oa.add_argument("--risk-surface")
    oa.add_argument("--out", default="manual_overrides.jsonl")
    oa.add_argument("--id")
    oa.add_argument("--json", action="store_true")
    orp = osub.add_parser("research")
    rsub = orp.add_subparsers(dest="research_cmd", required=True)
    ora = rsub.add_parser("add")
    ora.add_argument("--protocol", required=True)
    ora.add_argument("--architecture", choices=("token", "token_contract", "stablecoin", "meme", "amm", "lending_cdp", "stake_pool", "bridge", "launchpad"), required=True)
    ora.add_argument("--idl")
    ora.add_argument("--source")
    ora.add_argument("--invariant")
    ora.add_argument("--exploit")
    ora.add_argument("--research-out")
    ora.add_argument("--script-out")
    ora.add_argument("--json", action="store_true")
    ol = osub.add_parser("list"); ol.add_argument("--out", default="manual_overrides.jsonl"); ol.add_argument("--json", action="store_true")
    od = osub.add_parser("remove"); od.add_argument("id"); od.add_argument("--out", default="manual_overrides.jsonl"); od.add_argument("--json", action="store_true")
    st = sub.add_parser("storage")
    sts = st.add_subparsers(dest="storage_cmd", required=True)
    imp = sts.add_parser("import")
    imp.add_argument("--from", dest="source", required=True)
    imp.add_argument("--to", dest="backend", choices=("jsonl", "sqlite", "postgres"), required=True)
    m = sub.add_parser("metrics")
    m.add_argument("--recon", required=True)
    m.add_argument("--findings", nargs="+", required=True)
    m.add_argument("--out")
    rh = sub.add_parser("rpc-health", help="run identical read-only health checks against configured Solana RPCs")
    rh.add_argument("--program-id")
    rh.add_argument("--json", action="store_true")
    web = sub.add_parser("serve", help="serve the local frontend over the existing CLI runtime")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8787)

    args = ap.parse_args(argv)
    cfg = load_config(args.config) if os.path.exists(args.config) else {}
    env = load_env()

    if args.cmd == "discover":
        cmd_discover(args, cfg, env)
    elif args.cmd == "recon":
        cmd_recon(args, cfg, env)
    elif args.cmd == "verify":
        cmd_verify(args, cfg, env)
    elif args.cmd == "autonomous":
        try:
            cmd_autonomous(args, cfg, env)
        except (ValueError, json.JSONDecodeError) as exc:
            ap.error(str(exc))
    elif args.cmd == "override":
        try:
            cmd_override(args, cfg, env)
        except ValueError as exc:
            ap.error(str(exc))
    elif args.cmd == "storage" and args.storage_cmd == "import":
        cmd_storage_import(args, env)
    elif args.cmd == "metrics":
        cmd_metrics(args)
    elif args.cmd == "rpc-health":
        cmd_rpc_health(args, env)
    elif args.cmd == "serve":
        from .frontend import serve
        serve(args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
