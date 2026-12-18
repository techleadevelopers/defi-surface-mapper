"""Fork Simulation — run the hypothesis against a local test validator.

Never sends a mainnet transaction. Requires the `solana-test-validator`
binary and the case file's `fork_accounts` list.
"""
from __future__ import annotations

import os
import json
import hashlib
import math
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..models import SimulationResult
from .simulation_templates import template_for_architecture


DEFAULT_SCRIPT_TIMEOUT_S = 60.0
DEFAULT_SCRIPT_MEMORY_MB = 512
_SECRET_ENV_NAMES = {
    "SOLSCAN_API_KEY", "HELIUS_API_KEY", "GITHUB_TOKEN", "DUNE_API_KEY",
    "BITQUERY_API_KEY", "DATABASE_URL",
}
_SAFE_ENV_NAMES = {
    "COMSPEC", "LANG", "LC_ALL", "PATHEXT", "PATH", "SYSTEMROOT",
    "TEMP", "TMP", "WINDIR", "PYTHONHOME", "PYTHONPATH", "PYTHONUNBUFFERED",
}


def _strict_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _script_metadata(script: str | None) -> tuple[str | None, str | None]:
    if not script:
        return None, None
    try:
        content = Path(script).read_bytes()
    except OSError:
        return None, None
    digest = hashlib.sha256(content).hexdigest()
    match = re.search(rb"(?:SIMULATION_SCRIPT_VERSION|__version__)\s*=\s*['\"]([^'\"]+)['\"]", content)
    return digest, match.group(1).decode("utf-8", "replace") if match else "unknown"


def _data_source_for_case(case: dict[str, Any], script: str | None) -> str:
    """Classify provenance without treating a local script as real-chain data."""
    explicit = case.get("data_source")
    if explicit in {"synthetic_fixture", "operator_script", "real"}:
        return explicit
    if script:
        script_path = Path(script).resolve()
        repo_scripts = Path(__file__).resolve().parents[2] / "scripts"
        template_root = Path(__file__).resolve().parent / "simulation_templates"
        if _path_is_within(script_path, repo_scripts) or _path_is_within(script_path, template_root):
            return "synthetic_fixture"
    if case.get("simulation_script"):
        return "operator_script"
    return "operator_script"


def _script_timeout(cfg: dict, env: dict) -> float:
    raw = env.get("FORK_SCRIPT_TIMEOUT_S") or cfg.get("phase2", {}).get("fork", {}).get("script_timeout_s")
    try:
        value = float(raw) if raw not in (None, "") else DEFAULT_SCRIPT_TIMEOUT_S
    except (TypeError, ValueError):
        return DEFAULT_SCRIPT_TIMEOUT_S
    return value if math.isfinite(value) and value > 0 else DEFAULT_SCRIPT_TIMEOUT_S


def _script_memory_mb(cfg: dict, env: dict) -> int:
    raw = env.get("FORK_SCRIPT_MEMORY_MB") or cfg.get("phase2", {}).get("fork", {}).get("script_memory_mb")
    try:
        value = int(raw) if raw not in (None, "") else DEFAULT_SCRIPT_MEMORY_MB
    except (TypeError, ValueError):
        return DEFAULT_SCRIPT_MEMORY_MB
    return value if value > 0 else DEFAULT_SCRIPT_MEMORY_MB


def _sanitized_child_env(accounts: list[str], result_path: str, case: dict[str, Any]) -> dict[str, str]:
    child_env = {
        key: value for key, value in os.environ.items()
        if key in _SAFE_ENV_NAMES and key not in _SECRET_ENV_NAMES
    }
    child_env.update({
        "DEFI_RECON_FORK_ACCOUNTS": json.dumps(accounts, sort_keys=True),
        "DEFI_RECON_SIMULATION_RESULT_PATH": result_path,
        "DEFI_RECON_PROTOCOL": str(case.get("protocol") or case.get("protocol_id") or ""),
        "DEFI_RECON_ARCHITECTURE": str(case.get("architecture") or ""),
    })
    return child_env


def _resource_preexec(timeout_s: float, memory_mb: int):
    if os.name == "nt":
        return None
    try:
        import resource
    except ImportError:
        return None

    def apply_limits() -> None:
        cpu_seconds = max(1, int(math.ceil(timeout_s)))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
        address_space = memory_mb * 1024 * 1024
        if hasattr(resource, "RLIMIT_AS"):
            resource.setrlimit(resource.RLIMIT_AS, (address_space, address_space))

    return apply_limits


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_result_path(raw_path: Any, script: str | None, case: dict[str, Any]) -> tuple[Path | None, str | None]:
    if not isinstance(raw_path, (str, os.PathLike)) or not str(raw_path).strip():
        return None, "simulation_result_path_invalid"
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        return None, "simulation_result_path_traversal"
    roots = []
    configured_root = case.get("simulation_result_dir")
    if configured_root:
        roots.append(Path(str(configured_root)).resolve())
    else:
        roots.append(Path.cwd().resolve())
        if script:
            roots.append(Path(script).resolve().parent)
    lexical = candidate if candidate.is_absolute() else Path.cwd() / candidate
    for parent in [lexical, *lexical.parents]:
        if parent.exists() and parent.is_symlink():
            return None, "simulation_result_path_symlink"
    resolved = lexical.resolve()
    if not any(_path_is_within(resolved, root) for root in roots):
        return None, "simulation_result_path_outside_allowed_dir"
    return resolved, None


def _valid_number(value: Any) -> bool:
    return value is None or (isinstance(value, (int, float)) and not isinstance(value, bool)
                             and math.isfinite(float(value)))


def _validate_result_schema(value: Any) -> tuple[bool, str | None]:
    if not isinstance(value, dict):
        return False, "simulation_result_not_object"
    if "reference_only" in value and not isinstance(value["reference_only"], bool):
        return False, "simulation_result_schema_invalid"
    if not isinstance(value.get("status"), str) or value["status"] not in {"verified", "inconclusive"}:
        return False, "simulation_result_schema_invalid"
    for key in ("reproduction", "invariant_violated"):
        if not isinstance(value.get(key), bool):
            return False, "simulation_result_schema_invalid"
    for key in ("pnl_usd", "fees_costs_usd", "net_usd"):
        if key in value and not _valid_number(value[key]):
            return False, "simulation_result_schema_invalid"
    if "artificial_conditions" in value and value["artificial_conditions"] is not None \
            and not isinstance(value["artificial_conditions"], bool):
        return False, "simulation_result_schema_invalid"
    for key in ("declared", "observed", "economic", "independent_validation"):
        if key in value and not isinstance(value[key], dict):
            return False, "simulation_result_schema_invalid"
    if "evidence" in value and not isinstance(value["evidence"], (list, dict)):
        return False, "simulation_result_schema_invalid"
    if "data_source" in value and value["data_source"] not in {
            "synthetic_fixture", "operator_script", "real"}:
        return False, "simulation_result_schema_invalid"
    return True, None


def _enabled(value: Any) -> bool:
    return isinstance(value, bool) and value or str(value or "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def validator_available(cfg: dict, env: dict) -> bool:
    surfpool = env.get("SURFPOOL_BIN") if _enabled(env.get("SURFPOOL_ENABLED")) else ""
    validator = env.get("SOLANA_TEST_VALIDATOR_BIN") or cfg.get("phase2", {}).get("fork", {}).get("bin") or "solana-test-validator"
    return bool((surfpool and shutil.which(surfpool)) or shutil.which(validator))


def build_clone_args(accounts: list[str]) -> list[str]:
    args = []
    for a in accounts:
        args += ["--clone", a]
    return args


def _script_component(value: Any) -> str:
    """Normalize a case label before using it in the reference-script name."""
    return re.sub(r"[^a-z0-9_-]+", "_", str(value or "").strip().lower()).strip("_")


def reference_script_for_case(case: dict[str, Any]) -> str | None:
    """Resolve an optional repository-local protocol/architecture reference script.

    Only normalized labels are used and the lookup is confined to the repository's
    ``scripts`` directory. An explicitly supplied operator script still has priority.
    """
    source = case.get("finding") if isinstance(case.get("finding"), dict) else {}
    protocol = _script_component(case.get("protocol") or case.get("protocol_id") or source.get("protocol"))
    architecture = _script_component(case.get("architecture") or source.get("architecture"))
    if not protocol or not architecture:
        return None
    repo_scripts = Path(__file__).resolve().parents[2] / "scripts"
    candidate = repo_scripts / f"{protocol}_{architecture}.py"
    return str(candidate) if candidate.is_file() else None


def simulation_script_for_case(case: dict[str, Any]) -> str | None:
    """Return explicit operator script, protocol reference, or safe architecture template."""
    script = case.get("simulation_script")
    if script:
        return str(script)
    reference = reference_script_for_case(case)
    if reference:
        return reference
    architecture = case.get("architecture")
    if not architecture and isinstance(case.get("finding"), dict):
        architecture = case["finding"].get("architecture")
    return template_for_architecture(str(architecture or ""))


def _case_program_ids(case: dict[str, Any]) -> list[str]:
    values = [item for item in (case.get("program_ids") or [])
              if isinstance(item, str) and item]
    for item in case.get("programs", []) or []:
        if isinstance(item, dict):
            value = item.get("program_id") or item.get("id")
            if isinstance(value, str) and value:
                values.append(value)
    return list(dict.fromkeys(values))


def _stop_validator(proc: Any) -> None:
    try:
        terminate = getattr(proc, "terminate", None)
        if terminate:
            terminate()
            wait = getattr(proc, "wait", None)
            if wait:
                wait(timeout=10)
        elif getattr(proc, "kill", None):
            proc.kill()
    except (AttributeError, OSError, subprocess.TimeoutExpired):
        try:
            proc.kill()
        except (AttributeError, OSError):
            pass


def run_simulation(case: dict[str, Any], cfg: dict, env: dict, dry_run: bool) -> SimulationResult:
    if dry_run:
        return SimulationResult(fork="dry_run", status="dry_run")
    if case.get("data_source") == "real":
        return SimulationResult(fork="inconclusive", status="inconclusive",
                                error="real_data_source_not_allowed_in_local_fork",
                                data_source="real")

    accounts = list(dict.fromkeys(
        [item for item in (case.get("fork_accounts") or []) if isinstance(item, str) and item] +
        _case_program_ids(case)))
    script = simulation_script_for_case(case)
    script_sha256, script_version = _script_metadata(script)
    data_source = _data_source_for_case(case, script)
    raw_result_path = case.get("simulation_result_path") or "simulation_result.json"
    result_path_obj, path_error = _validate_result_path(raw_result_path, script, case)
    result_path = str(result_path_obj or raw_result_path)
    timeout_s = _script_timeout(cfg, env)
    memory_mb = _script_memory_mb(cfg, env)
    surfpool = env.get("SURFPOOL_BIN") if _enabled(env.get("SURFPOOL_ENABLED")) else ""
    validator_fallback = env.get("SOLANA_TEST_VALIDATOR_BIN") or "solana-test-validator"
    use_surfpool = bool(surfpool and shutil.which(surfpool))
    validator_bin = surfpool if use_surfpool else validator_fallback
    fork_name = "surfpool" if use_surfpool else "local"
    fork_url = (env.get("FORK_URL") or cfg.get("phase2", {}).get("fork", {}).get("url")
                or "mainnet-beta")
    cmd = [validator_bin, "--reset", "--url", str(fork_url)] + build_clone_args(accounts)
    metadata = {
        "simulation_script": str(script) if script else None,
        "simulation_script_sha256": script_sha256,
        "simulation_script_version": script_version,
        "script_hash": script_sha256,
        "script_version": script_version,
        "command": ([sys.executable, str(script)] if script and str(script).lower().endswith(".py")
                     else [str(script)] if script else []),
        "result_path": result_path,
        "data_source": data_source,
    }
    if path_error:
        return SimulationResult(fork=fork_name, status="inconclusive", error=path_error,
                                cloned_accounts=accounts, validator_command=cmd, **metadata)
    if not accounts and not script:
        return SimulationResult(fork=fork_name, status="inconclusive",
                                 error="fork_accounts_missing",
                                 cloned_accounts=[], validator_command=cmd, **metadata)
    if not script:
        return SimulationResult(fork=fork_name, status="inconclusive",
                                error="operator_sequence_required", cloned_accounts=accounts,
                                validator_command=[], **metadata)
    if not validator_available(cfg, env):
        return SimulationResult(fork="unavailable", status="unavailable",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)
    if not accounts:
        return SimulationResult(fork=fork_name, status="inconclusive",
                                error="fork_accounts_missing", cloned_accounts=[],
                                validator_command=cmd, **metadata)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if getattr(proc, "returncode", None) not in (None, 0):
            return SimulationResult(fork="error", status="error", error="validator_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd, **metadata)
    except Exception:
        try:
            proc.kill()
        except (UnboundLocalError, AttributeError, OSError):
            pass
        return SimulationResult(fork="error", status="error", error="validator_failed_or_timeout",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)

    if not script or not os.path.exists(script):
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_missing",
                                 cloned_accounts=accounts, validator_command=cmd, **metadata)

    try:
        command = [sys.executable, script] if str(script).lower().endswith(".py") else [script]
        run_kwargs: dict[str, Any] = {
            "timeout": timeout_s,
            "check": False,
            "env": _sanitized_child_env(accounts, result_path, case),
            "cwd": str(Path(script).resolve().parent),
        }
        preexec = _resource_preexec(timeout_s, memory_mb)
        if preexec is not None:
            run_kwargs["preexec_fn"] = preexec
            run_kwargs["start_new_session"] = True
        script_result = subprocess.run(command, **run_kwargs)
        if getattr(script_result, "returncode", 0) != 0:
            _stop_validator(proc)
            return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd, **metadata)
    except subprocess.TimeoutExpired:
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_timeout",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)
    except Exception:
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_failed",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)

    sim = {}
    try:
        with open(result_path, "r", encoding="utf-8") as handle:
            sim = json.load(handle) or {}
    except (OSError, ValueError):
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_result_missing_or_invalid",
                                 cloned_accounts=accounts, validator_command=cmd, **metadata)
    valid_schema, schema_error = _validate_result_schema(sim)
    if not valid_schema:
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error=schema_error,
                                 cloned_accounts=accounts, validator_command=cmd, **metadata)
    status = str(sim.get("status") or "inconclusive")
    reproduction = _strict_bool(sim.get("reproduction", False))
    invariant_violated = _strict_bool(sim.get("invariant_violated", False))
    result_error = sim.get("error")
    declared = sim.get("declared") if isinstance(sim.get("declared"), dict) else {}
    # Top-level result fields are declarations from the script, never observed
    # facts.  Keep them in the declaration channel for auditability.
    declared = {
        **declared,
        "reproduction": reproduction,
        "invariant_violated": invariant_violated,
        "caps_bypassed": sim.get("caps_bypassed", declared.get("caps_bypassed")),
        "pnl_usd": sim.get("pnl_usd"),
        "fees_costs_usd": sim.get("fees_costs_usd"),
        "net_usd": sim.get("net_usd"),
    }
    observed = sim.get("observed") if isinstance(sim.get("observed"), dict) else {}
    evidence = (sim.get("evidence") if isinstance(sim.get("evidence"), list)
                else ([sim.get("evidence")] if isinstance(sim.get("evidence"), dict) else []))
    independent_validation = (sim.get("independent_validation")
                              if isinstance(sim.get("independent_validation"), dict) else {})
    contradictions = list(observed.get("contradictions") or []) if isinstance(observed, dict) else []
    for key in ("caps_bypassed", "reproduction", "invariant_violated"):
        if key in declared and key in observed and observed.get(key) != declared.get(key):
            contradictions.append({"field": key, "declared": declared.get(key),
                                   "observed": observed.get(key)})
    if contradictions:
        observed["contradictions"] = contradictions
    reference_only = bool(sim.get("reference_only", case.get("reference_only", False)))
    # A verified status is an assertion about an observed fork execution.  A
    # script's declared flags, synthetic fixtures, or empty proof channels do
    # not satisfy that assertion.
    if status == "verified":
        if data_source == "synthetic_fixture" or reference_only:
            status = "inconclusive"
            result_error = result_error or "synthetic_fixture_not_real_verification"
        elif not observed:
            status = "inconclusive"
            result_error = result_error or "observed_state_missing"
        elif not evidence:
            status = "inconclusive"
            result_error = result_error or "simulation_evidence_missing"
        elif contradictions:
            status = "inconclusive"
            result_error = result_error or "simulation_declared_observed_contradiction"
        elif not (reproduction and invariant_violated):
            status = "inconclusive"
            result_error = result_error or "simulation_result_incomplete"
    result = SimulationResult(
        fork=fork_name,
        status=status,
        donation_sol=sim.get("donation_sol"),
        rate_delta_pct=sim.get("rate_delta_pct"),
        flash_loan_size_sol=sim.get("flash_loan_size_sol"),
        pnl_usd=sim.get("pnl_usd"),
        net_usd=sim.get("net_usd"),
        pool_impact_pct=sim.get("pool_impact_pct"),
        fees_costs_usd=sim.get("fees_costs_usd"),
        reproduction=reproduction,
        invariant_violated=invariant_violated,
        artificial_conditions=sim.get("artificial_conditions"),
        caps_bypassed=sim.get("caps_bypassed", declared.get("caps_bypassed")),
        reference_only=reference_only,
        error=result_error,
        cloned_accounts=accounts,
        validator_command=cmd,
        **metadata,
        declared=declared,
        observed=observed,
        evidence=evidence,
        economic=sim.get("economic") if isinstance(sim.get("economic"), dict) else {
            "pnl_usd": sim.get("pnl_usd"),
            "fees_costs_usd": sim.get("fees_costs_usd"),
            "net_usd": sim.get("net_usd"),
        },
        independent_validation=independent_validation,
        economic_validation=sim.get("economic_validation") or {},
        declared_result=declared,
        observed_state=observed,
        simulation_evidence=evidence,
        economic_assessment=sim.get("economic") if isinstance(sim.get("economic"), dict) else {
            "pnl_usd": sim.get("pnl_usd"),
            "fees_costs_usd": sim.get("fees_costs_usd"),
            "net_usd": sim.get("net_usd"),
        },
    )
    _stop_validator(proc)
    return result
