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
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlparse
from pathlib import Path
from typing import Any, Callable

from ..models import SimulationResult, verification_level_for_simulation
from .autonomous_sequence import build_sequence_plan, execute_plan
from .simulation_templates import template_for_architecture


DEFAULT_SCRIPT_TIMEOUT_S = 60.0
DEFAULT_SCRIPT_MEMORY_MB = 512
MAX_SIMULATION_RESULT_BYTES = 1024 * 1024
MAX_SIMULATION_EVIDENCE_ITEMS = 256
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


def _fork_rpc_url(cfg: dict, env: dict) -> str:
    """Return a local fork RPC endpoint; never fall back to mainnet RPC."""
    candidate = str(env.get("FORK_RPC_URL") or cfg.get("phase2", {}).get("fork", {}).get(
        "rpc_url") or "http://127.0.0.1:8899")
    try:
        hostname = (urlparse(candidate).hostname or "").lower()
    except ValueError:
        hostname = ""
    if hostname not in {"localhost", "127.0.0.1", "::1"}:
        return "http://127.0.0.1:8899"
    return candidate


def _local_rpc_call(rpc_url: str) -> Callable[..., Any]:
    """Create the only RPC callback adapters may use for execution."""
    def call(method: str, params: list[Any] | None = None) -> Any:
        return _rpc_call(rpc_url, method, params or [])
    return call


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float = 2.0) -> Any:
    request = urllib.request.Request(
        rpc_url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                         "params": params}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (OSError, ValueError, urllib.error.URLError):
        return None
    if not isinstance(payload, dict) or payload.get("error") is not None:
        return None
    return payload.get("result")


def _read_fork_state(rpc_url: str, accounts: list[str], slot_reference: int | None = None) -> dict[str, Any]:
    """Read only executor-visible account state from the local fork."""
    if not accounts:
        return {}
    slot = _rpc_call(rpc_url, "getSlot", [{"commitment": "processed"}])
    if not isinstance(slot, int):
        return {}
    states: dict[str, Any] = {}
    for account in accounts:
        info = _rpc_call(rpc_url, "getAccountInfo",
                         [account, {"encoding": "base64", "commitment": "processed"}])
        balance = _rpc_call(rpc_url, "getBalance",
                            [account, {"commitment": "processed"}])
        token_balance = _rpc_call(rpc_url, "getTokenAccountBalance",
                                  [account, {"commitment": "processed"}])
        # A partial snapshot is not evidence.  In particular, an absent account
        # or an RPC error must not be interpreted as a zero balance/state.
        if not isinstance(info, dict) or not isinstance(balance, dict):
            return {}
        value = info.get("value") if isinstance(info, dict) else None
        if not isinstance(value, dict):
            return {}
        item: dict[str, Any] = {"slot": slot}
        if isinstance(balance, dict) and isinstance(balance.get("value"), int):
            item["lamports"] = balance["value"]
        if isinstance(token_balance, dict) and isinstance(token_balance.get("value"), dict):
            token_value = token_balance["value"]
            if isinstance(token_value.get("amount"), str):
                item["token_amount"] = token_value["amount"]
            if isinstance(token_value.get("decimals"), int):
                item["token_decimals"] = token_value["decimals"]
            item["account_type"] = "token_account"
        if isinstance(value, dict):
            item["exists"] = value is not None
            if value is not None:
                item["account_type"] = "program" if value.get("executable", False) else "account"
                if isinstance(value.get("owner"), str):
                    item["owner"] = value["owner"]
                item["executable"] = bool(value.get("executable", False))
                data = value.get("data")
                if isinstance(data, list) and data and isinstance(data[0], str):
                    item["data_sha256"] = hashlib.sha256(data[0].encode("utf-8")).hexdigest()
        if "account_type" not in item:
            item["account_type"] = "account"
        states[account] = item
    if len(states) != len(accounts):
        return {}
    return {"slot": slot, "slot_reference": slot_reference, "accounts": states}


def _executor_economic_assessment(economic: dict[str, Any]) -> dict[str, Any]:
    """Recalculate USD economics from executor-observed values only."""
    result = dict(economic) if isinstance(economic, dict) else {}
    required = ("pnl_usd", "fees_costs_usd", "slippage_usd", "capital_usd")
    units = result.get("units", "USD")
    valid_units = isinstance(units, str) and units.upper() == "USD"
    complete = valid_units and all(
        isinstance(result.get(key), (int, float)) and not isinstance(result.get(key), bool)
        and math.isfinite(float(result[key])) for key in required
    )
    result["units_valid"] = valid_units
    result["costs_complete"] = complete
    result["net_usd"] = (
        float(result["pnl_usd"]) - float(result["fees_costs_usd"])
        - float(result["slippage_usd"]) - float(result["capital_usd"])
        if complete else None
    )
    result["provenance"] = {"source": "executor_fork_rpc", "calculated": "pnl_usd-fees_costs_usd-slippage_usd-capital_usd"}
    return result


def _observed_diff(before: dict[str, Any], after: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not before or not after:
        return {}, []
    before_slot = before.get("slot")
    after_slot = after.get("slot")
    if not isinstance(before_slot, int) or not isinstance(after_slot, int) or after_slot < before_slot:
        return {}, []
    before_accounts = before.get("accounts", {})
    after_accounts = after.get("accounts", {})
    diff: dict[str, Any] = {}
    evidence: list[dict[str, Any]] = []
    for account in sorted(set(before_accounts) | set(after_accounts)):
        old = before_accounts.get(account, {})
        new = after_accounts.get(account, {})
        changed = {key: {"before": old.get(key), "after": new.get(key)}
                   for key in sorted(set(old) | set(new))
                   if old.get(key) != new.get(key)}
        if changed:
            diff[account] = changed
            evidence.append({
                "account": account,
                "slot": after.get("slot"),
                "before": old,
                "after": new,
                "diff": changed,
                "criterion": "executor_state_diff",
            })
    slot_reference = after.get("slot_reference", before.get("slot_reference"))
    observed = {"slot": after.get("slot"), "slot_reference": slot_reference,
                "before": before_accounts, "after": after_accounts, "diff": diff,
                "provenance": {"source": "executor_fork_rpc",
                                "snapshots": ["before", "after"],
                                "methods": ["getSlot", "getAccountInfo", "getBalance",
                                            "getTokenAccountBalance"],
                                "accounts": sorted(set(before_accounts) | set(after_accounts)),
                                "before_slot": before.get("slot"),
                                "after_slot": after.get("slot")}}
    # Protocol-specific observer adapters may add semantic facts (for example
    # cap_exceeded or invariant_violated).  These are accepted only from the
    # executor's after-state, never from the simulation result JSON.
    for key in ("cap_exceeded", "invariant_violated", "economic"):
        if key in after:
            observed[key] = after[key]
    return observed, evidence


def _independent_validation(declared: dict[str, Any], observed: dict[str, Any],
                            economic: dict[str, Any], evidence: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Validate declarations against executor observations, never against the script itself."""
    result: dict[str, Any] = {"passed": False, "status": "missing", "fields": {},
                              "provenance": {"source": "executor_fork_rpc",
                                             "observed_fields": sorted(observed),
                                             "observed_slots": [observed.get("slot_reference"),
                                                                observed.get("slot")],
                                             "evidence_count": len(evidence or []),
                                             "evidence_source": "executor_fork_rpc"}}
    if not observed:
        return result
    evidence_valid = bool(evidence) and all(
        isinstance(item, dict)
        and isinstance(item.get("account"), str)
        and isinstance(item.get("slot"), int)
        and isinstance(item.get("before"), dict)
        and isinstance(item.get("after"), dict)
        and isinstance(item.get("diff"), dict)
        and isinstance(item.get("criterion"), str)
        and item.get("slot") == observed.get("slot")
        and item.get("account") in observed.get("before", {})
        and item.get("account") in observed.get("after", {})
        and item.get("before") == observed.get("before", {}).get(item.get("account"))
        and item.get("after") == observed.get("after", {}).get(item.get("account"))
        and item.get("diff") == observed.get("diff", {}).get(item.get("account"))
        for item in evidence
    )
    result["provenance"]["evidence_status"] = "valid" if evidence_valid else "missing_or_invalid"
    fields = result["fields"]
    for field, observed_key in (("caps_bypassed", "cap_exceeded"),
                                ("invariant_violated", "invariant_violated")):
        value = declared.get(field)
        if value is not True:
            fields[field] = {"status": "missing", "reason": "positive_declaration_absent"}
            continue
        actual = observed.get(observed_key)
        fields[field] = {"status": "valid" if actual is True else "invalid",
                         "declared": value, "observed": actual}
    if "net_usd" in declared and declared.get("net_usd") is not None:
        required = ("pnl_usd", "fees_costs_usd", "slippage_usd", "capital_usd")
        if not all(isinstance(economic.get(key), (int, float)) and
                   math.isfinite(float(economic[key])) for key in required):
            fields["net_usd"] = {"status": "missing", "reason": "complete_costs_absent"}
        else:
            calculated = (float(economic["pnl_usd"]) - float(economic["fees_costs_usd"])
                          - float(economic["slippage_usd"]) - float(economic["capital_usd"]))
            fields["net_usd"] = {"status": "valid" if math.isclose(
                calculated, float(declared["net_usd"]), rel_tol=1e-9, abs_tol=1e-9)
                else "invalid", "declared": declared["net_usd"], "calculated": calculated}
    required_fields = [value for value in fields.values()
                       if value.get("reason") != "positive_declaration_absent"]
    result["passed"] = evidence_valid and bool(required_fields) and all(
        value.get("status") == "valid" for value in required_fields)
    if result["passed"]:
        result["status"] = "valid"
    elif required_fields and evidence_valid:
        result["status"] = "invalid"
    return result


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


def _data_source_for_case(case: dict[str, Any], script: str | None) -> str | None:
    """Classify provenance without treating a local script as real-chain data."""
    if not script:
        return None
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


def _sanitized_child_env(accounts: list[str], result_path: str, case: dict[str, Any],
                         fork_rpc_url: str | None = None) -> dict[str, str]:
    child_env = {
        key: value for key, value in os.environ.items()
        if key in _SAFE_ENV_NAMES and key not in _SECRET_ENV_NAMES
    }
    child_env.update({
        "DEFI_RECON_FORK_ACCOUNTS": json.dumps(accounts, sort_keys=True),
        "DEFI_RECON_SIMULATION_RESULT_PATH": result_path,
        "DEFI_RECON_PROTOCOL": str(case.get("protocol") or case.get("protocol_id") or ""),
        "DEFI_RECON_ARCHITECTURE": str(case.get("architecture") or ""),
        "DEFI_RECON_JOB_DIR": str(case.get("simulation_job_dir") or Path(result_path).parent),
        "DEFI_RECON_FORK_RPC_URL": str(fork_rpc_url or case.get("fork_rpc_url")
                                       or "http://127.0.0.1:8899"),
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
    evidence = value.get("evidence", [])
    if isinstance(evidence, dict):
        evidence = [evidence]
    if len(evidence) > MAX_SIMULATION_EVIDENCE_ITEMS:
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


def _start_catalog_fork(accounts: list[str], cfg: dict, env: dict) -> tuple[Any, dict[str, Any]]:
    """Start the real cloned validator used by catalog scenarios.

    Catalog handlers are allowed to add a transaction later, but the catalog
    path must never claim a fork execution while only checking that a binary is
    installed.  This small lifecycle keeps the receipt fail-closed and gives
    adapters a live local RPC endpoint.
    """
    validator = env.get("SOLANA_TEST_VALIDATOR_BIN") or cfg.get("phase2", {}).get("fork", {}).get("bin") or "solana-test-validator"
    source = env.get("FORK_URL") or cfg.get("phase2", {}).get("fork", {}).get("url") or "mainnet-beta"
    rpc_url = _fork_rpc_url(cfg, env)
    # Railway containers intentionally have no user Solana config. The
    # validator exits during startup without a mint wallet, so provision an
    # ephemeral fork-only payer; it is never used against mainnet.
    wallet_dir = Path(tempfile.mkdtemp(prefix="defi-recon-fork-wallet-"))
    keypair = wallet_dir / "fork-authority.json"
    keygen = shutil.which("solana-keygen")
    if not keygen:
        return None, {"started": False, "reason": "fork_wallet_init_failed:solana_keygen_missing",
                      "command": []}
    try:
        generated = subprocess.run([keygen, "new", "--no-bip39-passphrase", "--silent",
                                    "--outfile", str(keypair)],
                                   input="\n", text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=15, check=False)
        if generated.returncode != 0:
            return None, {"started": False, "reason": "fork_wallet_init_failed:keygen",
                          "command": [], "output_tail": generated.stderr[-4000:]}
        pubkey = subprocess.run([keygen, "pubkey", str(keypair)], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15, check=False)
        if pubkey.returncode != 0 or not pubkey.stdout.strip():
            return None, {"started": False, "reason": "fork_wallet_init_failed:pubkey",
                          "command": [], "output_tail": pubkey.stderr[-4000:]}
        mint = pubkey.stdout.strip()
    except Exception as exc:
        return None, {"started": False, "reason": f"fork_wallet_init_failed:{type(exc).__name__}",
                      "command": []}
    ledger_dir = wallet_dir / "ledger"
    command = [validator, "--reset", "--ledger", str(ledger_dir), "--url", str(source),
               "--mint", mint, "--faucet-sol", "1000000000"] + build_clone_args(accounts)
    log_file = tempfile.TemporaryFile(mode="w+b")
    try:
        process = subprocess.Popen(command, stdout=log_file, stderr=subprocess.STDOUT)
    except Exception as exc:
        log_file.close()
        return None, {"started": False, "reason": f"fork_start_failed:{type(exc).__name__}", "command": command}
    import time
    slot = None
    # Cloning a program plus its dependency accounts from mainnet can exceed
    # the old 20s default in Railway. This is an operational gate only; no
    # scenario is promoted until a receipt is observed from the local RPC.
    deadline = time.monotonic() + float(env.get("FORK_START_TIMEOUT_S") or 600)
    while time.monotonic() < deadline:
        slot = _rpc_call(rpc_url, "getSlot", [{"commitment": "processed"}], timeout=1.0)
        if isinstance(slot, int):
            return process, {"started": True, "slot": slot, "rpc_url": rpc_url, "command": command}
        if getattr(process, "poll", lambda: None)() is not None:
            break
        time.sleep(0.25)
    _stop_validator(process)
    try:
        log_file.seek(0)
        output_tail = log_file.read()[-4000:].decode("utf-8", "replace")
        validator_log = ledger_dir / "validator.log"
        if validator_log.is_file():
            output_tail = (output_tail + "\n" + validator_log.read_text(
                encoding="utf-8", errors="replace"))[-4000:]
    finally:
        log_file.close()
    reason = "fork_start_timeout"
    if process.poll() is not None:
        reason = "fork_process_exited"
    return None, {"started": False, "reason": reason, "command": command,
                  "output_tail": output_tail}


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


def _autonomous_result_to_simulation(result: dict[str, Any], *, fork_name: str,
                                     accounts: list[str], validator_command: list[str],
                                     metadata: dict[str, Any]) -> SimulationResult:
    """Map a protocol adapter result into the evidence contract.

    Adapter results are not script JSON. Keeping this boundary explicit avoids
    silently dropping Hylo's per-exploit evidence or accepting declarations as
    observations.
    """
    status = result.get("status") if result.get("status") in {"verified", "inconclusive"} else "inconclusive"
    observed = result.get("observed_state") if isinstance(result.get("observed_state"), dict) else {}
    evidence = result.get("simulation_evidence") if isinstance(result.get("simulation_evidence"), list) else []
    independent = result.get("independent_validation") if isinstance(result.get("independent_validation"), dict) else {}
    economic = result.get("economic_assessment") if isinstance(result.get("economic_assessment"), dict) else {}
    net_usd = economic.get("net_usd") if isinstance(economic.get("net_usd"), (int, float)) else None
    verified = (status == "verified" and bool(observed) and bool(evidence) and
                independent.get("passed") is True and isinstance(net_usd, (int, float)) and
                net_usd > 0 and result.get("artificial_conditions") is False)
    if not verified and status == "verified":
        status = "inconclusive"
    declared = {"source": "protocol_adapter", "status": result.get("status"),
                "exploit_count": len(result.get("exploit_results") or [])}
    return SimulationResult(
        fork=fork_name, status=status, reproduction=verified,
        invariant_violated=verified, artificial_conditions=result.get("artificial_conditions"),
        net_usd=net_usd, pnl_usd=economic.get("pnl_usd"),
        fees_costs_usd=economic.get("fees_costs_usd"), error=result.get("error"),
        cloned_accounts=accounts, validator_command=validator_command,
        simulation_script="autonomous_protocol_executor", data_source="operator_script",
        reference_only=False, declared=declared, observed=observed, evidence=evidence,
        economic=economic, independent_validation=independent,
        declared_result=declared, observed_state=observed, simulation_evidence=evidence,
        economic_assessment=economic, autonomous_sequence_plan=metadata.get("autonomous_sequence_plan", {}),
        fallback_used=result.get("fallback_used"),
        exploit_results=list(result.get("exploit_results") or []),
        p3_executable=dict(result.get("p3_executable") or {}),
        p3_executables=list(result.get("p3_executables") or []),
        ai_generation=dict(result.get("ai_generation") or {}),
        hylo_runtime=dict(result.get("hylo_runtime") or {}),
        ai_security_analysis=dict(metadata.get("ai_security_analysis") or
                                  result.get("ai_security_analysis") or {}),
        autonomous_mode=str(metadata.get("autonomous_mode") or
                           (result.get("hylo_runtime") or {}).get("mode") or "EXECUTION_READY"),
        **{key: value for key, value in metadata.items()
           if key in {"simulation_script_sha256", "simulation_script_version", "script_hash",
                      "script_version", "result_path"}},
    )


def run_simulation(case: dict[str, Any], cfg: dict, env: dict, dry_run: bool) -> SimulationResult:
    catalog_mode = bool(case.get("_catalog_enabled") or case.get("_token_catalog_enabled"))
    deterministic_fork = (
        case.get("_ai_enabled") is False and
        case.get("_deterministic_fork_enabled") is True and
        str(case.get("protocol") or "").lower() == "hylo" and
        bool(case.get("p3_executables")) and not dry_run
    )
    if case.get("_ai_enabled") is False and not deterministic_fork and (not catalog_mode or dry_run):
        return SimulationResult(
            fork="dry_run" if dry_run else "local", status="inconclusive",
            error=str(case.get("ai_disabled_reason") or "ai_disabled"),
            verification_level="synthetic_simulation",
            verification_level_reason="real_protocol_sequence_required",
            autonomous_mode="ANALYSIS_READY", ai_enabled=False,
            ai_disabled_reason=str(case.get("ai_disabled_reason") or "ai_disabled"),
            ai_security_analysis=dict(case.get("ai_security_analysis") or {}),
            ai_generation=dict(case.get("ai_generation") or {}),
            p3_executable=dict(case.get("p3_executable") or {}),
            p3_executables=list(case.get("p3_executables") or []),
        )
    if catalog_mode and not dry_run:
        # The catalog can execute bytecode-only scenarios without an IDL.  IDL
        # and reproducible-build data enrich provenance but are not gates.
        catalog = case.get("token_contract_catalog") if isinstance(case.get("token_contract_catalog"), dict) else {}
        from .token_contract_catalog import execute_catalog_scenarios
        from .token_contract_catalog import techniques_applied
        catalog = dict(catalog)
        catalog["mandatory_gates"] = dict(catalog.get("mandatory_gates") or {})
        accounts = list(dict.fromkeys([item for item in (case.get("fork_accounts") or []) if isinstance(item, str) and item] + _case_program_ids(case)))
        fork_process, fork_meta = _start_catalog_fork(accounts, cfg, env) if validator_available(cfg, env) else (None, {"started": False, "reason": "fork_validator_missing"})
        catalog["mandatory_gates"]["fork_local_available"] = fork_meta.get("started") is True
        catalog["fork_started"] = fork_meta.get("started") is True
        catalog["fork_start_reason"] = fork_meta.get("reason")
        catalog["require_real_receipt"] = True
        catalog["reference_slot"] = fork_meta.get("slot")
        catalog["offensive_ready"] = all(catalog["mandatory_gates"].values())
        catalog_case = {**case, "fork_accounts": accounts, "fork_start_reason": fork_meta.get("reason")}
        scenarios = execute_catalog_scenarios(catalog, catalog_case, fork="local")
        if fork_process is not None:
            _stop_validator(fork_process)
        applied = techniques_applied(scenarios)
        executed = [item for item in applied if item.get("fork_tx") and isinstance(item.get("slot"), int)]
        counts = {
            "attempted": sum(1 for item in scenarios if item.get("execution_attempted") is True),
            "confirmed": sum(1 for item in scenarios if item.get("status") == "confirmed" and item.get("confirmed") is True),
            "inconclusive": sum(1 for item in scenarios if item.get("status") == "inconclusive"),
            "not_executable": sum(1 for item in scenarios if item.get("status") == "not_executable"),
            "not_applicable": sum(1 for item in scenarios if "applies_when_false" in str(item.get("reason") or "")),
            "transactions_executed": len(executed),
        }
        statuses = {"execution_results": scenarios,
                    "inconclusive_scenarios": [s for s in scenarios if s.get("status") == "inconclusive"],
                    "not_executable_scenarios": [s for s in scenarios if s.get("status") == "not_executable"]}
        fork_error = None if fork_meta.get("started") is True else (fork_meta.get("reason") or "fork_start_failed")
        return SimulationResult(
            fork="local", status="inconclusive", error=fork_error or "no_real_transactions",
            verification_level="real_verification" if executed else "recon_only",
            verification_level_reason="real_fork_receipts" if executed else (
                fork_error or "no_transaction_adapter_or_no_applicable_transaction"),
            autonomous_mode="ANALYSIS_READY", ai_enabled=bool(case.get("_ai_enabled", True)),
            ai_disabled_reason=case.get("ai_disabled_reason"),
            ai_security_analysis=dict(case.get("ai_security_analysis") or {}),
            ai_generation=dict(case.get("ai_generation") or {}),
            p3_executable=dict(case.get("p3_executable") or {}),
            p3_executables=list(case.get("p3_executables") or []),
            exploit_results=scenarios, data_source="synthetic_fixture", **statuses,
            techniques_applied=applied,
            fork_receipt={"environment": "local_copy_of_mainnet", "network": "mainnet-beta",
                          "reference_slot": catalog.get("reference_slot"), "techniques": applied,
                          "fork_start": fork_meta,
                          "totals": counts, "transactions": executed,
                          "receipt_policy": "only validator receipts are displayed"},
            declared={"source": "architecture_catalog", "architecture": catalog.get("architecture"), "scenario_count": len(scenarios),
                      "fork_start": fork_meta},
            observed={"catalog_evidence": catalog.get("evidence") or {},
                      "techniques_considered": len(catalog.get("techniques") or [])},
            evidence=[{"source": "architecture_catalog", "status": "observed",
                       "reason": "catalog_handlers_are_the_execution_boundary"}],
        )
    if case.get("_analysis_only") and not dry_run:
        blocking = list(case.get("execution_blocking") or [])
        return SimulationResult(
            fork="local", status="inconclusive",
            error=blocking[0] if blocking else "execution_prerequisites_missing",
            verification_level="synthetic_simulation",
            verification_level_reason="execution_prerequisites_missing",
            autonomous_mode="ANALYSIS_READY", ai_enabled=bool(case.get("_ai_enabled", True)),
            ai_disabled_reason=case.get("ai_disabled_reason"),
            ai_security_analysis=dict(case.get("ai_security_analysis") or {}),
            ai_generation=dict(case.get("ai_generation") or {}),
            p3_executable=dict(case.get("p3_executable") or {}),
            p3_executables=list(case.get("p3_executables") or []),
        )
    if dry_run:
        return SimulationResult(fork="dry_run", status="dry_run", verification_level="recon_only",
                                verification_level_reason="dry_run")
    if case.get("data_source") == "real":
        return SimulationResult(fork="inconclusive", status="inconclusive",
                                error="real_data_source_not_allowed_in_local_fork",
                                data_source="real", verification_level="recon_only",
                                verification_level_reason="real_data_source_not_allowed_in_local_fork")

    accounts = list(dict.fromkeys(
        [item for item in (case.get("fork_accounts") or []) if isinstance(item, str) and item] +
        _case_program_ids(case)))
    script = simulation_script_for_case(case)
    autonomous_plan = build_sequence_plan(
        case, allow_unverified_binding=bool(case.get("_analysis_only")))
    script_sha256, script_version = _script_metadata(script)
    data_source = _data_source_for_case(case, script)
    job_dir: Path | None = None
    if case.get("simulation_result_path"):
        raw_result_path = case["simulation_result_path"]
        path_case = case
    else:
        job_dir = Path(tempfile.mkdtemp(prefix="defi-recon-sim-"))
        raw_result_path = str(job_dir / "simulation_result.json")
        path_case = {**case, "simulation_result_dir": str(job_dir),
                     "simulation_job_dir": str(job_dir)}
    result_path_obj, path_error = _validate_result_path(raw_result_path, script, path_case)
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
        "autonomous_sequence_plan": autonomous_plan.to_dict(),
        "autonomous_mode": case.get("autonomous_mode") or
                           ("ANALYSIS_READY" if case.get("_analysis_only") else "EXECUTION_READY"),
        "ai_security_analysis": case.get("ai_security_analysis") or {},
    }
    if case.get("_analysis_only"):
        # Let supported adapters call the untrusted planner and produce a
        # candidate report without starting a validator or executing a tx.
        # This is deliberately a separate mode from local-fork verification.
        try:
            autonomous_result = execute_plan(
                case, autonomous_plan, rpc_url=_fork_rpc_url(cfg, env),
                fork_accounts=accounts, rpc_call=_local_rpc_call(_fork_rpc_url(cfg, env)), env=env)
        except Exception:
            autonomous_result = None
        if autonomous_result is not None and str(case.get("protocol") or "").lower() == "hylo":
            simulation = _autonomous_result_to_simulation(
                autonomous_result, fork_name="analysis", accounts=accounts,
                validator_command=[], metadata=metadata)
            simulation.verification_level = "synthetic_simulation"
            simulation.verification_level_reason = "analysis_only_execution_blocked"
            return simulation
    if path_error:
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive", error=path_error,
                                cloned_accounts=accounts, validator_command=cmd, **metadata)
    if not accounts and not script:
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive",
                                 error="fork_accounts_missing",
                                 cloned_accounts=[], validator_command=cmd,
                                 verification_level_reason="fork_accounts_missing", **metadata)
    if not script:
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive",
                                error="operator_sequence_required", cloned_accounts=accounts,
                                validator_command=[], verification_level_reason="operator_sequence_required",
                                **metadata)
    if not validator_available(cfg, env):
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork="unavailable", status="unavailable",
                                cloned_accounts=accounts, validator_command=cmd,
                                verification_level_reason="simulation_unavailable", **metadata)
    if not accounts:
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive",
                                error="fork_accounts_missing", cloned_accounts=[],
                                validator_command=cmd, verification_level_reason="fork_accounts_missing",
                                **metadata)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if getattr(proc, "returncode", None) not in (None, 0):
            if job_dir:
                shutil.rmtree(job_dir, ignore_errors=True)
            return SimulationResult(fork="error", status="error", error="validator_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd, **metadata)
    except Exception:
        try:
            proc.kill()
        except (UnboundLocalError, AttributeError, OSError):
            pass
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork="error", status="error", error="validator_failed_or_timeout",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)

    slot_reference = None
    raw_slot = env.get("FORK_SLOT") or cfg.get("phase2", {}).get("fork", {}).get("slot")
    try:
        slot_reference = int(raw_slot) if raw_slot not in (None, "") else None
    except (TypeError, ValueError):
        slot_reference = None
    rpc_url = _fork_rpc_url(cfg, env)
    observed_before = _read_fork_state(rpc_url, accounts, slot_reference)
    if observed_before and slot_reference is None:
        slot_reference = observed_before.get("slot")
        observed_before["slot_reference"] = slot_reference

    if not script or not os.path.exists(script):
        _stop_validator(proc)
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_missing",
                                 cloned_accounts=accounts, validator_command=cmd, **metadata)

    autonomous_result = None
    if autonomous_plan.status == "ready":
        try:
            autonomous_result = execute_plan(case, autonomous_plan,
                                             rpc_url=rpc_url,
                                             fork_accounts=accounts,
                                             rpc_call=_local_rpc_call(rpc_url),
                                             validator_process=proc,
                                             env=env)
        except Exception:
            autonomous_result = None
        if autonomous_result is not None:
            data_source = "operator_script"
            metadata["data_source"] = data_source
            metadata["command"] = ["autonomous_sequence", str(case.get("protocol") or "unknown")]
            if str(case.get("protocol") or "").lower() == "hylo":
                _stop_validator(proc)
                simulation = _autonomous_result_to_simulation(
                    autonomous_result, fork_name=fork_name, accounts=accounts,
                    validator_command=cmd, metadata=metadata)
                if job_dir:
                    shutil.rmtree(job_dir, ignore_errors=True)
                simulation.verification_level, simulation.verification_level_reason = \
                    verification_level_for_simulation(simulation)
                return simulation
            Path(result_path).write_text(json.dumps(autonomous_result, ensure_ascii=False) + "\n",
                                         encoding="utf-8")

    try:
        command = ([sys.executable, script] if str(script).lower().endswith(".py") else [script]) \
            if autonomous_result is None else None
        if autonomous_result is not None:
            script_result = None
        else:
            run_kwargs: dict[str, Any] = {
                "timeout": timeout_s,
                "check": False,
                "env": _sanitized_child_env(accounts, result_path, case, rpc_url),
                "cwd": str(job_dir or Path(script).resolve().parent),
            }
            preexec = _resource_preexec(timeout_s, memory_mb)
            if preexec is not None:
                run_kwargs["preexec_fn"] = preexec
                run_kwargs["start_new_session"] = True
            script_result = subprocess.run(command, **run_kwargs)
        if script_result is not None and getattr(script_result, "returncode", 0) != 0:
            _stop_validator(proc)
            if job_dir:
                shutil.rmtree(job_dir, ignore_errors=True)
            return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd, **metadata)
    except subprocess.TimeoutExpired:
        _stop_validator(proc)
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_timeout",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)
    except Exception:
        _stop_validator(proc)
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_failed",
                                cloned_accounts=accounts, validator_command=cmd, **metadata)

    sim = {}
    try:
        result_file = Path(result_path)
        if result_file.stat().st_size > MAX_SIMULATION_RESULT_BYTES:
            raise ValueError("simulation_result_too_large")
        raw_result = result_file.read_bytes()
        if len(raw_result) > MAX_SIMULATION_RESULT_BYTES:
            raise ValueError("simulation_result_too_large")
        sim = json.loads(raw_result.decode("utf-8")) or {}
    except (OSError, ValueError):
        _stop_validator(proc)
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
        error = "simulation_result_too_large" if "result_file" in locals() and result_file.exists() \
            and result_file.stat().st_size > MAX_SIMULATION_RESULT_BYTES else "simulation_result_missing_or_invalid"
        return SimulationResult(fork=fork_name, status="inconclusive", error=error,
                                 cloned_accounts=accounts, validator_command=cmd, **metadata)
    valid_schema, schema_error = _validate_result_schema(sim)
    if not valid_schema:
        _stop_validator(proc)
        if job_dir:
            shutil.rmtree(job_dir, ignore_errors=True)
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
    observed_after = _read_fork_state(rpc_url, accounts, slot_reference)
    observed, evidence = _observed_diff(observed_before, observed_after)
    # Script-provided observed/evidence channels are declarations, not executor
    # observations.  Preserve them only as declared metadata for auditability.
    declared["script_observed"] = sim.get("observed") if isinstance(sim.get("observed"), dict) else {}
    declared["script_evidence"] = (sim.get("evidence") if isinstance(sim.get("evidence"), list)
                                    else ([sim.get("evidence")] if isinstance(sim.get("evidence"), dict) else []))
    contradictions = list(observed.get("contradictions") or []) if isinstance(observed, dict) else []
    for key in ("caps_bypassed", "reproduction", "invariant_violated"):
        if key in declared and key in observed and observed.get(key) != declared.get(key):
            contradictions.append({"field": key, "declared": declared.get(key),
                                   "observed": observed.get(key)})
    if contradictions:
        observed["contradictions"] = contradictions
    economic = observed.get("economic") if isinstance(observed.get("economic"), dict) else {}
    economic = _executor_economic_assessment(economic)
    if observed:
        observed["economic"] = economic
    independent_validation = _independent_validation(declared, observed, economic, evidence)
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
        pnl_usd=economic.get("pnl_usd"),
        net_usd=economic.get("net_usd"),
        pool_impact_pct=sim.get("pool_impact_pct"),
        fees_costs_usd=economic.get("fees_costs_usd"),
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
        economic=economic,
        independent_validation=independent_validation,
        economic_validation=sim.get("economic_validation") or {},
        declared_result=declared,
        observed_state=observed,
        simulation_evidence=evidence,
        economic_assessment=economic,
        execution_trace={
            "target": "localhost",
            "signatures": sim.get("signatures") if isinstance(sim.get("signatures"), list) else [],
            "logs": sim.get("logs") if isinstance(sim.get("logs"), list) else [],
            "errors": sim.get("errors") if isinstance(sim.get("errors"), list) else [],
            "before_state": observed_before,
            "after_state": observed_after,
        },
    )
    result.verification_level, result.verification_level_reason = verification_level_for_simulation(result)
    if result.verification_level == "real_verification":
        if getattr(result, "fallback_used", None) == "B":
            result.verification_level_reason = "operator_research_complete"
        elif getattr(result, "fallback_used", None) == "A":
            result.verification_level_reason = "operator_script_observed"
    _stop_validator(proc)
    if job_dir:
        shutil.rmtree(job_dir, ignore_errors=True)
    return result
