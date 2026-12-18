"""Fork Simulation — run the hypothesis against a local test validator.

Never sends a mainnet transaction. Requires the `solana-test-validator`
binary and the case file's `fork_accounts` list.
"""
from __future__ import annotations

import os
import json
import shutil
import subprocess
import sys
from typing import Any

from ..models import SimulationResult
from .simulation_templates import template_for_architecture


def _strict_bool(value: Any) -> bool:
    return value if isinstance(value, bool) else False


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


def simulation_script_for_case(case: dict[str, Any]) -> str | None:
    """Return an explicit script or the safe template for its architecture."""
    script = case.get("simulation_script")
    if script:
        return str(script)
    return template_for_architecture(str(case.get("architecture") or ""))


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

    accounts = case.get("fork_accounts") or []
    script = simulation_script_for_case(case)
    result_path = case.get("simulation_result_path") or "simulation_result.json"
    surfpool = env.get("SURFPOOL_BIN") if _enabled(env.get("SURFPOOL_ENABLED")) else ""
    validator_fallback = env.get("SOLANA_TEST_VALIDATOR_BIN") or "solana-test-validator"
    use_surfpool = bool(surfpool and shutil.which(surfpool))
    validator_bin = surfpool if use_surfpool else validator_fallback
    fork_name = "surfpool" if use_surfpool else "local"
    fork_url = (env.get("FORK_URL") or cfg.get("phase2", {}).get("fork", {}).get("url")
                or "mainnet-beta")
    cmd = [validator_bin, "--reset", "--url", str(fork_url)] + build_clone_args(accounts)
    if not validator_available(cfg, env):
        return SimulationResult(fork="unavailable", status="unavailable",
                                cloned_accounts=accounts, validator_command=cmd,
                                simulation_script=str(script) if script else None,
                                result_path=str(result_path))
    if not accounts:
        return SimulationResult(fork=fork_name, status="inconclusive",
                                 error="fork_accounts_missing",
                                 cloned_accounts=[], validator_command=cmd,
                                 simulation_script=str(script) if script else None,
                                 result_path=str(result_path))
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if getattr(proc, "returncode", None) not in (None, 0):
            return SimulationResult(fork="error", status="error", error="validator_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd,
                                    simulation_script=str(script) if script else None,
                                    result_path=str(result_path))
    except Exception:
        try:
            proc.kill()
        except (UnboundLocalError, AttributeError, OSError):
            pass
        return SimulationResult(fork="error", status="error", error="validator_failed_or_timeout",
                                cloned_accounts=accounts, validator_command=cmd,
                                simulation_script=str(script) if script else None,
                                result_path=str(result_path))

    # The actual exploit sequence (donation + redeem + flash loan) is
    # case-specific and must be provided by the operator as a script.
    if not script or not os.path.exists(script):
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_missing",
                                 cloned_accounts=accounts, validator_command=cmd,
                                 simulation_script=str(script) if script else None,
                                 result_path=str(result_path))

    try:
        command = [sys.executable, script] if str(script).lower().endswith(".py") else [script]
        script_result = subprocess.run(command, timeout=300, check=False)
        if getattr(script_result, "returncode", 0) != 0:
            _stop_validator(proc)
            return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_nonzero_exit",
                                    cloned_accounts=accounts, validator_command=cmd,
                                    simulation_script=str(script),
                                    result_path=str(result_path))
    except Exception:
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_failed",
                                cloned_accounts=accounts, validator_command=cmd,
                                simulation_script=str(script),
                                result_path=str(result_path))

    sim = {}
    try:
        with open(result_path, "r", encoding="utf-8") as handle:
            sim = json.load(handle) or {}
    except (OSError, ValueError):
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_result_missing_or_invalid",
                                 cloned_accounts=accounts, validator_command=cmd,
                                 simulation_script=str(script), result_path=str(result_path))
    if not isinstance(sim, dict):
        _stop_validator(proc)
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_result_not_object",
                                 cloned_accounts=accounts, validator_command=cmd,
                                 simulation_script=str(script), result_path=str(result_path))
    status = str(sim.get("status") or "inconclusive")
    reproduction = _strict_bool(sim.get("reproduction", False))
    invariant_violated = _strict_bool(sim.get("invariant_violated", False))
    result_error = sim.get("error")
    if status == "verified" and not (reproduction and invariant_violated):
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
        error=result_error,
        cloned_accounts=accounts,
        validator_command=cmd,
        simulation_script=str(script),
        result_path=str(result_path),
        economic_validation=sim.get("economic_validation") or {},
    )
    _stop_validator(proc)
    return result
