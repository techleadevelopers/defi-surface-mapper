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


def run_simulation(case: dict[str, Any], cfg: dict, env: dict, dry_run: bool) -> SimulationResult:
    if dry_run:
        return SimulationResult(fork="dry_run", status="dry_run")

    if not validator_available(cfg, env):
        return SimulationResult(fork="unavailable", status="unavailable")

    accounts = case.get("fork_accounts") or []
    surfpool = env.get("SURFPOOL_BIN") if _enabled(env.get("SURFPOOL_ENABLED")) else ""
    validator_fallback = env.get("SOLANA_TEST_VALIDATOR_BIN") or "solana-test-validator"
    use_surfpool = bool(surfpool and shutil.which(surfpool))
    validator_bin = surfpool if use_surfpool else validator_fallback
    fork_name = "surfpool" if use_surfpool else "local"
    cmd = [validator_bin, "--reset"] + build_clone_args(accounts)
    if not accounts:
        return SimulationResult(fork=fork_name, status="inconclusive",
                                 error="fork_accounts_missing",
                                 cloned_accounts=[], validator_command=cmd)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait(timeout=60)
        if getattr(proc, "returncode", 0) != 0:
            return SimulationResult(fork="error", status="error", error="validator_nonzero_exit")
    except Exception:
        try:
            proc.kill()
        except (UnboundLocalError, AttributeError, OSError):
            pass
        return SimulationResult(fork="error", status="error", error="validator_failed_or_timeout")

    # The actual exploit sequence (donation + redeem + flash loan) is
    # case-specific and must be provided by the operator as a script.
    script = case.get("simulation_script")
    if not script or not os.path.exists(script):
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_missing",
                                 cloned_accounts=accounts, validator_command=cmd)

    try:
        command = [sys.executable, script] if str(script).lower().endswith(".py") else [script]
        script_result = subprocess.run(command, timeout=300, check=False)
        if getattr(script_result, "returncode", 0) != 0:
            return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_nonzero_exit")
    except Exception:
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_script_failed")

    result_path = case.get("simulation_result_path") or "simulation_result.json"
    sim = {}
    try:
        with open(result_path, "r", encoding="utf-8") as handle:
            sim = json.load(handle) or {}
    except (OSError, ValueError):
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_result_missing_or_invalid",
                                 cloned_accounts=accounts, validator_command=cmd,
                                 simulation_script=str(script), result_path=str(result_path))
    if not isinstance(sim, dict):
        return SimulationResult(fork=fork_name, status="inconclusive", error="simulation_result_not_object",
                                 cloned_accounts=accounts, validator_command=cmd,
                                 simulation_script=str(script), result_path=str(result_path))
    return SimulationResult(
        fork=fork_name,
        status=str(sim.get("status") or "inconclusive"),
        donation_sol=sim.get("donation_sol"),
        rate_delta_pct=sim.get("rate_delta_pct"),
        flash_loan_size_sol=sim.get("flash_loan_size_sol"),
        pnl_usd=sim.get("pnl_usd"),
        pool_impact_pct=sim.get("pool_impact_pct"),
        fees_costs_usd=sim.get("fees_costs_usd"),
        reproduction=_strict_bool(sim.get("reproduction", False)),
        invariant_violated=_strict_bool(sim.get("invariant_violated", False)),
        artificial_conditions=sim.get("artificial_conditions"),
        error=sim.get("error"),
        cloned_accounts=accounts,
        validator_command=cmd,
        simulation_script=str(script),
        result_path=str(result_path),
        economic_validation=sim.get("economic_validation") or {},
    )
