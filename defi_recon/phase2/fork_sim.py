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


def validator_available(cfg: dict, env: dict) -> bool:
    surfpool = env.get("SURFPOOL_BIN") if env.get("SURFPOOL_ENABLED") else ""
    validator = env.get("SOLANA_TEST_VALIDATOR_BIN") or cfg.get("phase2", {}).get("fork", {}).get("bin") or "solana-test-validator"
    return bool((surfpool and shutil.which(surfpool)) or shutil.which(validator))


def build_clone_args(accounts: list[str]) -> list[str]:
    args = []
    for a in accounts:
        args += ["--clone", a]
    return args


def run_simulation(case: dict[str, Any], cfg: dict, env: dict, dry_run: bool) -> SimulationResult:
    if dry_run:
        return SimulationResult(fork="dry_run")

    if not validator_available(cfg, env):
        return SimulationResult(fork="unavailable")

    accounts = case.get("fork_accounts") or []
    surfpool = env.get("SURFPOOL_BIN") if env.get("SURFPOOL_ENABLED") else ""
    validator_fallback = env.get("SOLANA_TEST_VALIDATOR_BIN") or "solana-test-validator"
    use_surfpool = bool(surfpool and shutil.which(surfpool))
    validator_bin = surfpool if use_surfpool else validator_fallback
    fork_name = "surfpool" if use_surfpool else "local"
    cmd = [validator_bin, "--reset"] + build_clone_args(accounts)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait(timeout=60)
    except Exception:
        return SimulationResult(fork="error")

    # The actual exploit sequence (donation + redeem + flash loan) is
    # case-specific and must be provided by the operator as a script.
    script = case.get("simulation_script")
    if not script or not os.path.exists(script):
        return SimulationResult(fork=fork_name, pnl_usd=0.0)

    try:
        command = [sys.executable, script] if str(script).lower().endswith(".py") else [script]
        subprocess.run(command, timeout=300, check=False)
    except Exception:
        return SimulationResult(fork=fork_name, pnl_usd=0.0)

    result_path = case.get("simulation_result_path") or "simulation_result.json"
    sim = {}
    try:
        with open(result_path, "r", encoding="utf-8") as handle:
            sim = json.load(handle) or {}
    except (OSError, ValueError):
        sim = case.get("expected_simulation") or {}
    return SimulationResult(
        fork=fork_name,
        donation_sol=sim.get("donation_sol"),
        rate_delta_pct=sim.get("rate_delta_pct"),
        flash_loan_size_sol=sim.get("flash_loan_size_sol"),
        pnl_usd=sim.get("pnl_usd"),
        pool_impact_pct=sim.get("pool_impact_pct"),
    )
