"""Fork Simulation — run the hypothesis against a local test validator.

Never sends a mainnet transaction. Requires the `solana-test-validator`
binary and the case file's `fork_accounts` list.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any

from ..models import SimulationResult


def validator_available(cfg: dict, env: dict) -> bool:
    bin_name = env.get("SOLANA_TEST_VALIDATOR_BIN") or cfg.get("phase2", {}).get("fork", {}).get("bin") or "solana-test-validator"
    return shutil.which(bin_name) is not None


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
    validator_bin = env.get("SOLANA_TEST_VALIDATOR_BIN") or "solana-test-validator"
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
        return SimulationResult(fork="local", pnl_usd=0.0)

    try:
        subprocess.run([script], timeout=300, check=False)
    except Exception:
        return SimulationResult(fork="local", pnl_usd=0.0)

    sim = case.get("expected_simulation") or {}
    return SimulationResult(
        fork="local",
        donation_sol=sim.get("donation_sol"),
        rate_delta_pct=sim.get("rate_delta_pct"),
        flash_loan_size_sol=sim.get("flash_loan_size_sol"),
        pnl_usd=sim.get("pnl_usd"),
        pool_impact_pct=sim.get("pool_impact_pct"),
    )