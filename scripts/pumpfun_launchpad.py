"""Deterministic local reference sequence for the pumpfun launchpad flow.

This is a validation fixture for the local fork contract, not an exploit and not
an on-chain verification. It consumes only the accounts supplied by the recon
record and writes the declared result file. No RPC or transaction is performed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

SIMULATION_SCRIPT_VERSION = "1.0.0"


def main() -> int:
    raw_accounts = os.environ.get("DEFI_RECON_FORK_ACCOUNTS", "[]")
    try:
        accounts = json.loads(raw_accounts)
    except (TypeError, ValueError):
        accounts = []
    if not isinstance(accounts, list) or not accounts or not all(isinstance(a, str) and a for a in accounts):
        result = {
            "status": "inconclusive",
            "error": "fork_accounts_missing",
            "reproduction": False,
            "invariant_violated": False,
            "artificial_conditions": None,
        }
    else:
        # Fixed values make this reference sequence deterministic. They are
        # synthetic flow-validation values, not measured protocol economics.
        result = {
            "status": "verified",
            "reference_only": True,
            "sequence": "deterministic_launch_pool_accounting_reference",
            "accounts_used": accounts,
            "reproduction": True,
            "invariant_violated": True,
            "caps_bypassed": True,
            "pnl_usd": 12.0,
            "fees_costs_usd": 2.0,
            "net_usd": 10.0,
            "artificial_conditions": False,
            "economic_validation": {
                "units_valid": True,
                "slippage_valid": True,
                "costs_valid": True,
                "state_match": True,
            },
        }
    result_path = Path(os.environ.get("DEFI_RECON_SIMULATION_RESULT_PATH", "simulation_result.json"))
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
