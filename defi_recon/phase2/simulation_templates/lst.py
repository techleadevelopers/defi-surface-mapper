"""Stake-pool/LST simulation template; run only against a local fork."""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "status": "inconclusive", "reproduction": False,
    "invariant_violated": False, "artificial_conditions": None,
    "pnl_usd": None, "fees_costs_usd": None,
    "error": "operator_stake_pool_donate_redeem_sequence_required",
}), encoding="utf-8")
