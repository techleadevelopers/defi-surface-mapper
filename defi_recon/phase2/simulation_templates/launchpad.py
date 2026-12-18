"""Launchpad template; an operator must implement local pool/state replay."""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "status": "inconclusive", "reproduction": False,
    "invariant_violated": False, "artificial_conditions": None,
    "pnl_usd": None, "fees_costs_usd": None,
    "error": "operator_launch_pool_sequence_required",
}), encoding="utf-8")
