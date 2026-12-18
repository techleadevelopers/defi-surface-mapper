"""Lending/CDP template; an operator must implement the local oracle/LTV test."""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "status": "inconclusive", "reproduction": False,
    "invariant_violated": False, "artificial_conditions": None,
    "pnl_usd": None, "fees_costs_usd": None,
    "error": "operator_lending_oracle_ltv_sequence_required",
}), encoding="utf-8")
