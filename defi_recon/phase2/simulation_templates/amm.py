"""AMM simulation template; run only against a local fork.

An operator may replace this template with the protocol-specific flash-loan,
reserve-manipulation and arbitrage sequence.  It intentionally emits a
zero-result artifact until that sequence is supplied.
"""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "status": "inconclusive", "reproduction": False,
    "invariant_violated": False, "artificial_conditions": None,
    "pnl_usd": None, "fees_costs_usd": None,
    "error": "operator_amm_reserve_sequence_required",
}), encoding="utf-8")
