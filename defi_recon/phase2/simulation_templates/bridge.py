"""Bridge template; an operator must implement local attestation/state replay."""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "status": "inconclusive", "reproduction": False,
    "invariant_violated": False, "artificial_conditions": None,
    "pnl_usd": None, "fees_costs_usd": None,
    "error": "operator_bridge_attestation_sequence_required",
}), encoding="utf-8")
