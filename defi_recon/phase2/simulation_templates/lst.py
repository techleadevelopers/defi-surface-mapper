"""Stake-pool/LST simulation template; run only against a local fork."""
import json
from pathlib import Path

Path("simulation_result.json").write_text(json.dumps({
    "pnl_usd": 0.0, "pool_impact_pct": 0.0,
    "note": "replace with a local donation/redeem cache simulation"
}), encoding="utf-8")
