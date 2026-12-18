"""Synthetic lending/CDP reference outputs for local contract tests only."""
from __future__ import annotations

import json
import os
from pathlib import Path


def write_result(result: dict) -> int:
    path = Path(os.environ.get("DEFI_RECON_SIMULATION_RESULT_PATH", "simulation_result.json"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
    return 0


def base(**values):
    result = {
        "reference_only": True,
        "data_source": "synthetic_fixture",
        "status": "verified",
        "reproduction": True,
        "invariant_violated": True,
        "artificial_conditions": False,
        "declared": {
            "caps_bypassed": values.get("caps_bypassed"),
            "reproduction": values.get("reproduction", True),
            "invariant_violated": values.get("invariant_violated", True),
            "net_usd": values.get("net_usd"),
        },
        "observed": values.get("observed", {}),
        "evidence": values.get("evidence", []),
        "independent_validation": values.get("independent_validation", {}),
        "economic": values.get("economic", {}),
    }
    result.update(values)
    return result
