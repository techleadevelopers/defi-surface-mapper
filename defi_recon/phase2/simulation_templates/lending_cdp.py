"""Synthetic lending/CDP placeholder; the real sequence is operator-supplied."""
from __future__ import annotations

import json
import os
from pathlib import Path


def main() -> int:
    result = {
        "status": "inconclusive",
        "error": "real_protocol_sequence_required",
        "reference_only": True,
        "data_source": "synthetic_fixture",
        "reproduction": False,
        "invariant_violated": False,
        "artificial_conditions": None,
        "caps_bypassed": None,
        "pnl_usd": None,
        "fees_costs_usd": None,
        "net_usd": None,
        "message": "sequência real de lending_cdp requer pesquisa; o operador fornece o script",
    }
    result_path = Path(os.environ.get("DEFI_RECON_SIMULATION_RESULT_PATH", "simulation_result.json"))
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    main()
