"""Contract-surface inventory for token, stablecoin and meme-token programs.

This is reconnaissance, not a vulnerability claim. Every instruction present in
the supplied IDL is retained and grouped into security-relevant control
surfaces so later research/fork adapters know what must be tested.
"""
from __future__ import annotations

import re
from typing import Any


_SURFACES = {
    "minting": ("mint", "issue", "create_token"),
    "burning": ("burn", "redeem"),
    "transfers": ("transfer", "send"),
    "authority": ("authority", "admin", "owner", "set_"),
    "freeze_pause": ("freeze", "unfreeze", "pause", "unpause", "blacklist"),
    "fees": ("fee", "tax", "commission"),
    "upgrades": ("upgrade", "set_program", "set_code"),
    "oracle_pricing": ("oracle", "price", "rate", "valuation"),
    "flash_liquidity": ("flash", "borrow", "repay", "loan"),
    "collateral": ("collateral", "deposit", "withdraw", "liquidat"),
}


def analyze_token_contract(idl: dict[str, Any] | None, source_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    instructions = idl.get("instructions", []) if isinstance(idl, dict) else []
    names = [str(item.get("name")) for item in instructions
             if isinstance(item, dict) and item.get("name")]
    surfaces: dict[str, list[str]] = {}
    for surface, needles in _SURFACES.items():
        matches = [name for name in names
                   if any(needle in re.sub(r"[^a-z0-9_]", "_", name.lower()) for needle in needles)]
        if matches:
            surfaces[surface] = list(dict.fromkeys(matches))
    source_files = (source_snapshot or {}).get("files", []) if isinstance(source_snapshot, dict) else []
    source_text = "\n".join(str(item.get("content", "")) for item in source_files if isinstance(item, dict))
    source_markers = {surface: True for surface, needles in _SURFACES.items()
                      if any(needle in source_text.lower() for needle in needles)}
    return {
        "status": "available" if names or source_text else "unavailable",
        "instruction_count": len(names),
        "all_instructions": names,
        "surfaces": surfaces,
        "source_surfaces": source_markers,
        "candidate_checks": [
            "authority transitions and signer constraints",
            "mint/burn supply accounting",
            "freeze/pause/blacklist enforcement",
            "fee/tax destination and rounding",
            "oracle/cache/collateral valuation when present",
            "flash-loan/borrow/repay atomicity when present",
            "upgrade authority and deployed-code provenance",
        ],
        "claims": [],
        "provenance": "idl_and_source_inventory",
    }
