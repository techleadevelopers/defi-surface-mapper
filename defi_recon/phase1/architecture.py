"""Architecture Mapper — classify financial primitive.

A plain SPL mint has no financial logic; it must be classified as token_only
and must NOT enter the exploit verification queue.
"""
from __future__ import annotations

from typing import Any

FINANCIAL_HINTS = {
    "token_contract": "token_contract",
    "stablecoin": "token_contract",
    "meme": "token_contract",
    "stake": "stake_pool",
    "lst": "stake_pool",
    "lending": "lending_cdp",
    "cdp": "lending_cdp",
    "stable": "lending_cdp",
    "amm": "amm",
    "swap": "amm",
    "vault": "vault",
    "perp": "perp_dex",
    "bridge": "bridge",
}


def classify_architecture(record: dict[str, Any]) -> str:
    """Classify from program labels / known program ids / metadata."""
    if record.get("resolution") == "unresolved":
        return "unknown"
    labels = " ".join(
        [str(p.get("label") or "") for p in record.get("programs", [])]
        + [str(p.get("program_id") or "") for p in record.get("programs", [])]
        + [str(m.get("symbol") or "") for m in record.get("mints", [])]
    ).lower()

    for hint, arch in FINANCIAL_HINTS.items():
        if hint in labels:
            return arch

    # explicit override from case file
    if record.get("architecture") and record["architecture"] != "unknown":
        return record["architecture"]

    # plain token: no financial logic
    if not record.get("programs"):
        return "token_only"
    return "unknown"


def is_financial(architecture: str) -> bool:
    return architecture not in ("token_only", "unknown")
