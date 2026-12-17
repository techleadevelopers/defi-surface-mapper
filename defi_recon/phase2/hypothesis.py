"""Hypothesis Generator — derive testable exploit hypotheses from surface."""
from __future__ import annotations

from typing import Any


def generate_hypotheses(record: dict[str, Any]) -> list[str]:
    hs: list[str] = []
    rs = record.get("risk_surface") or {}

    if len(rs.get("price_sources") or []) > 1:
        hs.append(
            "duplicate price sources: manipulate the live source and trade against the cached source"
        )
    cw = (rs.get("cache_window") or "").lower()
    if cw and cw not in ("none", "block"):
        hs.append(
            f"stale cache ({rs.get('cache_window')}): don'tate to inflate live rate, redeem at cached rate"
        )
    rd = (rs.get("rate_derivation") or "").lower()
    if "lamports" in rd or "shares" in rd:
        hs.append(
            "rate = lamports/shares: direct donation to the pool inflates the rate without mint/burn"
        )
    if rs.get("caps_per_tx") is False:
        hs.append("no per-tx cap: loop the manipulation across multiple transactions")
    return hs