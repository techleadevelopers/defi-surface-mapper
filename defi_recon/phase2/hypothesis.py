"""Hypothesis Generator — derive testable exploit hypotheses from surface."""
from __future__ import annotations

from typing import Any
from ..models import Hypothesis


def _make(text: str, invariant: str | None, record: dict[str, Any]) -> Hypothesis:
    if not invariant:
        return Hypothesis(text=text, quality=0.0)
    preconditions = ["target account state is available"]
    if record.get("fork_accounts"):
        preconditions.append("fork accounts are reproducibly cloned")
    reproduction = "local_invariant_test"
    refutation = f"observed state violates {invariant}"
    return Hypothesis(text=text, invariant=invariant, preconditions=preconditions,
                      expected_outcome=f"{invariant} remains true after the operation",
                      reproduction_method=reproduction, refutation_criterion=refutation,
                      quality=1.0)


def generate_hypotheses(record: dict[str, Any]) -> list[Hypothesis]:
    hs: list[Hypothesis] = []
    rs = record.get("risk_surface") or {}

    if len(rs.get("price_sources") or []) > 1:
        hs.append(_make("duplicate price sources: manipulate the live source and trade against the cached source",
                        "price_sources_are_consistent == True", record))
    cw = (rs.get("cache_window") or "").lower()
    if cw and cw not in ("none", "block"):
        hs.append(_make(f"stale cache ({rs.get('cache_window')}): don'tate to inflate live rate, redeem at cached rate",
                        "cache_window_is_fresh == True", record))
    rd = (rs.get("rate_derivation") or "").lower()
    if "lamports" in rd or "shares" in rd:
        hs.append(_make("rate = lamports/shares: direct donation to the pool inflates the rate without mint/burn",
                        "share_rate_changes_only_with_mint_or_burn == True", record))
    if rs.get("caps_per_tx") is False:
        hs.append(_make("no per-tx cap: loop the manipulation across multiple transactions",
                        "caps_per_tx == True", record))
    architecture = str(record.get("architecture") or "").lower()
    if not hs and architecture in {"lending_cdp", "cdp_stable_lst"}:
        hs.append(_make("collateral valuation can diverge from the trusted oracle",
                        "collateral_valuation_consistent == True", record))
    elif not hs and architecture == "amm":
        hs.append(_make("pool reserve accounting can diverge from token balances",
                        "liquidity_accounting_consistent == True", record))
    elif not hs and architecture in {"stake_pool", "lst"}:
        hs.append(_make("redeem uses a fresh share rate",
                        "cache_window in (epoch, live)", record))
    return hs
