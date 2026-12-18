"""Hypothesis Generator — derive testable exploit hypotheses from surface."""
from __future__ import annotations

from typing import Any
from ..models import Hypothesis


def _structured_value(record: dict[str, Any], key: str) -> Any:
    sources = [record.get("risk_surface") or {}, record.get("simulation") or {}, record]
    aliases = {"refutation_criterion": ("refutation_criterion", "refutation")}
    for source in sources:
        for candidate in aliases.get(key, (key,)):
            value = source.get(candidate) if isinstance(source, dict) else getattr(source, candidate, None)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return None


def _make(text: str, invariant: str | None, record: dict[str, Any]) -> Hypothesis:
    if not invariant:
        return Hypothesis(text=text, quality=0.0)
    preconditions = ["target account state is available"]
    if record.get("fork_accounts"):
        preconditions.append("fork accounts are reproducibly cloned")
    reproduction = _structured_value(record, "reproduction_method")
    refutation = _structured_value(record, "refutation_criterion")
    return Hypothesis(text=text, invariant=invariant, preconditions=preconditions,
                      expected_outcome=f"{invariant} remains true after the operation",
                      reproduction_method=reproduction, refutation_criterion=refutation,
                      quality=1.0)


def _architecture_template(record: dict[str, Any]) -> tuple[str, str] | None:
    architecture = str(record.get("architecture") or "").lower()
    raw_surface = record.get("risk_surface")
    risk_surface = raw_surface if isinstance(raw_surface, dict) else {}
    if architecture in {"lending_cdp", "cdp_stable_lst"} and risk_surface:
        return ("collateral valuation can diverge from the trusted oracle",
                "collateral_valuation_consistent == True")
    if architecture == "amm" and risk_surface:
        return ("pool reserve accounting can diverge from token balances",
                "liquidity_accounting_consistent == True")
    if architecture in {"stake_pool", "lst"} and \
            str(risk_surface.get("cache_window") or "").lower() in {"epoch", "live"}:
        return ("redeem uses a fresh share rate", "cache_window in (epoch, live)")
    return None


def generate_hypotheses(record: dict[str, Any]) -> list[Hypothesis]:
    hs: list[Hypothesis] = []
    raw_surface = record.get("risk_surface")
    rs = raw_surface if isinstance(raw_surface, dict) else {}
    architecture = str(record.get("architecture") or "").lower()

    template = _architecture_template(record)
    if template:
        hs.append(_make(template[0], template[1], record))
    # Unknown/unsupported architectures must not receive a generic invariant
    # merely because an unrelated risk-surface field is present.
    if architecture in {"", "unknown", "bridge", "launchpad"}:
        return hs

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
    return hs
