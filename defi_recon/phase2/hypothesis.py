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


def _make(text: str, invariant: str | None, record: dict[str, Any],
          default_reproduction: str | None = None,
          default_refutation: str | None = None) -> Hypothesis:
    if not invariant:
        return Hypothesis(text=text, quality=0.0)
    preconditions = ["target account state is available"]
    if record.get("fork_accounts"):
        preconditions.append("fork accounts are reproducibly cloned")
    reproduction = _structured_value(record, "reproduction_method") or default_reproduction
    refutation = _structured_value(record, "refutation_criterion") or default_refutation
    return Hypothesis(text=text, invariant=invariant, preconditions=preconditions,
                      expected_outcome=f"{invariant} remains true after the operation",
                      reproduction_method=reproduction, refutation_criterion=refutation,
                      quality=1.0)


def _architecture_template(record: dict[str, Any]) -> tuple[str, str, str, str] | None:
    architecture = str(record.get("architecture") or "").lower()
    raw_surface = record.get("risk_surface")
    risk_surface = raw_surface if isinstance(raw_surface, dict) else {}
    lending_fields = {
        "caps_per_tx", "cooldown", "oracle", "oracle_risk",
        "collateral_valuation_consistent", "share_accounting_consistent",
        "rate_derivation", "price_sources", "cache_window",
    }
    if architecture in {"lending_cdp", "cdp_stable_lst"} and \
            any(key in risk_surface for key in lending_fields):
        return ("collateral valuation can diverge from the trusted oracle",
                "collateral_valuation_consistent == True",
                "local fork: oracle/LTV manipulation, compare collateral valuation vs invariant",
                "if invariant holds under simulation, refuted")
    if architecture == "amm" and risk_surface:
        return ("pool reserve accounting can diverge from token balances",
                "liquidity_accounting_consistent == True",
                "local fork: perturb pool balances/reserves, compare liquidity accounting vs invariant",
                "if invariant holds under simulation, refuted")
    if architecture in {"stake_pool", "lst"} and \
            str(risk_surface.get("cache_window") or "").lower() in {"epoch", "live"}:
        return ("redeem uses a fresh share rate", "cache_window in (epoch, live)",
                "local fork: exercise redeem with the current share rate",
                "if invariant holds under simulation, refuted")
    if architecture == "bridge":
        if "attestation_consistent" in risk_surface:
            invariant = "attestation_consistent == True"
        elif "bridge_state_consistent" in risk_surface or risk_surface.get("cross_program_dependencies"):
            invariant = "bridge_state_consistent == True"
        else:
            invariant = None
        if invariant:
            return ("bridge attestation/state can diverge across programs", invariant,
                    "local fork: replay attestation and message state across bridge programs",
                    "if invariant holds under simulation, refuted")
    if architecture == "launchpad":
        if "liquidity_accounting_consistent" in risk_surface:
            invariant = "liquidity_accounting_consistent == True"
        elif "launch_state_consistent" in risk_surface or any(
                key in risk_surface for key in ("pool_reserves", "reserves", "pool", "pool_accounts")):
            invariant = "launch_state_consistent == True"
        else:
            invariant = None
        if invariant:
            return ("launch pool/state accounting can diverge from token balances", invariant,
                    "local fork: exercise launch liquidity and compare pool/state accounting",
                    "if invariant holds under simulation, refuted")
    return None


def generate_hypotheses(record: dict[str, Any]) -> list[Hypothesis]:
    hs: list[Hypothesis] = []
    raw_surface = record.get("risk_surface")
    rs = raw_surface if isinstance(raw_surface, dict) else {}
    architecture = str(record.get("architecture") or "").lower()

    if architecture in {"token", "token_contract", "stablecoin", "meme"}:
        hylo_stablecoin = str(record.get("protocol") or "").lower() == "hylo"
        if (architecture == "stablecoin" or hylo_stablecoin) \
                and str(rs.get("cache_window") or "").lower() == "epoch" \
                and len(rs.get("price_sources") or []) >= 2:
            hs.append(_make(
                "stablecoin mint/redeem paths can mix live and epoch-stored prices",
                "price_sources_are_consistent == True and cache_window_is_fresh == True",
                record,
                "local fork: replay the researched donation/flash-liquidity price-gap sequence",
                "if live and stored prices remain equivalent in observed state, refuted"))
        analysis = record.get("contract_analysis") or {}
        surfaces = analysis.get("surfaces") if isinstance(analysis, dict) else {}
        if surfaces.get("minting") or surfaces.get("burning"):
            hs.append(_make("token supply can change outside the intended authorization path",
                            "supply_changes_require_authorized_signer == True", record))
        if surfaces.get("authority") or surfaces.get("upgrades"):
            hs.append(_make("privileged token controls can bypass documented governance",
                            "privileged_controls_are_constrained == True", record))
        if surfaces.get("fees"):
            hs.append(_make("fee or tax accounting can diverge from recipient and user balances",
                            "fee_accounting_is_consistent == True", record))
        if surfaces.get("freeze_pause"):
            hs.append(_make("freeze/pause controls can selectively block or seize balances",
                            "balance_controls_are_policy_consistent == True", record))
        if surfaces.get("flash_liquidity") or surfaces.get("oracle_pricing") or surfaces.get("collateral"):
            hs.append(_make("temporary liquidity or stale valuation can bypass token risk controls",
                            "valuation_and_atomicity_controls_hold == True", record,
                            "local fork: replay the researched token/flash/oracle sequence",
                            "if observed balances and invariant remain consistent, refuted"))
        return hs

    template = _architecture_template(record)
    if template:
        hs.append(_make(template[0], template[1], record,
                        default_reproduction=template[2],
                        default_refutation=template[3]))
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
