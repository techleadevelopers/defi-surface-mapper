"""Economic impact assessment after invariant verification."""
from __future__ import annotations

import math
from typing import Any

from .state import VALID_STATES


def _value(source: Any, key: str, default: Any = None) -> Any:
    if isinstance(source, dict):
        return source.get(key, default)
    return getattr(source, key, default)


def assess_economic_impact(finding: Any, candidate: Any) -> dict[str, Any]:
    """Classify economic impact without treating a positive gross PnL as proof."""
    simulation = _value(finding, "simulation", {}) or {}
    candidate_impact = _value(candidate, "economic_impact", {}) or {}
    economic_details = _value(simulation, "economic", {}) or {}
    if not isinstance(economic_details, dict):
        economic_details = {}
    # Executor-observed economics are authoritative.  Legacy top-level fields
    # remain readable for reporting, but cannot complete the economic gate.
    pnl = economic_details.get("pnl_usd")
    if pnl is None:
        pnl = _value(simulation, "pnl_usd", None)
    fees = economic_details.get("fees_costs_usd")
    if fees is None:
        fees = _value(simulation, "fees_costs_usd", None)
    exposure = _value(simulation, "exposure_usd", None)
    if exposure is None:
        exposure = _value(candidate, "exposure_usd", _value(candidate_impact, "exposure_usd", 0))
    try:
        pnl = float(pnl) if pnl is not None else None
        fees = float(fees) if fees is not None else None
    except (TypeError, ValueError):
        pnl, fees = None, None
    if pnl is not None and not math.isfinite(pnl):
        pnl = None
    if fees is not None and not math.isfinite(fees):
        fees = None
    cost_values = {}
    for key in ("slippage_usd", "capital_usd"):
        value = economic_details.get(key)
        try:
            value = float(value) if value is not None else None
        except (TypeError, ValueError):
            value = None
        cost_values[key] = value if value is not None and math.isfinite(value) else None
    units = economic_details.get("units", "USD")
    units_valid = isinstance(units, str) and units.upper() == "USD"
    economic_complete = units_valid and all(value is not None for value in cost_values.values()) and fees is not None
    net = ((pnl - fees - cost_values["slippage_usd"] - cost_values["capital_usd"])
           if pnl is not None and economic_complete else None)
    reproduction = _value(finding, "reproduction", None)
    if reproduction is None:
        reproduction = _value(simulation, "reproduction", None)
    state = _value(finding, "state", "candidate")
    if state not in VALID_STATES:
        state = "candidate"
    if reproduction is None:
        reproduction = False
    artificial = _value(finding, "artificial_conditions", None)
    if artificial is None:
        artificial = _value(simulation, "artificial_conditions", None)
    if artificial is None:
        artificial = _value(candidate, "artificial_conditions", None)
    verification_complete = _value(finding, "verification_complete", None)
    validation_flags = (
        _value(simulation, "economic_validation", None) or
        _value(finding, "economic_validation", None) or {}
    )
    data_source = _value(simulation, "data_source", None)
    reference_only = bool(_value(simulation, "reference_only", False))
    observed = _value(simulation, "observed_state", None) or _value(simulation, "observed", {})
    evidence = _value(simulation, "simulation_evidence", None) or _value(simulation, "evidence", [])
    evidence_complete = isinstance(observed, dict) and bool(observed) and bool(evidence)
    # Every promoted result needs the complete cost model.  Gross PnL minus
    # fees is insufficient for both lending and other architectures.
    if isinstance(validation_flags, dict) and any(
            validation_flags.get(key) is False
            for key in ("units_valid", "slippage_valid", "costs_valid", "state_match")):
        verification_complete = False
    invariant_verified = state in {"verified_invariant", "economic_impact_confirmed", "confirmed"}
    result_state = "verified_invariant" if invariant_verified else "candidate"
    independent = _value(simulation, "independent_validation", {}) or {}
    independent_passed = (isinstance(independent, dict) and independent.get("passed") is True)
    if (invariant_verified and verification_complete is not False and reproduction and
            net is not None and net > 0 and artificial is False and economic_complete and
            data_source != "synthetic_fixture" and not reference_only and evidence_complete and
            independent_passed):
        result_state = "economic_impact_confirmed"
    return {
        "asset": _value(candidate, "asset", _value(candidate, "protocol", "unknown")),
        "exposure_usd": exposure,
        "pnl_usd": pnl,
        "fees_costs_usd": fees,
        "net_usd": net,
        "reproduction": bool(reproduction),
        "artificial_conditions": artificial,
        "verification_complete": verification_complete,
        "state": result_state,
        "data_source": data_source,
        "reference_only": reference_only,
        "evidence_complete": evidence_complete,
        "economic": economic_details,
        "economic_complete": economic_complete,
        "units_valid": units_valid,
        "independent_validation": independent,
    }
