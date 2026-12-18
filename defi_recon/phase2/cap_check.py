"""Limit / Cap Check — verify whether caps block the loop."""
from __future__ import annotations

from typing import Any


def _has_observable_cap_evidence(simulation: Any) -> bool:
    observed = simulation.get("observed", {}) if isinstance(simulation, dict) else getattr(simulation, "observed", {})
    evidence = simulation.get("evidence", []) if isinstance(simulation, dict) else getattr(simulation, "evidence", [])
    independent = (simulation.get("independent_validation", {}) if isinstance(simulation, dict)
                   else getattr(simulation, "independent_validation", {}))
    if not isinstance(observed, dict) or not observed:
        return False
    if not isinstance(evidence, list) or not evidence:
        return False
    if not isinstance(independent, dict) or independent.get("passed") is not True:
        return False
    observable_keys = {"cap_before", "cap_after", "cap_value", "amount", "state_diff",
                       "post_state", "account", "accounts", "transaction", "cap_exceeded"}
    return bool(observable_keys & set(observed))


def check_caps(record: dict[str, Any], simulation: Any = None) -> bool | None:
    """Return True if caps block the exploit, False if not, None if unknown."""
    if isinstance(simulation, dict):
        caps_bypassed = simulation.get("caps_bypassed")
        if caps_bypassed is None and isinstance(simulation.get("declared"), dict):
            caps_bypassed = simulation["declared"].get("caps_bypassed")
    else:
        caps_bypassed = getattr(simulation, "caps_bypassed", None)
        if caps_bypassed is None:
            declared = getattr(simulation, "declared", {})
            if isinstance(declared, dict):
                caps_bypassed = declared.get("caps_bypassed")
    if caps_bypassed is True and _has_observable_cap_evidence(simulation):
        return False
    if caps_bypassed is True:
        # A script declaration cannot be replaced by a static risk-surface
        # default; remain unknown until the fork exposes observable proof.
        return None
    if caps_bypassed is False:
        return True
    rs = record.get("risk_surface") or {}
    if rs.get("caps_per_tx") is True or rs.get("cooldown") is True:
        return True
    if rs.get("caps_per_tx") is False and rs.get("cooldown") is False:
        return False
    return None
