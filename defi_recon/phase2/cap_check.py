"""Limit / Cap Check — verify whether caps block the loop."""
from __future__ import annotations

from typing import Any


def check_caps(record: dict[str, Any], simulation: Any = None) -> bool | None:
    """Return True if caps block the exploit, False if not, None if unknown."""
    if isinstance(simulation, dict):
        caps_bypassed = simulation.get("caps_bypassed")
    else:
        caps_bypassed = getattr(simulation, "caps_bypassed", None)
    if caps_bypassed is True:
        return False
    if caps_bypassed is False:
        return True
    rs = record.get("risk_surface") or {}
    if rs.get("caps_per_tx") is True or rs.get("cooldown") is True:
        return True
    if rs.get("caps_per_tx") is False and rs.get("cooldown") is False:
        return False
    return None
