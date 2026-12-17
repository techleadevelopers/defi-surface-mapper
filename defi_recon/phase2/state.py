"""Deterministic finding state transitions.

State changes are explicit and evidence-gated.  This module intentionally does
not infer proof from a score, a hypothesis, or a provider mention.
"""
from __future__ import annotations

from typing import Any

VALID_STATES = {
    "candidate", "verified_invariant", "economic_impact_confirmed", "confirmed",
    "rejected", "inconclusive",
}

_FORWARD = {
    "candidate": {"candidate", "verified_invariant", "rejected", "inconclusive"},
    "verified_invariant": {"verified_invariant", "economic_impact_confirmed",
                           "confirmed", "rejected", "inconclusive"},
    "economic_impact_confirmed": {"economic_impact_confirmed", "confirmed",
                                   "rejected", "inconclusive"},
    "confirmed": {"confirmed", "rejected"},
    "rejected": {"rejected", "candidate"},
    "inconclusive": {"inconclusive", "candidate", "rejected"},
}


def transition_state(current: str, target: str, evidence: dict[str, Any] | None = None) -> str:
    """Return ``target`` only when its transition and proof requirements pass."""
    evidence = evidence or {}
    if current not in VALID_STATES or target not in VALID_STATES:
        raise ValueError("unknown finding state")
    if target not in _FORWARD[current]:
        raise ValueError(f"invalid state transition: {current} -> {target}")
    if target == "verified_invariant" and not evidence.get("invariant_verified"):
        raise ValueError("verified_invariant requires verified invariant evidence")
    if target in {"economic_impact_confirmed", "confirmed"} and not (
            evidence.get("invariant_verified") and evidence.get("economic_impact_confirmed")):
        raise ValueError("confirmation requires technical and economic evidence")
    if target == "rejected" and not evidence.get("rejection_evidence"):
        raise ValueError("rejected requires rejection evidence")
    if target == "inconclusive" and not evidence.get("inconclusive_reason"):
        raise ValueError("inconclusive requires an explicit reason")
    return target
