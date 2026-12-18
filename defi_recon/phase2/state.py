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
# Kept as a backwards-compatible input/transition target for old JSONL
# consumers. The verification flow never emits it; new findings use the
# explicit economic_impact_confirmed state.
DEPRECATED_STATES = {"confirmed"}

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
    if target in {"economic_impact_confirmed", "confirmed"}:
        net_usd = evidence.get("net_usd")
        try:
            net_positive = float(net_usd) > 0
        except (TypeError, ValueError):
            net_positive = False
        if not (evidence.get("invariant_verified") and
                evidence.get("economic_impact_confirmed") and
                evidence.get("reproduction") is True and
                net_positive and evidence.get("artificial_conditions") is False):
            raise ValueError(
                "economic confirmation requires invariant, reproduction, positive net_usd, "
                "and artificial_conditions=False"
            )
    if target == "rejected" and not evidence.get("rejection_evidence"):
        raise ValueError("rejected requires rejection evidence")
    if target == "inconclusive" and not evidence.get("inconclusive_reason"):
        raise ValueError("inconclusive requires an explicit reason")
    return target
