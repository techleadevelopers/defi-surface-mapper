"""Deterministic research scheduling for recon candidates."""
from __future__ import annotations

from typing import Any


def _number(candidate: dict[str, Any], key: str, default: float = 0.0) -> float:
    value = candidate.get(key)
    if value is None:
        value = (candidate.get("precision_breakdown") or {}).get(key, default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def assign_priority(candidate: dict[str, Any]) -> dict[str, Any]:
    resolution = str(candidate.get("resolution") or "").lower()
    architecture = str(candidate.get("architecture") or "").lower()
    evidence = _number(candidate, "evidence_quality")
    exposure = _number(candidate, "exposure")
    verifiability = _number(candidate, "verifiability")
    novelty = _number(candidate, "novelty", 0.5)
    failures = _number(candidate, "failure_history")
    cost = candidate.get("cost_estimate")
    if cost is None:
        cost = "high" if architecture in {"unknown", "", "financial"} else "medium"
    if resolution == "unresolved" or architecture in {"unknown", ""} or candidate.get("source_status") == "unavailable":
        return {"priority": "P3", "queue": "unresolved", "cost_estimate": cost,
                "reason": "identity or layout remains unresolved"}
    if verifiability < 0.2 or failures >= 3:
        return {"priority": "P3", "queue": "unresolved", "cost_estimate": cost,
                "reason": "verification evidence is unavailable or repeatedly failed"}
    if evidence >= 0.6 and exposure >= 0.6 and verifiability >= 0.5 and failures < 3:
        return {"priority": "P1", "queue": "priority", "cost_estimate": cost,
                "reason": "strong evidence and relevant economic exposure"}
    if novelty >= 0.4 or evidence >= 0.3 or exposure >= 0.3:
        return {"priority": "P2", "queue": "research", "cost_estimate": cost,
                "reason": "interesting candidate needs additional evidence or reproduction"}
    return {"priority": "P3", "queue": "unresolved", "cost_estimate": cost,
            "reason": "insufficient evidence and exposure"}
