"""Static Analysis — look for evidence in verified source or case notes."""
from __future__ import annotations

from typing import Any


def analyze_static(record: dict[str, Any], hypotheses: list[Any]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []

    for a in record.get("audit", []):
        finding = (a.get("finding") or "").lower()
        sev = (a.get("severity") or "").lower()
        if ("price" in finding or "lst" in finding or "stale" in finding) and not a.get("remediated"):
            evidence.append({
                "source": "audit",
                "auditor": a.get("auditor"),
                "date": a.get("date"),
                "finding": a.get("finding"),
                "severity": a.get("severity"),
                "note": "audit finding not remediated",
            })
    for h in hypotheses:
        evidence.append({"source": "hypothesis", "text": str(h)})
    return evidence
