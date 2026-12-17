"""Risk Scorer — turn simulation + caps into severity and exploitable flag."""
from __future__ import annotations

from typing import Any

from ..models import FindingRecord, SimulationResult
from ..phase1.source_intel import build_documented_vulnerabilities


def score_documented_vulnerabilities(record: dict[str, Any], cfg: dict) -> tuple[int, list[dict[str, Any]]]:
    docs = build_documented_vulnerabilities(record)
    weights = cfg.get("phase2", {}).get("documented_vulnerabilities", {})
    exploited_weight = weights.get("documented_and_exploited", 50)
    unfixed_weight = weights.get("documented_unfixed_with_detector", 30)
    score = 0
    for doc in docs:
        if doc["evidence_status"] == "unverified_mention":
            continue
        if doc["status"] == "documented_and_exploited":
            score += exploited_weight
        elif doc["status"] == "documented_unfixed" and doc["confirmation"] == "confirmed":
            score += unfixed_weight
    return min(100, score), docs


def severity_from_pnl(pnl_usd: float | None, pool_impact_pct: float | None, cfg: dict) -> str:
    s = cfg.get("phase2", {}).get("severity", {})
    crit = s.get("critical_pool_impact_pct", 50)
    high = s.get("high_pool_impact_pct", 10)
    if pool_impact_pct is not None:
        if pool_impact_pct >= crit:
            return "critical"
        if pool_impact_pct >= high:
            return "high"
    if pnl_usd and pnl_usd > 0:
        return "medium"
    return "info"


def finalize_finding(record: dict[str, Any], hypotheses: list[str], evidence: list[dict[str, Any]],
                     sim: SimulationResult, caps_block: bool | None, cfg: dict) -> FindingRecord:
    exploitable = bool(
        (sim.pnl_usd or 0) > 0
        and caps_block is False
        and (record.get("risk_surface", {}).get("cache_window") not in (None, "none", "block"))
    )
    documented_score, documented = score_documented_vulnerabilities(record, cfg)
    contradictions = [{"type": "documented_vs_detector",
                       "reason": "audit says fixed, on-chain still shows pattern",
                       "matched_risk_surface": doc["matched_risk_surface"]}
                      for doc in documented if doc["contradiction"]]
    documented_score = min(100, documented_score + len(contradictions) *
                           cfg.get("phase2", {}).get("documented_vulnerabilities", {})
                           .get("documented_fixed_detector_contradiction", 15))
    sev = severity_from_pnl(sim.pnl_usd, sim.pool_impact_pct, cfg) if exploitable else "info"
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for doc in documented:
        if doc["status"] == "documented_and_exploited" and doc["evidence_status"] == "cited":
            current = doc.get("severity_current", "high").lower()
            if severity_rank.get(current, 0) >= severity_rank.get("critical", 4):
                sev = "critical"
            elif severity_rank.get(sev, 0) < severity_rank.get("high", 3):
                sev = "high"
    return FindingRecord(
        protocol_id=record.get("id", "unknown"),
        hypothesis=hypotheses[0] if hypotheses else "n/a",
        evidence=evidence,
        simulation=sim,
        limits_bypassed=(caps_block is False),
        severity=sev,
        exploitable=exploitable,
        remediation=record.get("remediation", "use live rate everywhere; cap redeem per tx; pause on rate divergence"),
        references=[a.get("auditor", "") for a in record.get("audit", []) if a.get("auditor")],
        documented_vulnerabilities=documented,
        documented_risk_score=documented_score,
        contradictions=contradictions,
    )
