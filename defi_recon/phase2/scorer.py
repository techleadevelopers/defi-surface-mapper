"""Risk Scorer — turn simulation + caps into severity and exploitable flag."""
from __future__ import annotations

from typing import Any

from ..models import FindingRecord, SimulationResult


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
    sev = severity_from_pnl(sim.pnl_usd, sim.pool_impact_pct, cfg) if exploitable else "info"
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
    )