"""Audit Queue — score and prioritize into Phase 2."""
from __future__ import annotations

from typing import Any

from ..models import ReconRecord, RiskSurface
from .precision import score_precision
from .scheduler import assign_priority


def score_risk(record: dict[str, Any], cfg: dict) -> int:
    s = 0
    rs = record.get("risk_surface") or {}
    w = cfg.get("phase1", {}).get("scoring", {})

    if len(rs.get("price_sources") or []) > 1:
        s += w.get("duplicate_price_source", 30)
    cw = (rs.get("cache_window") or "").lower()
    if cw and cw not in ("none", "0", "block"):
        s += w.get("cache_window_gt_block", 20)
    rd = (rs.get("rate_derivation") or "").lower()
    if "lamports" in rd or "donation" in rd or "shares" in rd:
        s += w.get("inflatable_rate", 20)
    if rs.get("caps_per_tx") is False:
        s += w.get("no_cap_per_tx", 15)

    for a in record.get("audit", []):
        sev = (a.get("severity") or "").lower()
        if not a.get("remediated") and ("low" in sev or "info" in sev or "price" in (a.get("finding") or "").lower()):
            s += w.get("unmitigated_audit_finding", 20)
            break

    if record.get("public_incidents"):
        s += w.get("recent_incident", 10)

    if record.get("risk_surface") and not record.get("programs"):
        s += w.get("unverified_or_unaudited", 10)

    if rs.get("caps_per_tx") is True and rs.get("cooldown") is True:
        s += w.get("robust_cap_cooldown", -20)
    if rs.get("pausable") is True and rs.get("loss_absorber"):
        s += w.get("pausable_with_insurance", -15)

    return max(0, min(100, s))


def route_to_queue(score: int, cfg: dict, precision: dict[str, Any] | None = None) -> str:
    threshold = cfg.get("phase1", {}).get("risk_queue", {}).get("threshold", 60)
    if precision is not None:
        precision_cfg = cfg.get("phase1", {}).get("precision", {})
        precision_threshold = precision_cfg.get("verify_threshold", 60)
        if precision.get("gates_passed") and precision.get("precision_score", 0) >= precision_threshold:
            return "verify"
        return "research" if score >= threshold else "inventory"
    return "verify" if score >= threshold else "inventory"


def apply_queue(records: list[dict[str, Any]], cfg: dict) -> list[ReconRecord]:
    out: list[ReconRecord] = []
    for rec in records:
        token_only = rec.get("architecture") == "token_only"
        low_confidence = bool(rec.get("low_confidence", False))
        score = 0 if token_only else score_risk(rec, cfg)
        if rec.get("resolution") == "resolved" and rec.get("architecture") not in ("token_only", "unknown"):
            score = max(score, cfg.get("phase1", {}).get("risk_queue", {}).get("threshold", 60))
        rec["risk_score"] = score
        precision = rec.get("precision") or score_precision(rec, cfg)
        rec.update(precision)
        scheduling = assign_priority(rec)
        rec["scheduler_priority"] = scheduling["priority"]
        rec["scheduler_queue"] = scheduling["queue"]
        rec["scheduler_cost"] = scheduling["cost_estimate"]
        rec["scheduler_reason"] = scheduling["reason"]
        precision_enabled = "precision" in cfg.get("phase1", {}) or "precision" in rec
        # A manual override is an explicit operator decision to enter verify.
        # Preserve it after enrichment/scoring; otherwise the normal router
        # can silently turn the override back into research/inventory.
        forced_queue = rec.get("_manual_override_queue")
        rec["queue"] = forced_queue if forced_queue == "verify" else (
            "inventory" if token_only or low_confidence else route_to_queue(
                score, cfg, precision if precision_enabled else None))
        out.append(ReconRecord(
            id=rec.get("id", "unknown"),
            discovered_at=rec.get("discovered_at", ""),
            discovery_source=rec.get("discovery_source", "manual"),
            mints=rec.get("mints", []),
            programs=rec.get("programs", []),
            program_ids=list(dict.fromkeys(
                [item.get("program_id") or item.get("id") for item in rec.get("programs", [])
                 if isinstance(item, dict) and (item.get("program_id") or item.get("id"))] +
                [item for item in (rec.get("program_ids") or []) if isinstance(item, str) and item])),
            pools=rec.get("pools", []),
            architecture=rec.get("architecture", "unknown"),
            risk_surface=RiskSurface(**rec.get("risk_surface", {})) if isinstance(rec.get("risk_surface"), dict) else RiskSurface(),
            audit=rec.get("audit", []),
            public_incidents=rec.get("public_incidents", []),
            risk_score=score,
            queue=rec["queue"],
            relationships=rec.get("relationships", []),
            discovery_provenance=rec.get("discovery_provenance", []),
            documented_vulnerabilities=rec.get("documented_vulnerabilities", []),
            incident_providers=rec.get("incident_providers", []),
            unverified_mentions=rec.get("unverified_mentions", []),
            candidate_kind=rec.get("candidate_kind"),
            discovered_slot=rec.get("discovered_slot"),
            protocol=rec.get("protocol"),
            resolution=rec.get("resolution"),
            resolution_source=rec.get("resolution_source"),
            resolution_evidence=bool(rec.get("resolution_evidence", False)),
            resolution_reason=rec.get("resolution_reason"),
            repo_url=rec.get("repo_url"),
            source_repo_url=rec.get("source_repo_url"),
            idl_url=rec.get("idl_url"),
            idl_repo_url=rec.get("idl_repo_url"),
            artifact_source=rec.get("artifact_source"),
            idl=rec.get("idl", {}),
            source_snapshot=rec.get("source_snapshot", {}),
            contract_analysis=rec.get("contract_analysis", {}),
            search_evidence=rec.get("search_evidence", []),
            discovery_source_mode=rec.get("discovery_source_mode"),
            low_confidence=bool(rec.get("low_confidence", False)),
            discovery_diagnostics=rec.get("discovery_diagnostics", []),
            fork_accounts=rec.get("fork_accounts", []),
            fork_accounts_reason=rec.get("fork_accounts_reason"),
            simulation_script=rec.get("simulation_script"),
            precision_score=rec.get("precision_score", 0),
            precision_breakdown=rec.get("precision_breakdown", {}),
            precision_gates=rec.get("gates", rec.get("precision_gates", [])),
            evidence_basis=rec.get("evidence_basis", {}),
            evidence_origins=rec.get("evidence_origins", {}),
            gates_passed=bool(rec.get("gates_passed", False)),
            confidence=rec.get("confidence", "low"),
            dependency_graph=rec.get("dependency_graph", {}),
            risk_correlation=rec.get("risk_correlation", []),
            temporal_state=rec.get("temporal_state", {}),
            temporal_anomalies=rec.get("temporal_anomalies", []),
            state_freshness=rec.get("state_freshness", {}),
            scheduler_priority=rec.get("scheduler_priority", "P3"),
            scheduler_queue=rec.get("scheduler_queue", "unresolved"),
            scheduler_cost=rec.get("scheduler_cost", "unknown"),
        ))
    return out
