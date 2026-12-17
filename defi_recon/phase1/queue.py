"""Audit Queue — score and prioritize into Phase 2."""
from __future__ import annotations

from typing import Any

from ..models import ReconRecord, RiskSurface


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


def route_to_queue(score: int, cfg: dict) -> str:
    threshold = cfg.get("phase1", {}).get("risk_queue", {}).get("threshold", 60)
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
        rec["queue"] = "inventory" if token_only or low_confidence else route_to_queue(score, cfg)
        out.append(ReconRecord(
            id=rec.get("id", "unknown"),
            discovered_at=rec.get("discovered_at", ""),
            discovery_source=rec.get("discovery_source", "manual"),
            mints=rec.get("mints", []),
            programs=rec.get("programs", []),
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
            resolution_reason=rec.get("resolution_reason"),
            repo_url=rec.get("repo_url"),
            search_evidence=rec.get("search_evidence", []),
            discovery_source_mode=rec.get("discovery_source_mode"),
            low_confidence=bool(rec.get("low_confidence", False)),
            discovery_diagnostics=rec.get("discovery_diagnostics", []),
            fork_accounts=rec.get("fork_accounts", []),
            simulation_script=rec.get("simulation_script"),
        ))
    return out
