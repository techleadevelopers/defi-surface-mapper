"""Precision scoring for deciding whether a candidate is ready for verification."""
from __future__ import annotations

import math
from typing import Any


DEFAULT_PRECISION = {
    "verify_threshold": 60,
    "gates": {"evidence_quality_min": 0.5, "verifiability_min": 0.4},
}


def _config(env: dict[str, Any] | None) -> dict[str, Any]:
    value = env or {}
    if "phase1" in value:
        value = value.get("phase1", {}).get("precision", {})
    raw_threshold = value.get("verify_threshold", DEFAULT_PRECISION["verify_threshold"])
    raw_gates = value.get("gates") or {}
    threshold_valid = (isinstance(raw_threshold, (int, float)) and
                       not isinstance(raw_threshold, bool) and math.isfinite(float(raw_threshold)) and
                       0 <= float(raw_threshold) <= 100)
    gate_values = {}
    gates_valid = True
    for name, default in DEFAULT_PRECISION["gates"].items():
        raw = raw_gates.get(name, default)
        valid = (isinstance(raw, (int, float)) and not isinstance(raw, bool) and
                 math.isfinite(float(raw)) and 0 <= float(raw) <= 1)
        gates_valid = gates_valid and valid
        gate_values[name] = float(raw) if valid else default
    return {"verify_threshold": float(raw_threshold) if threshold_valid else DEFAULT_PRECISION["verify_threshold"],
            "gates": gate_values, "configuration_valid": threshold_valid and gates_valid}


def score_precision(candidate: dict[str, Any], env: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return an explainable 0-100 score and independent readiness gates."""
    cfg = _config(env)
    risk = candidate.get("risk_surface") or {}
    documented = [item for item in (candidate.get("documented_vulnerabilities") or [])
                  if isinstance(item, dict) and item.get("evidence_status") == "cited"
                  and item.get("confirmation") == "confirmed"]
    evidence = candidate.get("evidence") or []
    programs = candidate.get("programs") or []
    mints = candidate.get("mints") or []

    exposure = 0.9 if candidate.get("architecture") in {"amm", "cdp_stable_lst", "stake_pool", "lst", "financial"} else 0.25
    attack_surface = min(1.0, (sum(bool(risk.get(key)) for key in (
        "price_sources", "cache_window", "rate_derivation", "caps_per_tx",
        "collateral_valuation_consistent", "liquidity_accounting_consistent")) / 4) +
        (0.2 if candidate.get("cross_program_dependencies") else 0))
    oracle_risk = min(1.0, (0.45 if len(risk.get("price_sources") or []) > 1 else 0) +
                      (0.35 if risk.get("cache_window") not in (None, "", "none", "block") else 0) +
                      (0.2 if risk.get("oracle") or risk.get("oracle_risk") else 0))
    freshness = candidate.get("state_freshness") or risk.get("state_freshness") or {}
    if freshness.get("status") == "unavailable":
        state_freshness = 0.0
    elif freshness.get("status") == "observed":
        age_slots = freshness.get("age_slots")
        try:
            age_slots = float(age_slots) if age_slots is not None else None
        except (TypeError, ValueError):
            age_slots = None
        state_freshness = (max(0.0, 1.0 - (age_slots / 100.0))
                           if age_slots is not None and math.isfinite(age_slots) else 0.0)
    else:
        state_freshness = 0.8 if risk.get("cache_window") not in (None, "", "none", "block") else 0.2
    accounting_risk = min(1.0, 0.4 * sum(risk.get(key) is False for key in (
        "share_accounting_consistent", "collateral_valuation_consistent",
        "liquidity_accounting_consistent")) + (0.3 if risk.get("rate_derivation") else 0))
    verifiability = min(1.0, (0.35 if programs else 0) + (0.15 if mints else 0) +
                        (0.25 if candidate.get("resolution") == "resolved" else 0) +
                        (0.25 if candidate.get("fork_accounts") else 0))
    direct_evidence = [item for item in evidence if isinstance(item, dict)
                       and item.get("source") not in (None, "hypothesis")]
    onchain_confirmed = ((candidate.get("onchain_observation") or {}).get("status")
                         == "confirmed_onchain")
    evidence_quality = min(1.0, (0.3 if direct_evidence else 0) +
                          min(0.35, 0.12 * len(documented)) +
                          (0.2 if candidate.get("search_evidence") else 0) +
                          (0.2 if onchain_confirmed else 0))

    breakdown = {"exposure": round(exposure, 3), "attack_surface": round(attack_surface, 3),
                 "oracle_risk": round(oracle_risk, 3), "state_freshness": round(state_freshness, 3),
                 "accounting_risk": round(accounting_risk, 3), "verifiability": round(verifiability, 3),
                 "evidence_quality": round(evidence_quality, 3)}
    score = round(100 * (0.18 * exposure + 0.18 * attack_surface + 0.16 * oracle_risk +
                         0.12 * state_freshness + 0.14 * accounting_risk +
                         0.12 * verifiability + 0.10 * evidence_quality))
    gates = [{"name": "evidence_quality", "value": evidence_quality,
              "minimum": cfg["gates"]["evidence_quality_min"],
              "passed": evidence_quality >= cfg["gates"]["evidence_quality_min"]},
             {"name": "verifiability", "value": verifiability,
              "minimum": cfg["gates"]["verifiability_min"],
              "passed": verifiability >= cfg["gates"]["verifiability_min"]}]
    if not cfg["configuration_valid"]:
        gates.append({"name": "configuration", "value": False, "minimum": True,
                      "passed": False, "reason": "invalid_precision_configuration"})
    gates_passed = all(gate["passed"] for gate in gates)
    if gates_passed and score >= cfg["verify_threshold"]:
        confidence = "high"
    elif evidence_quality >= 0.3 or verifiability >= 0.3:
        confidence = "medium"
    else:
        confidence = "low"
    return {"precision_score": max(0, min(100, score)), "precision_breakdown": breakdown,
            "gates": gates, "gates_passed": gates_passed, "confidence": confidence}
