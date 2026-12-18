"""Precision scoring for deciding whether a candidate is ready for verification."""
from __future__ import annotations

import math
from typing import Any

from ..evidence import evidence_intelligence, evidence_source, is_usable_evidence


DEFAULT_PRECISION = {
    "verify_threshold": 60,
    "gates": {"evidence_quality_min": 0.5, "verifiability_min": 0.4},
}

_NON_EVIDENCE_STATUS = {"", "none", "empty", "unavailable", "error", "failed",
                        "inconclusive", "unsupported", "not_configured", "timeout",
                        "http_401", "http_404", "github_token_missing", "github_search_inconclusive"}
_MANUAL_SOURCES = {"manual_override", "manual", "protocol_map", "provenance"}


def _canonical_origin(value: Any) -> str | None:
    origin = str(value or "").strip().lower()
    if not origin or origin == "hypothesis" or origin in {"structured_enrichment", "manual"}:
        return "manual_override" if origin == "manual" else None
    if origin.startswith("rpc"):
        return "rpc"
    if origin in {"github", "github_oficial", "github_official", "solscan", "idl", "idl_catalog", "metaplex",
                  "otter_pda", "otter_verify_pda", "solscan_verification",
                  "solscan_idl", "manual_override"}:
        return origin
    return None


def _source_name(item: dict[str, Any]) -> str | None:
    source = evidence_source(item)
    return source or None


def _usable_evidence(item: Any) -> bool:
    return is_usable_evidence(item)


def _structured_hypothesis(candidate: dict[str, Any], risk: dict[str, Any]) -> dict[str, Any]:
    """Read explicit structured hypothesis fields without inventing proof."""
    sources = [candidate.get("hypothesis"), risk, candidate]

    def value(*keys: str) -> Any:
        for source in sources:
            if not isinstance(source, dict):
                continue
            for key in keys:
                current = source.get(key)
                if isinstance(current, str) and current.strip():
                    return current.strip()
        return None

    invariant = value("hypothesis_invariant", "invariant")
    reproduction = value("reproduction_method")
    refutation = value("refutation_criterion", "refutation")
    return {"invariant": invariant, "reproduction": reproduction, "refutation": refutation}


def _applicable_invariant(candidate: dict[str, Any], risk: dict[str, Any]) -> bool:
    architecture = str(candidate.get("architecture") or "").lower()
    if architecture in {"lending_cdp", "cdp_stable_lst"}:
        return any(key in risk for key in {
            "caps_per_tx", "cooldown", "oracle", "oracle_risk", "collateral_valuation_consistent",
            "share_accounting_consistent", "rate_derivation", "price_sources", "cache_window",
        })
    if architecture == "amm":
        return bool(risk)
    if architecture in {"stake_pool", "lst"}:
        return str(risk.get("cache_window") or "").lower() in {"epoch", "live"}
    if architecture == "bridge":
        return any(key in risk for key in {
            "attestation_consistent", "bridge_state_consistent", "cross_program_dependencies",
        })
    if architecture == "launchpad":
        return any(key in risk for key in {
            "liquidity_accounting_consistent", "launch_state_consistent", "pool_reserves",
            "reserves", "pool", "pool_accounts",
        })
    return False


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
    structured = _structured_hypothesis(candidate, risk)
    explicit_hypothesis = all(structured.values())
    simulation = candidate.get("simulation") or candidate.get("simulation_result") or {}
    if not isinstance(simulation, dict):
        simulation = {}
    local_simulation = (simulation.get("status") == "verified" and
                        simulation.get("fork") in {"local", "surfpool"})
    verifiability = min(1.0, (0.20 if programs else 0) + (0.10 if mints else 0) +
                        (0.10 if candidate.get("resolution") == "resolved" else 0) +
                        (0.10 if candidate.get("fork_accounts") else 0) +
                        (0.20 if _applicable_invariant(candidate, risk) else 0) +
                        (0.20 if explicit_hypothesis else 0) +
                        (0.30 if local_simulation else 0))
    # Identity/enrichment/fork inputs are prerequisites, not a reproduction.
    # Without either an explicit method+refutation pair or an executed local
    # simulation, the verification gate remains below its default minimum.
    if not (structured["reproduction"] and structured["refutation"]) and not local_simulation:
        verifiability = min(verifiability, 0.35)
    evidence_items = [item for item in evidence if _usable_evidence(item)]
    search_items = [item for item in (candidate.get("search_evidence") or []) if _usable_evidence(item)]
    program_items = []
    for program in programs:
        if isinstance(program, dict):
            program_items.extend(program.get("source_evidence") or [])
            program_items.extend(program.get("deployment_evidence") or [])
    program_items = [item for item in program_items if _usable_evidence(item)]
    direct_evidence = evidence_items + search_items + [item for item in program_items]
    evidence_intel = evidence_intelligence(direct_evidence)
    direct_sources = set()
    for item in direct_evidence:
        origin = _canonical_origin(_source_name(item))
        if not origin or origin == "manual_override":
            continue
        # A GitHub hit is independent only when the resolver explicitly
        # classified the repository as official. Unknown remains compatible;
        # an explicitly third-party result can never become direct.
        if origin == "github" and item.get("official_candidate") is False:
            continue
        direct_sources.add(origin)
    onchain_confirmed = ((candidate.get("onchain_observation") or {}).get("status")
                         == "confirmed_onchain")
    resolution_source = str(candidate.get("resolution_source") or "").strip().lower()
    independent_resolution = bool(resolution_source and
                                   resolution_source not in (_MANUAL_SOURCES | {"none", ""}) and
                                   any(_canonical_origin(_source_name(item)) ==
                                       _canonical_origin(resolution_source)
                                       for item in direct_evidence))
    if resolution_source == "github" and not any(
            isinstance(item, dict) and item.get("official_candidate") is True
            for item in search_items):
        independent_resolution = False
    if independent_resolution:
        canonical_resolution = _canonical_origin(resolution_source)
        if canonical_resolution:
            direct_sources.add(canonical_resolution)
    if any(isinstance(item, dict) and item.get("official_candidate") is True
           for item in search_items):
        direct_sources.discard("github")
        direct_sources.add("github_oficial")
    manual_basis = resolution_source in _MANUAL_SOURCES
    prior_origins = candidate.get("evidence_origins") or {}
    if isinstance(prior_origins, dict):
        prior_direct = prior_origins.get("direct") or []
        if isinstance(prior_direct, list):
            # Prior provenance is only a declaration. It cannot recreate
            # direct evidence without a current usable observation.
            direct_sources.update(origin for origin in (_canonical_origin(value) for value in prior_direct)
                                  if origin and origin != "manual_override" and origin in direct_sources)
        prior_inferred = prior_origins.get("inferred") or []
        if isinstance(prior_inferred, list) and "manual_override" in prior_inferred:
            manual_basis = True
    elif isinstance(prior_origins, list):
        prior_canonical = {_canonical_origin(value) for value in prior_origins}
        direct_sources.update(origin for origin in prior_canonical
                              if origin and origin != "manual_override" and origin in direct_sources)
        if "manual_override" in prior_canonical:
            manual_basis = True
    structured_enrichment = bool(candidate.get("architecture") not in (None, "", "unknown") and
                                  (risk or programs))
    evidence_quality = min(1.0, (0.3 if direct_sources else 0) +
                          min(0.35, 0.12 * len(documented)) +
                          (0.2 if search_items else 0) +
                          (0.15 if independent_resolution else 0) +
                          (0.15 if program_items else 0) +
                          (0.10 if structured_enrichment else 0) +
                          (0.05 if manual_basis else 0) +
                          (0.2 if onchain_confirmed else 0) +
                          (0.05 if evidence_intel["independent_artifact_count"] >= 2 else 0))

    evidence_basis = {
        "direct": sorted(direct_sources),
        "inferred": sorted(set((["structured_enrichment"] if structured_enrichment else []) +
                                (["manual_override"] if manual_basis else []))),
    }

    breakdown = {"exposure": round(exposure, 3), "attack_surface": round(attack_surface, 3),
                 "oracle_risk": round(oracle_risk, 3), "state_freshness": round(state_freshness, 3),
                 "accounting_risk": round(accounting_risk, 3), "verifiability": round(verifiability, 3),
                 "evidence_quality": round(evidence_quality, 3),
                 "evidence_intelligence": evidence_intel,
                 "explicit_hypothesis": 1.0 if explicit_hypothesis else 0.0,
                 "local_simulation": 1.0 if local_simulation else 0.0}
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
            "gates": gates, "gates_passed": gates_passed, "confidence": confidence,
            "evidence_basis": evidence_basis,
            "evidence_intelligence": evidence_intel,
            "evidence_origins": {"direct": sorted(direct_sources),
                                 "inferred": ["manual_override"] if manual_basis else []}}
