"""Risk Scorer — turn simulation + caps into severity and exploitable flag."""
from __future__ import annotations

from typing import Any

from ..evidence import evidence_source, is_usable_evidence
from ..models import FindingRecord, SimulationResult, verification_level_for_simulation
from ..phase1.source_intel import build_documented_vulnerabilities
from ..phase1.onchain_binding import canonical_hash
from .economic import assess_economic_impact
from .state import transition_state


_EVIDENCE_ORIGINS = {"github", "github_oficial", "github_official", "solscan", "idl", "idl_catalog", "metaplex",
                     "otter_pda", "otter_verify_pda", "solscan_verification",
                     "solscan_idl", "manual_override", "rpc"}
_EVIDENCE_FAILURES = {"", "none", "empty", "unavailable", "error", "failed",
                      "inconclusive", "unsupported", "not_configured", "timeout",
                      "http_401", "http_404", "github_token_missing", "github_search_inconclusive"}


def _canonical_evidence_origin(value: Any) -> str | None:
    origin = str(value or "").strip().lower()
    if origin.startswith("rpc"):
        return "rpc"
    if origin in _EVIDENCE_ORIGINS:
        return origin
    return None


def _record_evidence_provenance(record: dict[str, Any]) -> tuple[str | None, list[str]]:
    """Return finding-level provenance; hypotheses are never evidence origins."""
    origins: set[str] = set()
    inferred_only: set[str] = set()
    successful_origins: set[str] = set()

    def add_observation(item: dict[str, Any]) -> None:
        if not is_usable_evidence(item):
            return
        origin = _canonical_evidence_origin(evidence_source(item))
        if not origin:
            return
        if origin == "github" and item.get("official_candidate") is False:
            # A known third-party result is traceable inferred context, never
            # independent direct proof; payload is not required for that label.
            origins.add(origin)
            inferred_only.add(origin)
            return
        successful_origins.add(origin)
        if origin != "manual_override":
            origins.add(origin)
        if item.get("official_candidate") is True:
            origins.discard("github")
            origins.add("github_oficial")
            successful_origins.add("github_oficial")
    basis_payload = record.get("evidence_origins") or {}
    if isinstance(basis_payload, dict):
        direct_values = basis_payload.get("direct") or []
        inferred_values = basis_payload.get("inferred") or []
        direct_values = direct_values if isinstance(direct_values, list) else [direct_values]
        inferred_values = inferred_values if isinstance(inferred_values, list) else [inferred_values]
        values = direct_values + inferred_values
    elif isinstance(basis_payload, list):
        values = basis_payload
    else:
        values = []
    declared_origins = {_canonical_evidence_origin(value) for value in values}
    declared_origins.discard(None)
    if str(record.get("resolution_source") or "").lower() == "manual_override":
        origins.add("manual_override")

    all_evidence = list(record.get("evidence") or []) + list(record.get("search_evidence") or [])
    for item in all_evidence:
        if not isinstance(item, dict):
            continue
        add_observation(item)
    for program in record.get("programs") or []:
        if not isinstance(program, dict):
            continue
        for item in (program.get("source_evidence") or []) + (program.get("deployment_evidence") or []):
            if not isinstance(item, dict):
                continue
            add_observation(item)

    direct = origins - {"manual_override"} - inferred_only
    direct &= successful_origins
    declared_direct = {origin for origin in declared_origins if origin in successful_origins}
    direct |= declared_direct
    resolution = _canonical_evidence_origin(record.get("resolution_source"))
    if resolution in successful_origins and resolution != "manual_override":
        direct.add(resolution)
    inferred_marker = False
    if isinstance(record.get("evidence_basis"), dict):
        inferred_marker = bool(record["evidence_basis"].get("inferred"))
    if record.get("risk_surface") or record.get("architecture") not in (None, "", "unknown"):
        inferred_marker = True
    basis = "direct" if direct else "inferred" if inferred_marker or "manual_override" in origins else None
    return basis, sorted(origins)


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


_CANONICAL_SCAN_STATES = {
    "not_assessed", "inconclusive", "no_viable_path_found", "candidate_found",
    "confirmed", "rejected", "execution_error",
}


def canonical_scan_result(record: dict[str, Any], hypotheses: list[Any], sim: Any) -> dict[str, Any]:
    """Build the single scan-state/counter contract used by all frontends."""
    inventory = record.get("hypothesis_inventory") if isinstance(record.get("hypothesis_inventory"), dict) else {}
    plans = inventory.get("plans") if isinstance(inventory.get("plans"), list) else []
    ai = record.get("ai_security_analysis") if isinstance(record.get("ai_security_analysis"), dict) else {}
    ai_hypotheses = ai.get("hypotheses") if isinstance(ai.get("hypotheses"), list) else []
    generated = len(ai_hypotheses) if ai.get("status") == "ready" else 0
    loaded = len(plans) if plans else len(hypotheses or [])
    rejected_hypotheses = sum(1 for item in plans if item.get("status") == "hypothesis_not_executable")
    executable = sum(1 for item in plans if item.get("status") == "ready")
    valid = executable
    results = list(getattr(sim, "exploit_results", []) or [])
    statuses = [str(item.get("status", "")).lower() for item in results if isinstance(item, dict)]
    not_executable_results = sum(1 for status in statuses
                                 if status in {"not_executable", "hypothesis_not_executable"})
    confirmed = sum(
        1 for item in results
        if isinstance(item, dict)
        and item.get("status") == "confirmed"
        and item.get("confirmed") is True
        and isinstance(item.get("fork_evidence"), dict)
        and item["fork_evidence"].get("transaction_executed") is True
    )
    rejected = sum(1 for status in statuses if status in {"rejected", "refuted", "no_viable_path_found"})
    errors = sum(1 for status in statuses if status in {"error", "failed", "execution_error"})
    inconclusive = sum(1 for status in statuses if status in {"inconclusive", "unverified", "not_assessed"})
    attempted = len(results) - not_executable_results
    if confirmed:
        state = "confirmed"
    elif errors or getattr(sim, "status", None) == "error":
        state = "execution_error"
    elif any(status in {"candidate", "candidate_found"} for status in statuses):
        state = "candidate_found"
    elif attempted and rejected == attempted:
        state = "no_viable_path_found" if any(status == "no_viable_path_found" for status in statuses) else "rejected"
    elif attempted and inconclusive:
        state = "inconclusive"
    elif executable == 0:
        # A catalog run is an assessment even when the local fork fails before
        # the first transaction.  Keep it inconclusive, never "not assessed";
        # the latter falsely says discovery/static/catalog work did not run.
        catalog_enabled = isinstance(record.get("token_contract_catalog"), dict) and \
            record["token_contract_catalog"].get("enabled") is True
        state = "inconclusive" if catalog_enabled and results else "not_assessed"
    elif attempted == 0:
        state = "inconclusive"
    else:
        state = "inconclusive"
    counters = {
        "hypotheses_generated": generated,
        "hypotheses_loaded": loaded,
        "hypotheses_valid": valid,
        "hypotheses_rejected": rejected_hypotheses,
        "hypotheses_executable": executable,
        "scenarios_total": loaded,
        "scenarios_attempted": attempted,
        "execution_results": len(results),
        "confirmed_exploits": confirmed,
        "rejected_scenarios": rejected,
        "inconclusive_scenarios": inconclusive,
        "not_executable_scenarios": max(rejected_hypotheses, not_executable_results),
        "execution_errors": errors,
    }
    return {"state": state if state in _CANONICAL_SCAN_STATES else "inconclusive",
            "counters": counters}


def _hypothesis_quality(hypothesis: Any) -> dict[str, Any]:
    if isinstance(hypothesis, dict):
        return hypothesis
    if hasattr(hypothesis, "to_dict"):
        value = hypothesis.to_dict()
        if isinstance(value, dict):
            return value
    structured = {
        key: getattr(hypothesis, key)
        for key in ("text", "invariant", "preconditions", "counter_evidence",
                    "expected_outcome", "reproduction_method",
                    "refutation_criterion", "quality")
        if hasattr(hypothesis, key)
    }
    if structured:
        return structured
    return {"text": str(hypothesis)}


def finalize_finding(record: dict[str, Any], hypotheses: list[Any], evidence: list[dict[str, Any]],
                     sim: SimulationResult, caps_block: bool | None, cfg: dict) -> FindingRecord:
    primary = _hypothesis_quality(hypotheses[0]) if hypotheses else {}
    invariant = primary.get("invariant")
    reproduction = primary.get("reproduction_method")
    refutation = primary.get("refutation_criterion")
    try:
        quality = float(primary.get("quality", 0.0) or 0.0)
    except (TypeError, ValueError):
        quality = 0.0
    if not quality == quality or quality in (float("inf"), float("-inf")):
        quality = 0.0
    invariant_ready = bool(invariant and reproduction and refutation)
    simulation_verified = (getattr(sim, "status", "inconclusive") == "verified" and
                           getattr(sim, "fork", "") in {"local", "surfpool"} and
                           bool(getattr(sim, "reproduction", False)) and
                           bool(getattr(sim, "invariant_violated", False)))
    documented_score, documented = score_documented_vulnerabilities(record, cfg)
    contradictions = [{"type": "documented_vs_detector",
                       "reason": "audit says fixed, on-chain still shows pattern",
                       "matched_risk_surface": doc["matched_risk_surface"]}
                      for doc in documented if doc["contradiction"]]
    precision_present = "precision" in record or "gates_passed" in record
    precision_passed = bool(record.get("gates_passed", False)) if precision_present else True
    # Missing IDL/source/build provenance is enrichment information.  It may
    # lower verification_level, but it is never an offensive-flow gate.
    optional_enrichment_reasons = {
        "idl_unavailable", "repo_unavailable", "idl_missing_or_empty",
        "source_repository_unavailable", "source_revision_missing",
        "reproducible_build_hash_missing", "toolchain_unavailable",
        "platform_tools_unavailable",
    }
    blocking_reasons = []
    for reason in record.get("artifact_blocking_reasons", []) or []:
        if reason not in optional_enrichment_reasons and reason not in blocking_reasons:
            blocking_reasons.append(str(reason))
    if not invariant_ready:
        blocking_reasons.append("hypothesis_incomplete")
    # An inconclusive run has not reached a cap assertion at all.  Keep the
    # reason focused on the missing execution/observations; only a verified
    # run with unknown/blocked cap proof gets the cap-specific blocker.
    if caps_block is not False and getattr(sim, "status", "inconclusive") == "verified":
        blocking_reasons.append("caps_not_proven_bypassed")
    if not simulation_verified:
        blocking_reasons.append("simulation_not_verified")
    if contradictions:
        blocking_reasons.append("contradictory_evidence")
    if primary.get("counter_evidence"):
        blocking_reasons.append("counter_evidence_present")
    observed = getattr(sim, "observed", {}) or {}
    if isinstance(observed, dict) and observed.get("contradictions"):
        blocking_reasons.append("contradictory_simulation_observation")
    independent_validation = getattr(sim, "independent_validation", {}) or {}
    if getattr(sim, "data_source", None) and (
            not isinstance(independent_validation, dict) or
            independent_validation.get("passed") is not True):
        blocking_reasons.append("independent_validation_missing")
    # A script's declared booleans are not an observation.  Operator-provided
    # protocol sequences may promote only after the executor returns both a
    # state observation and traceable evidence, plus independent validation.
    # Synthetic fixtures remain non-promotable in economic.py regardless.
    if getattr(sim, "data_source", None):
        if not isinstance(observed, dict) or not observed:
            blocking_reasons.append("observed_state_missing")
        if not isinstance(getattr(sim, "evidence", None), list) or not sim.evidence:
            blocking_reasons.append("simulation_evidence_missing")
    precision_gates = record.get("gates") or record.get("precision_gates") or []
    failed_precision_names = {
        gate.get("name") for gate in precision_gates
        if isinstance(gate, dict) and gate.get("passed") is False
    }
    evidence_quality_failed = "evidence_quality" in failed_precision_names
    non_evidence_precision_failure = bool(failed_precision_names - {"evidence_quality"})
    if not precision_passed:
        blocking_reasons.append("precision_gates_failed")
        for gate in precision_gates:
            if isinstance(gate, dict) and gate.get("passed") is False:
                reason = f"precision_gate:{gate.get('name', 'unknown')}"
                if reason not in blocking_reasons:
                    blocking_reasons.append(reason)
    # Evidence confidence is deliberately independent from technical
    # exploitability and economic viability. A local verified reproduction can
    # prove the latter even when provider/source evidence is insufficient.
    technical_blocking_reasons = list(blocking_reasons)
    if evidence_quality_failed and not non_evidence_precision_failure:
        technical_blocking_reasons = [reason for reason in technical_blocking_reasons
                                      if reason not in {"precision_gates_failed",
                                                        "precision_gate:evidence_quality"}]
    verification_complete = not technical_blocking_reasons
    initial_state = "verified_invariant" if verification_complete else "candidate"
    documented_score = min(100, documented_score + len(contradictions) *
                           cfg.get("phase2", {}).get("documented_vulnerabilities", {})
                           .get("documented_fixed_detector_contradiction", 15))
    economic_input = {"simulation": sim, "state": initial_state,
                      "reproduction": bool(getattr(sim, "reproduction", False)),
                      "artificial_conditions": getattr(sim, "artificial_conditions", None),
                      "verification_complete": verification_complete}
    economic = assess_economic_impact(economic_input, record)
    verification_level, verification_level_reason = verification_level_for_simulation(sim)
    evidence_basis, evidence_origins = _record_evidence_provenance(record)
    evidence_gate = next((gate for gate in precision_gates
                          if isinstance(gate, dict) and gate.get("name") == "evidence_quality"), None)
    if evidence_gate is not None and evidence_gate.get("passed") is False:
        # A finding must not retain a direct label when its evidence gate failed.
        evidence_origins = [origin for origin in evidence_origins
                            if origin == "manual_override"]
        evidence_basis = "inferred" if evidence_origins or record.get("risk_surface") else None
    elif evidence_gate is not None and evidence_gate.get("passed") is True and not evidence_origins:
        # Conversely, a passing evidence gate without an independent observation
        # is inconsistent and is failed closed at finding construction time.
        evidence_basis = "inferred" if record.get("risk_surface") else None
        if "precision_gates_failed" not in blocking_reasons:
            blocking_reasons.append("precision_gates_failed")
        if "precision_gate:evidence_quality" not in blocking_reasons:
            blocking_reasons.append("precision_gate:evidence_quality")
        verification_complete = False
    if economic["state"] == "economic_impact_confirmed":
        verified_state = transition_state(
            "candidate", "verified_invariant",
            {"invariant_verified": verification_complete},
        )
        transition_state(
            verified_state, "economic_impact_confirmed",
            {"invariant_verified": True, "economic_impact_confirmed": True,
             "reproduction": economic["reproduction"],
             "net_usd": economic["net_usd"],
             "artificial_conditions": economic["artificial_conditions"]},
        )
    exploitable = economic["state"] == "economic_impact_confirmed"
    technical_exploitability = not technical_blocking_reasons
    economic_viability = economic["state"] == "economic_impact_confirmed"
    scan_result = canonical_scan_result(record, hypotheses, sim)
    catalog = record.get("token_contract_catalog") if isinstance(record.get("token_contract_catalog"), dict) else {}
    mandatory = catalog.get("mandatory_gates") if isinstance(catalog.get("mandatory_gates"), dict) else {}
    gate_names = {
        "program_account": "account_exists",
        "owner_bpf": "owner_bpf",
        "executable": "executable_true",
        "bytecode_elf": "bytecode_elf_present",
        "fork_local_available": "fork_local_available",
    }
    operational_blocking_reasons = [gate_names[key] for key, label in gate_names.items()
                                    if mandatory.get(key) is False]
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
        hypothesis=str(primary.get("text", "n/a")),
        architecture=record.get("architecture", "unknown"),
        architecture_basis=record.get("architecture_basis", "not_verified"),
        architecture_verified=bool(record.get("architecture_verified", False)),
        program_ids=list(dict.fromkeys(
            [item.get("program_id") or item.get("id") for item in record.get("programs", [])
             if isinstance(item, dict) and (item.get("program_id") or item.get("id"))] +
             [item for item in (record.get("program_ids") or []) if isinstance(item, str) and item])),
        risk_surface=dict(record.get("risk_surface") or {}),
        contract_analysis=dict(record.get("contract_analysis") or {}),
        source_snapshot=dict(record.get("source_snapshot") or {}),
        idl_metadata={
            "loaded": bool(isinstance(record.get("idl"), dict) and record.get("idl")),
            "instruction_count": len((record.get("idl") or {}).get("instructions", []))
                if isinstance(record.get("idl"), dict) else 0,
            "account_count": len((record.get("idl") or {}).get("accounts", []))
                if isinstance(record.get("idl"), dict) else 0,
            "source": record.get("artifact_source"),
            "idl_hash": record.get("idl_hash") or (
                canonical_hash(record.get("idl")) if isinstance(record.get("idl"), dict) and record.get("idl") else None),
            "provenance": record.get("idl_provenance") or {
                "source": record.get("artifact_source"),
                "idl_url": record.get("idl_url"),
                "repo_url": record.get("idl_repo_url") or record.get("repo_url"),
                "program_id": record.get("program_id") or record.get("id"),
                "status": "unverified",
            },
            "compatibility": record.get("idl_compatibility"),
        },
        repo_url=record.get("repo_url"),
        source_repo_url=record.get("source_repo_url"),
        idl_url=record.get("idl_url"),
        idl_repo_url=record.get("idl_repo_url"),
        artifact_source=record.get("artifact_source"),
        idl_resolution_status=record.get("idl_resolution_status"),
        artifact_blocking_reasons=list(record.get("artifact_blocking_reasons") or []),
        evidence_provenance=dict(record.get("evidence_provenance") or next(
            (item.get("evidence_provenance") for item in (record.get("programs") or [])
             if isinstance(item, dict) and isinstance(item.get("evidence_provenance"), dict)), {})),
        deployment_binding={
            "programs": [
                {"program_id": item.get("program_id") or item.get("id"),
                 "bytecode_hash": item.get("bytecode_hash"),
                 "program_account_hash": item.get("program_account_hash"),
                 "program_data": item.get("program_data"),
                 "program_data_hash": next((e.get("program_data_hash") for e in (item.get("deployment_evidence") or [])
                                             if isinstance(e, dict) and e.get("program_data_hash")), None),
                 "upgrade_authority": item.get("upgrade_authority"),
                 "program_account_owner": next((e.get("program_account_owner") for e in (item.get("deployment_evidence") or [])
                                                 if isinstance(e, dict) and e.get("program_account_owner")), None),
                 "program_account_executable": next((e.get("program_account_executable") for e in (item.get("deployment_evidence") or [])
                                                     if isinstance(e, dict) and e.get("program_account_executable") is not None), None),
                 "loader": next((e.get("loader") for e in (item.get("deployment_evidence") or [])
                                 if isinstance(e, dict) and e.get("loader")), None),
                 "source_commit": item.get("source_commit"),
                 "evidence_provenance": item.get("evidence_provenance") or {},
                 "observed_slot": next((e.get("observed_slot") for e in (item.get("deployment_evidence") or [])
                                        if isinstance(e, dict) and e.get("observed_slot") is not None), None),
                 "fork_slot": next((e.get("fork_slot") for e in (item.get("deployment_evidence") or [])
                                    if isinstance(e, dict) and e.get("fork_slot") is not None), None),
                 "idl_compatibility": item.get("idl_compatibility"),
                 "deployment_evidence": item.get("deployment_evidence") or []}
                for item in (record.get("programs") or []) if isinstance(item, dict)
            ]
        },
        p3_research=dict(record.get("p3_research") or {}),
        p3_executable=dict(getattr(sim, "p3_executable", {}) or {}),
        p3_executables=list(getattr(sim, "p3_executables", []) or []),
        exploit_results=list(getattr(sim, "exploit_results", []) or []),
        ai_generation=dict(getattr(sim, "ai_generation", {}) or {}),
        hylo_runtime=dict(getattr(sim, "hylo_runtime", {}) or {}),
        ai_security_analysis=dict(getattr(sim, "ai_security_analysis", {}) or {}),
        hypothesis_inventory=dict(record.get("hypothesis_inventory") or {}),
        token_contract_catalog=dict(record.get("token_contract_catalog") or {}),
        execution_results=list(getattr(sim, "execution_results", []) or []),
        inconclusive_scenarios=list(getattr(sim, "inconclusive_scenarios", []) or []),
        not_executable_scenarios=list(getattr(sim, "not_executable_scenarios", []) or []),
        techniques_applied=list(getattr(sim, "techniques_applied", []) or []),
        ai_enabled=bool(getattr(sim, "ai_enabled", True)),
        ai_disabled_reason=getattr(sim, "ai_disabled_reason", None),
        autonomous_mode=getattr(sim, "autonomous_mode", "EXECUTION_READY"),
        autonomous_sequence_plan=dict(getattr(sim, "autonomous_sequence_plan", {}) or {}),
        scan_state=scan_result["state"],
        scan_counters=scan_result["counters"],
        evidence=evidence,
        simulation=sim,
        limits_bypassed=(caps_block is False),
        severity=sev,
        exploitable=exploitable,
        state=economic["state"],
        remediation=record.get("remediation", "use live rate everywhere; cap redeem per tx; pause on rate divergence"),
        references=[a.get("auditor", "") for a in record.get("audit", []) if a.get("auditor")],
        documented_vulnerabilities=documented,
        documented_risk_score=documented_score,
        contradictions=contradictions,
        hypothesis_invariant=invariant,
        preconditions=primary.get("preconditions", []),
        counter_evidence=primary.get("counter_evidence", []),
        expected_outcome=primary.get("expected_outcome"),
        reproduction_method=reproduction,
        refutation_criterion=refutation,
        hypothesis_quality=quality if invariant_ready else 0.0,
        economic_impact=economic,
        execution_trace=dict(getattr(sim, "execution_trace", {}) or {}),
        data_source=getattr(sim, "data_source", None),
        reference_only=bool(getattr(sim, "reference_only", False)),
        verification_gates={"passed": technical_exploitability and economic_viability,
                            "evidence_confidence": not evidence_quality_failed,
                            "technical_exploitability": technical_exploitability,
                            "economic_viability": economic_viability,
                            "blocking_reasons": operational_blocking_reasons,
                            "verification_blockers": blocking_reasons,
                            "operational_gates": mandatory,
                            "precision_present": precision_present,
                            "precision_gate_failures": [reason for reason in blocking_reasons
                                                         if reason.startswith("precision_gate:")],
                            "simulation_verified": simulation_verified,
                            "contradictions": bool(contradictions)},
        evidence_basis=evidence_basis,
        evidence_origins=evidence_origins,
        evidence_intelligence=record.get("evidence_intelligence") or {},
        fork_accounts=list(record.get("fork_accounts") or sim.cloned_accounts or []),
        fork_accounts_reason=record.get("fork_accounts_reason"),
        verification_level=verification_level,
        verification_level_reason=verification_level_reason,
        fallback_used=getattr(sim, "fallback_used", None),
    )
