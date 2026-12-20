"""Human-readable report projections; raw JSON remains the source of truth."""
from __future__ import annotations

from pathlib import PurePath
from typing import Any


def _first(value: Any, default: str = "N/A") -> Any:
    return default if value is None or value == "" else value


def _csv(values: Any, default: str = "N/A") -> str:
    if not isinstance(values, (list, tuple, set)):
        return default if values in (None, "") else str(values)
    items = [str(item) for item in values if item not in (None, "")]
    return ", ".join(items) if items else default


def _simulation(finding: dict[str, Any]) -> dict[str, Any]:
    value = finding.get("simulation")
    return value if isinstance(value, dict) else {}


def _scan_state(finding: dict[str, Any]) -> str:
    value = finding.get("scan_state")
    return value if value in {
        "not_assessed", "inconclusive", "no_viable_path_found", "candidate_found",
        "confirmed", "rejected", "execution_error",
    } else "not_assessed"


def _scan_counters(finding: dict[str, Any]) -> dict[str, Any]:
    value = finding.get("scan_counters")
    return value if isinstance(value, dict) else {}


def _evidence_stages(finding: dict[str, Any]) -> dict[str, str]:
    """Project the evidence lifecycle without upgrading unavailable evidence."""
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    stages = {
        "discovery": "available" if finding.get("program_ids") or finding.get("resolution_source") else "not_assessed",
        "static": "available" if isinstance(finding.get("contract_analysis"), dict) and
        finding.get("contract_analysis") or idl.get("loaded") else "not_assessed",
        "synthetic": "not_assessed",
        "real_fork": "not_assessed",
        "independent": "not_assessed",
    }
    data_source = simulation.get("data_source")
    if data_source == "synthetic_fixture" or finding.get("verification_level") == "synthetic_simulation":
        stages["synthetic"] = simulation.get("status") or "inconclusive"
    if data_source == "operator_script" or simulation.get("fork") in {"local", "surfpool"}:
        stages["real_fork"] = simulation.get("status") or "inconclusive"
    independent = simulation.get("independent_validation")
    if isinstance(independent, dict):
        stages["independent"] = independent.get("status") or (
            "valid" if independent.get("passed") is True else "invalid")
    return stages


def _offensive_summary(state: str) -> str:
    return {
        "confirmed": "Offensive analysis complete — confirmed exploit paths detected",
        "candidate_found": "Offensive analysis complete — candidate exploit paths detected",
        "no_viable_path_found": "Offensive analysis complete — no viable exploit paths found",
        "rejected": "Offensive analysis complete — scenarios rejected",
        "execution_error": "Offensive analysis incomplete — execution error",
        "inconclusive": "Offensive analysis inconclusive — validation incomplete",
        "not_assessed": "Offensive analysis not assessed — no executable scenarios",
    }.get(state, "Offensive analysis inconclusive — validation incomplete")


def terminal_scan_progress(finding: dict[str, Any], *, include_start: bool = True) -> str:
    """Return ordered milestones; the CLI controls timing and animation."""
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    lines: list[str] = []
    if include_start:
        lines.append(f"Starting DeFi Surface Mapper for {_first((finding.get('program_ids') or ['N/A'])[0])} on Solana")
    lines.append(f"\u2219  Mode={_first(finding.get('autonomous_mode') or simulation.get('autonomous_mode'))} Fork={_first(simulation.get('fork'))}")
    if finding.get("onchain_observation"):
        lines.append("\u2b22  Fetched program account from live RPC")
    executable_program = any(
        isinstance(program, dict) and any(
            isinstance(item, dict) and item.get("account_type") == "program_account"
            for item in (program.get("deployment_evidence") or [])
        ) for program in programs
    )
    if programs and executable_program:
        lines.append("\u2b22  Bytecode intake")
        evidence = programs[0].get("deployment_evidence") if isinstance(programs[0], dict) else []
        evidence = evidence[0] if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict) else {}
        summary = []
        for key in ("elf_size", "deployed_slot", "upgrade_authority"):
            value = evidence.get(key) or programs[0].get(key)
            if value is not None:
                summary.append(f"{key}={value}")
        bytecode_hash = programs[0].get("bytecode_hash") if isinstance(programs[0], dict) else None
        if bytecode_hash:
            summary.insert(1 if summary else 0, f"bytecode_hash={str(bytecode_hash)[:16]}...")
        if summary:
            lines.append(f"\u26a0  Bytecode summary: {(' ' + chr(0x00b7) + ' ').join(summary)}")
    elif programs:
        lines.append("\u2219  Account intake: target is not an executable program; program analysis skipped")
    repo = finding.get("idl_repo_url") or finding.get("source_repo_url") or finding.get("repo_url")
    if repo:
        lines.append(f"\u2b22  Source intake: {str(repo).rstrip('/').rsplit('/', 1)[-1]}")
    if idl.get("loaded"):
        idl_name = PurePath(str(finding.get("idl_url") or "")).name or "N/A"
        lines.append(f"\u2b22  IDL intake: {idl_name}")
        if idl.get("instruction_count") is not None:
            lines.append(f"\u2b22  Extracted {idl.get('instruction_count')} instructions from IDL")
    watchlist = []
    all_instructions = set(contract.get("all_instructions") or [])
    for name, label in (("setProtocolFee", "Fees"), ("setAdmin", "Authority"), ("setSolValueCalculator", "Oracle/Pricing")):
        if name in all_instructions:
            watchlist.append(f"{name}(...) - {label}")
    if watchlist:
        lines.append(f"\u26a0  Selector watchlist: {(' ' + chr(0x00b7) + ' ').join(watchlist)}")
    if surfaces:
        lines.append("\u2b22  Control-surface analysis")
        lines.append(f"\u2b22  Surfaces: {_csv([key for key, value in surfaces.items() if value])}")
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    if compatibility:
        reason = compatibility.get("reason") or _csv(compatibility.get("reasons"), "N/A")
        lines.append(f"\u2219  IDL compatibility: {_first(compatibility.get('status'))} \u00b7 reason={reason}")
        verifier = compatibility.get("verifier") if isinstance(compatibility.get("verifier"), dict) else {}
        if verifier.get("phase") or verifier.get("returncode") is not None:
            detail = verifier.get("phase") or "verify"
            if verifier.get("returncode") is not None:
                detail += f" · returncode={verifier['returncode']}"
            lines.append(f"\u2219  Verifier detail: {detail}")
    provenance = finding.get("evidence_provenance") if isinstance(finding.get("evidence_provenance"), dict) else {}
    if provenance:
        lines.append(f"\u2219  Evidence provenance: {_first(provenance.get('status'))} \u00b7 blocking={_csv(provenance.get('reasons'))}")
    onchain = finding.get("onchain_observation")
    if isinstance(onchain, dict) and onchain:
        accounts = onchain.get("accounts") if isinstance(onchain.get("accounts"), list) else []
        exists = sum(1 for item in accounts if isinstance(item, dict) and item.get("exists") is True)
        verification = finding.get("verification") if isinstance(finding.get("verification"), list) else []
        slots = [item.get("result") for item in verification if isinstance(item, dict) and item.get("method") == "getSlot" and item.get("result") is not None]
        errors = sum(1 for item in verification if isinstance(item, dict) and item.get("error_type") == "HTTPError")
        lines.append(f"\u26a1  Onchain observation: {exists} accounts exists=true \u00b7 getSlot={slots[0] if slots else 'N/A'} \u00b7 {errors} HTTPError")
    ai = finding.get("ai_security_analysis") if isinstance(finding.get("ai_security_analysis"), dict) else {}
    if ai:
        count = ai.get("count")
        if count is None and isinstance(ai.get("hypotheses"), list):
            count = len(ai["hypotheses"])
        lines.append(f"\u2b22  AI analysis: provider={_first(ai.get('provider'))} \u00b7 hypotheses={_first(count, '0')} \u00b7 status={_first(ai.get('status'))}")
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    if planner:
        reason = planner.get("reason")
        line = f"\u2219  Planner: status={_first(planner.get('status'))} \u00b7 missing={_csv(planner.get('missing'))}"
        lines.append(line + (f" \u00b7 reason={reason}" if reason else ""))
    if simulation.get("status") or simulation.get("error"):
        lines.append(f"\u25c7  Fork validation: {_first(simulation.get('status'))}" + (f" \u00b7 {simulation.get('error')}" if simulation.get('error') else ""))
    lines.append(f"\u2219  {_offensive_summary(_scan_state(finding))}")
    lines.append("\u2b22  Offensive engine")
    confidence = finding.get("hypothesis_quality")
    confidence_text = f"{float(confidence) * 100:.0f}/100" if isinstance(confidence, (int, float)) else "N/A"
    kind = _first(finding.get("architecture")).upper() if finding.get("architecture_verified") is True else "UNKNOWN"
    lines.append(f"\u2b22  Scan complete. Severity={_first(finding.get('severity')).upper()} Kind={kind} Confidence={confidence_text} | Offensive: N/A")
    lines.append(f"\u2219  Scan state: {_scan_state(finding)}")
    gates = finding.get("verification_gates") if isinstance(finding.get("verification_gates"), dict) else {}
    lines.append(f"\u2b22  Analysis summary: state={_first(finding.get('state'))} \u00b7 fallback_used={_first(finding.get('fallback_used'))} \u00b7 verification_level={_first(finding.get('verification_level'))} \u00b7 blocking={_csv(gates.get('blocking_reasons'))}")
    return "\n".join(lines)


def terminal_scan_report(finding: dict[str, Any], persisted: str | None = None) -> str:
    """Render the final user-facing summary without changing the JSON artifact."""
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    ai = finding.get("ai_security_analysis") if isinstance(finding.get("ai_security_analysis"), dict) else {}
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    gates = finding.get("verification_gates") if isinstance(finding.get("verification_gates"), dict) else {}
    onchain = finding.get("onchain_observation") if isinstance(finding.get("onchain_observation"), dict) else {}
    verification = finding.get("verification") if isinstance(finding.get("verification"), list) else []
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    instruction_count = idl.get("instruction_count") or contract.get("instruction_count")
    idl_name = PurePath(str(finding.get("idl_url") or "")).name or None
    repo = finding.get("idl_repo_url") or finding.get("source_repo_url") or finding.get("repo_url")
    repo_name = str(repo).rstrip("/").rsplit("/", 1)[-1] if repo else None
    provider = ai.get("provider")
    if isinstance(provider, dict):
        provider = provider.get("provider")
    if not provider:
        attempts = ai.get("provider_attempts") if isinstance(ai.get("provider_attempts"), list) else []
        last_attempt = attempts[-1] if attempts and isinstance(attempts[-1], dict) else {}
        provider = last_attempt.get("provider")
    hypothesis_count = ai.get("count")
    if hypothesis_count is None and isinstance(ai.get("hypotheses"), list):
        hypothesis_count = len(ai["hypotheses"])
    if hypothesis_count is None and isinstance(finding.get("hypothesis_inventory"), dict):
        hypothesis_count = finding["hypothesis_inventory"].get("count")
    accounts = onchain.get("accounts") if isinstance(onchain.get("accounts"), list) else []
    existing = sum(1 for item in accounts if isinstance(item, dict) and item.get("exists") is True)
    errors = sum(1 for item in verification if isinstance(item, dict) and item.get("error_type") == "HTTPError")
    slots = [item.get("result") for item in verification if isinstance(item, dict) and item.get("method") == "getSlot" and item.get("result") is not None]
    confidence = finding.get("hypothesis_quality")
    confidence_text = f"{float(confidence) * 100:.0f}/100" if isinstance(confidence, (int, float)) else "N/A"
    lines = [
        "\u2500\u2500 Scan Report \u2500" + "\u2500" * 45,
        f"Protocol:        {_first(finding.get('protocol_id'))}",
        f"Program ID:      {_first((finding.get('program_ids') or [None])[0])}",
        f"Architecture:    {_first(finding.get('architecture'))} ({_first(finding.get('architecture_basis'), 'not_verified')})",
        f"Mode:            {_first(finding.get('autonomous_mode') or simulation.get('autonomous_mode'))}",
        f"Fork:            {_first(simulation.get('fork'))}",
    ]
    if repo_name: lines.append(f"Repo:            {repo_name}")
    if idl_name or instruction_count: lines.append(f"IDL:             {idl_name or 'N/A'} ({_first(instruction_count, 'N/A')} instructions)")
    if surfaces: lines.append(f"Surfaces:        {_csv([key for key, value in surfaces.items() if value])}")
    if provider or hypothesis_count is not None: lines.append(f"AI:              {_first(provider)} | {_first(hypothesis_count, '0')} hypotheses | {_first(ai.get('status'))}")
    if compatibility:
        lines.append(f"IDL compat:      {_first(compatibility.get('status'))} ({compatibility.get('reason') or _csv(compatibility.get('reasons'), 'N/A')})")
        verifier = compatibility.get("verifier") if isinstance(compatibility.get("verifier"), dict) else {}
        if verifier.get("phase") or verifier.get("returncode") is not None:
            detail = verifier.get("phase") or "verify"
            if verifier.get("returncode") is not None:
                detail += f" · returncode={verifier['returncode']}"
            lines.append(f"Verifier detail:  {detail}")
            if verifier.get("output_tail"):
                lines.append(f"Verifier output:  {str(verifier['output_tail'])[-800:]}")
    provenance = finding.get("evidence_provenance") if isinstance(finding.get("evidence_provenance"), dict) else {}
    if provenance: lines.append(f"Provenance:      {_first(provenance.get('status'))} ({_csv(provenance.get('reasons'), 'N/A')})")
    lines.append(f"Planner:         {_first(planner.get('status'))} (missing: {_csv(planner.get('missing'))})")
    validation = simulation.get("status") or "N/A"
    validation_reason = simulation.get("error") or simulation.get("verification_level_reason")
    lines.append(f"Fork validation: {validation}" + (f" ({validation_reason})" if validation_reason else ""))
    exploit_count = len(finding.get("exploit_results") or [])
    state = _scan_state(finding)
    exploit_label = {
        "no_viable_path_found": "no viable exploit paths found",
        "rejected": "all attempted scenarios rejected",
        "not_assessed": "not assessed",
        "inconclusive": "inconclusive",
        "execution_error": "execution error",
    }.get(state, "confirmed exploit paths" if state == "confirmed" else "candidate paths detected")
    lines.append(f"Exploits:        {exploit_count} ({exploit_label})")
    lines.append(f"Severity:        {_first(finding.get('severity')).upper()}")
    lines.append(f"Confidence:      {confidence_text}")
    lines.append(f"Scan state:      {_scan_state(finding)}")
    lines.append(f"State:           {_first(finding.get('state'))} | fallback_used={_first(finding.get('fallback_used'))} | verification_level={_first(finding.get('verification_level'))}")
    stages = _evidence_stages(finding)
    lines.append("Evidence stages:  " + " | ".join(
        f"{key}={value}" for key, value in stages.items()))
    counters = _scan_counters(finding)
    if counters:
        keys = ("hypotheses_generated", "hypotheses_loaded", "hypotheses_valid", "hypotheses_rejected",
                "hypotheses_executable", "scenarios_total", "scenarios_attempted", "execution_results",
                "confirmed_exploits", "rejected_scenarios", "inconclusive_scenarios",
                "not_executable_scenarios", "execution_errors")
        lines.append("Counters:         " + " | ".join(f"{key}={counters.get(key, 0)}" for key in keys))
    lines.append(f"Blocking:        {_csv(gates.get('blocking_reasons'))}")
    if onchain:
        lines.append(f"Onchain:         {existing} accounts exists=true | getSlot={slots[0] if slots else 'N/A'} | {errors} HTTPError")
        rpc_summary = onchain.get("rpc_summary") if isinstance(onchain.get("rpc_summary"), dict) else {}
        if rpc_summary:
            providers = rpc_summary.get("providers") if isinstance(rpc_summary.get("providers"), list) else []
            provider_text = ", ".join(
                f"{item.get('provider_id', 'N/A')} ok={item.get('successful_checks', 0)} fail={item.get('failed_checks', 0)} latency_ms={item.get('latency_ms', 'N/A')}"
                for item in providers if isinstance(item, dict)) or "N/A"
            lines.append(f"RPC:             primary={_first(rpc_summary.get('primary_provider'))} | secondary={_csv(rpc_summary.get('secondary_providers'))}")
            lines.append(f"RPC checks:      ok={rpc_summary.get('successful_checks', 0)} | failed={rpc_summary.get('failed_checks', 0)} | {provider_text}")
            lines.append(f"RPC failover:    {_csv(rpc_summary.get('failover_decisions'))}")
    if persisted: lines.append(f"Persisted:       {persisted}")
    lines.append("\u2500" * 62)
    return "\n".join(lines)


def finding_report(finding: dict[str, Any]) -> str:
    """Backward-compatible compact report used by the frontend."""
    simulation = finding.get("simulation") or {}
    gates = finding.get("verification_gates") or {}
    return "\n".join([
        "DeFi Recon - report",
        f"Target: {finding.get('protocol_id') or finding.get('id') or 'unknown'}",
        f"Severity: {finding.get('severity', 'unknown')} | architecture: {finding.get('architecture', 'unknown')}",
        f"State: {finding.get('state', 'candidate')}",
        f"Scan state: {_scan_state(finding)}",
        f"Mode: {finding.get('autonomous_mode') or simulation.get('autonomous_mode') or 'EXECUTION_READY'}",
        f"Verification: {finding.get('verification_level', 'recon_only')} | fallback: {finding.get('fallback_used') or 'N/A'}",
        f"Blocking: {_csv(gates.get('blocking_reasons'))}",
    ])
