"""Human-readable report projection; raw JSON remains the source of truth."""
from __future__ import annotations

from typing import Any
from pathlib import PurePath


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


def terminal_scan_report(finding: dict[str, Any], persisted: str | None = None) -> str:
    """Render the user-facing terminal summary without changing the JSON artifact."""
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    surface_names = [key for key, value in surfaces.items() if value]
    ai = finding.get("ai_security_analysis") if isinstance(finding.get("ai_security_analysis"), dict) else {}
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    gates = finding.get("verification_gates") if isinstance(finding.get("verification_gates"), dict) else {}
    economic = finding.get("economic_impact") if isinstance(finding.get("economic_impact"), dict) else {}
    onchain = finding.get("onchain_observation") if isinstance(finding.get("onchain_observation"), dict) else {}
    verification = finding.get("verification") if isinstance(finding.get("verification"), list) else []
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    deployment = programs[0] if programs and isinstance(programs[0], dict) else {}
    instruction_count = idl.get("instruction_count") or contract.get("instruction_count")
    idl_name = PurePath(str(finding.get("idl_url") or "")).name or None
    repo = finding.get("idl_repo_url") or finding.get("source_repo_url") or finding.get("repo_url")
    repo_name = str(repo).rstrip("/").rsplit("/", 1)[-1] if repo else None
    provider = ai.get("provider") or (ai.get("provider_attempts") or [None])[0]
    hypothesis_count = ai.get("count")
    if hypothesis_count is None:
        inventory = finding.get("hypothesis_inventory")
        hypothesis_count = inventory.get("count") if isinstance(inventory, dict) else None
    account_items = onchain.get("accounts") if isinstance(onchain.get("accounts"), list) else []
    existing = sum(1 for item in account_items if isinstance(item, dict) and item.get("exists") is True)
    attempted = onchain.get("attempted_rpcs") if isinstance(onchain.get("attempted_rpcs"), list) else []
    http_errors = sum(1 for item in (finding.get("verification") or [])
                      if isinstance(item, dict) and item.get("error_type") == "HTTPError")
    fork = simulation.get("fork") or "N/A"
    mode = finding.get("autonomous_mode") or simulation.get("autonomous_mode") or "N/A"
    plan_missing = _csv(planner.get("missing"))
    plan_reason = planner.get("reason")
    validation = simulation.get("status") or "N/A"
    validation_reason = simulation.get("error") or simulation.get("verification_level_reason")
    exploit_count = len(finding.get("exploit_results") or [])
    confidence = finding.get("hypothesis_quality")
    confidence_text = f"{float(confidence) * 100:.0f}/100" if isinstance(confidence, (int, float)) else "N/A"
    blocking = _csv(gates.get("blocking_reasons"))
    lines = [
        "-- Scan Report ------------------------------------------------",
        f"Protocol:        {_first(finding.get('protocol_id'))}",
        f"Program ID:      {_first((finding.get('program_ids') or [None])[0])}",
        f"Architecture:    {_first(finding.get('architecture'))}",
        f"Mode:            {_first(mode)}",
        f"Fork:            {_first(fork)}",
    ]
    if repo_name:
        lines.append(f"Repo:            {repo_name}")
    if idl_name or instruction_count:
        idl_text = idl_name or "N/A"
        lines.append(f"IDL:             {idl_text} ({_first(instruction_count, 'N/A')} instructions)")
    if surface_names:
        lines.append(f"Surfaces:        {_csv(surface_names)}")
    if provider or hypothesis_count is not None:
        lines.append(f"AI:              {_first(provider)} | {_first(hypothesis_count, '0')} hypotheses | {_first(ai.get('status'))}")
    if compatibility:
        compat_text = _first(compatibility.get("status"))
        reason = compatibility.get("reason") or _csv(compatibility.get("reasons"), "N/A")
        lines.append(f"IDL compat:      {compat_text} ({reason})")
    lines.append(f"Planner:         {_first(planner.get('status'))} (missing: {plan_missing})")
    lines.append(f"Fork validation: {_first(validation)}" + (f" ({validation_reason})" if validation_reason else ""))
    lines.append(f"Exploits:        {exploit_count} ({'no viable exploit paths detected' if exploit_count == 0 else 'candidate paths detected'})")
    lines.append(f"Severity:        {_first(finding.get('severity')).upper()}")
    lines.append(f"Confidence:      {confidence_text}")
    if economic.get("net_usd") is not None:
        lines.append(f"Economic impact: net_usd={economic.get('net_usd')}")
    lines.append(f"State:           {_first(finding.get('state'))} | fallback_used={_first(finding.get('fallback_used'))} | verification_level={_first(finding.get('verification_level'))}")
    lines.append(f"Blocking:        {blocking}")
    if onchain:
        slots = [item.get("result") for item in verification
                 if isinstance(item, dict) and item.get("method") == "getSlot" and item.get("result") is not None]
        slot = onchain.get("slot") or onchain.get("observed_slot") or (slots[0] if slots else "N/A")
        lines.append(f"Onchain:         {existing} accounts exists=true | getSlot={slot} | {http_errors} HTTPError")
    if persisted:
        lines.append(f"Persisted:       {persisted}")
    lines.append("--------------------------------------------------------------")
    return "\n".join(lines)


def terminal_scan_progress(finding: dict[str, Any], *, include_start: bool = True) -> str:
    """Render concise scan milestones from already-collected finding data."""
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    surfaces = finding.get("contract_analysis", {}).get("source_surfaces", {}) \
        if isinstance(finding.get("contract_analysis"), dict) else {}
    lines = []
    if include_start:
        lines.append(f"Starting DeFi Surface Mapper for {_first((finding.get('program_ids') or ['N/A'])[0])} on Solana")
    lines.append(f"- Mode={_first(finding.get('autonomous_mode') or simulation.get('autonomous_mode'))} Fork={_first(simulation.get('fork'))}")
    if finding.get("onchain_observation"):
        lines.append("[+] Fetched program/account observations from live RPC")
    if programs:
        lines.append("[+] Bytecode intake")
    if finding.get("repo_url") or finding.get("source_repo_url") or finding.get("idl_repo_url"):
        lines.append("[+] Source intake")
    if idl.get("loaded"):
        lines.append("[+] IDL intake")
        if idl.get("instruction_count") is not None:
            lines.append(f"[+] Extracted {idl.get('instruction_count')} instructions from IDL")
    if surfaces:
        lines.append("[+] Control-surface analysis")
        lines.append(f"[+] Surfaces: {_csv([key for key, value in surfaces.items() if value])}")
    return "\n".join(lines)


def finding_report(finding: dict[str, Any]) -> str:
    simulation = finding.get("simulation") or {}
    economic = finding.get("economic_impact") or simulation.get("economic_assessment") or {}
    gates = finding.get("verification_gates") or {}
    reasons = gates.get("blocking_reasons") or []
    lines = [
        "DeFi Recon — relatório",
        f"Alvo: {finding.get('protocol_id') or finding.get('id') or 'unknown'}",
        f"Risco: {finding.get('severity', 'unknown')} | superfície: {finding.get('architecture', 'unknown')}",
        f"Hipótese/invariante: {finding.get('hypothesis_invariant') or finding.get('hypothesis') or 'não determinada'}",
        f"Estado: {finding.get('state', 'candidate')}",
        f"Modo autonomous: {finding.get('autonomous_mode') or simulation.get('autonomous_mode') or 'EXECUTION_READY'}",
        f"IA: {'true' if finding.get('ai_enabled', simulation.get('ai_enabled', True)) else 'false'}"
        f" | motivo: {finding.get('ai_disabled_reason') or simulation.get('ai_disabled_reason') or '—'}",
        f"Verificação: {finding.get('verification_level', 'recon_only')} | fallback: {finding.get('fallback_used') or '—'}",
        f"Net USD: {economic.get('net_usd', simulation.get('net_usd', '—'))}",
        f"Evidência: observed={bool(simulation.get('observed_state') or simulation.get('observed'))}, "
        f"simulation={bool(simulation.get('simulation_evidence') or simulation.get('evidence'))}, "
        f"independent={((simulation.get('independent_validation') or {}).get('passed') is True)}",
    ]
    exploit_results = finding.get("exploit_results") or (simulation.get("exploit_results") if isinstance(simulation, dict) else []) or []
    if exploit_results:
        lines.append(f"Exploits autÃ´nomos: {len(exploit_results)}")
        for index, item in enumerate(exploit_results, 1):
            item_economic = item.get("economic_assessment") or {}
            lines.append(f"  {index}. {item.get('p3_executable', {}).get('exploit_id', 'candidate')} "
                         f"=> {item.get('verification_level', 'synthetic_simulation')} "
                         f"| net_usd={item_economic.get('net_usd', 'â€”')} "
                         f"| blocking={item.get('error') or 'â€”'}")
    ai_generation = finding.get("ai_generation") or simulation.get("ai_generation")
    hylo_runtime = finding.get("hylo_runtime") or simulation.get("hylo_runtime")
    ai_security = finding.get("ai_security_analysis") or simulation.get("ai_security_analysis")
    if ai_generation:
        lines.append("IA: " + str(ai_generation))
    if hylo_runtime:
        lines.append("Hylo runtime: " + str(hylo_runtime))
    if ai_security:
        lines.append("IA security analysis: " + str(ai_security))
    if reasons:
        lines.append("Bloqueios: " + ", ".join(map(str, reasons)))
    return "\n".join(lines)
