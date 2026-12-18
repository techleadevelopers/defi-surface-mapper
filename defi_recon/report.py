"""Human-readable report projection; raw JSON remains the source of truth."""
from __future__ import annotations

from typing import Any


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
