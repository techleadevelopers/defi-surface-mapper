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
        f"Verificação: {finding.get('verification_level', 'recon_only')} | fallback: {finding.get('fallback_used') or '—'}",
        f"Net USD: {economic.get('net_usd', simulation.get('net_usd', '—'))}",
        f"Evidência: observed={bool(simulation.get('observed_state') or simulation.get('observed'))}, "
        f"simulation={bool(simulation.get('simulation_evidence') or simulation.get('evidence'))}, "
        f"independent={((simulation.get('independent_validation') or {}).get('passed') is True)}",
    ]
    if reasons:
        lines.append("Bloqueios: " + ", ".join(map(str, reasons)))
    return "\n".join(lines)
