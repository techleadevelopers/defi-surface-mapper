"""Sanctum benchmark closure and report generation.

The benchmark consumes executor output; it never fabricates a transaction or
changes a C result into B. N=0 is explicitly reportable when attempts and
their blocking evidence are present.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Any


def _has_state(result: dict[str, Any]) -> bool:
    state = result.get("observed_state") or result.get("fork_state")
    if not isinstance(state, dict) or not state:
        return False
    if isinstance(state.get("before"), dict) and isinstance(state.get("after"), dict):
        return True
    evidence = result.get("simulation_evidence") or result.get("evidence")
    return isinstance(evidence, list) and any(
        isinstance(item, dict) and isinstance(item.get("before"), dict)
        and isinstance(item.get("after"), dict) for item in evidence)


def benchmark_gates(result: dict[str, Any]) -> dict[str, bool]:
    analysis = result.get("contract_analysis") if isinstance(result.get("contract_analysis"), dict) else {}
    source = result.get("source_snapshot")
    inventory = result.get("hypothesis_inventory") if isinstance(result.get("hypothesis_inventory"), dict) else {}
    plans = result.get("attack_plans") or result.get("p3_executables") or []
    executions = result.get("exploit_results") or []
    independent = result.get("independent_validation")
    if not isinstance(independent, dict):
        simulation = result.get("simulation") if isinstance(result.get("simulation"), dict) else {}
        independent = simulation.get("independent_validation") if isinstance(simulation.get("independent_validation"), dict) else {}
    fork_state = result.get("fork_state") or result.get("observed_state")
    transactions = result.get("transactions") or [item.get("transaction") for item in executions
                                                   if isinstance(item, dict) and item.get("transaction")]
    simulation = result.get("simulation") if isinstance(result.get("simulation"), dict) else {}
    return {
        "idl_available": bool(result.get("idl_available")) or
        (analysis.get("status") in {"available", "ok"} and int(analysis.get("instruction_count", 0) or 0) > 0),
        "source_available": bool(result.get("source_available")) or
        (isinstance(source, dict) and bool(source) and source.get("status", "available") != "unavailable"),
        "accounts_resolved": bool(result.get("accounts_resolved")) or bool(result.get("accounts")),
        "pdas_resolved": bool(result.get("pdas_resolved")),
        "hypotheses_present": bool(result.get("hypotheses")) or int(inventory.get("count", 0) or 0) > 0,
        "attack_plans_present": bool(plans) or int(inventory.get("executable_count", 0) or 0) > 0,
        "fork_state_captured": isinstance(fork_state, dict) and bool(fork_state),
        "transactions_recorded": bool(transactions),
        "before_after_captured": _has_state(result),
        "independent_validation_passed": independent.get("passed") is True,
        "real_verification": result.get("verification_level") == "real_verification"
        or simulation.get("verification_level") == "real_verification",
    }


def close_benchmark_result(result: dict[str, Any], *, ai_enabled: bool) -> dict[str, Any]:
    """Apply closure rules without deleting evidence or inventing success."""
    closed = copy.deepcopy(result) if isinstance(result, dict) else {}
    gates = benchmark_gates(closed)
    required = ("idl_available", "source_available", "accounts_resolved", "pdas_resolved",
                "hypotheses_present", "attack_plans_present", "fork_state_captured",
                "transactions_recorded", "before_after_captured", "independent_validation_passed",
                "real_verification")
    complete = all(gates[name] for name in required)
    blockers = list(closed.get("blocking_reasons") or closed.get("blocking") or [])
    if complete:
        blockers = [item for item in blockers if item != "operator_sequence_required"]
        if not closed.get("exploit_results"):
            blockers.append("no_verified_exploit")
    elif "operator_sequence_required" not in blockers:
        blockers.append("operator_sequence_required")
    if not gates["idl_available"]:
        blockers.append("idl_unavailable")
    if not gates["accounts_resolved"]:
        blockers.append("accounts_unresolved")
    if not gates["pdas_resolved"]:
        blockers.append("pdas_unresolved")
    if not gates["fork_state_captured"]:
        blockers.append("fork_state_missing")
    if not gates["before_after_captured"]:
        blockers.append("before_after_missing")
    if not gates["independent_validation_passed"]:
        blockers.append("independent_validation_missing")
    closed["blocking_reasons"] = list(dict.fromkeys(blockers))
    closed["benchmark"] = {"protocol": "sanctum", "ai_enabled": bool(ai_enabled),
                            "gates": gates, "complete": complete,
                            "n": len(closed.get("exploit_results") or []),
                            "n_zero_valid": True,
                            "closure": "operator_sequence_required_removed" if complete else "C_fail_closed"}
    if not complete:
        closed["state"] = "candidate"
        closed["fallback_used"] = "C"
    return closed


def _yes(value: Any) -> str:
    return "yes" if value else "no"


def render_benchmark_report(results: list[dict[str, Any]]) -> str:
    rows = []
    sections = []
    for result in results:
        item = close_benchmark_result(result, ai_enabled=bool(result.get("ai_enabled", False)))
        benchmark = item["benchmark"]
        label = "IA=true" if benchmark["ai_enabled"] else "IA=false"
        gates = benchmark["gates"]
        rows.append(f"| {label} | {_yes(gates['idl_available'])} | {_yes(gates['source_available'])} | "
                    f"{_yes(gates['accounts_resolved'])} | {_yes(gates['pdas_resolved'])} | "
                    f"{_yes(gates['attack_plans_present'])} | {_yes(gates['fork_state_captured'])} | "
                    f"{_yes(gates['before_after_captured'])} | {_yes(gates['independent_validation_passed'])} | "
                    f"{len(item.get('exploit_results') or [])} | {item.get('state', 'candidate')} | "
                    f"{item.get('verification_level', 'synthetic_simulation')} |")
        sections.append(f"## {label}\n\n- `blocking_reasons`: {item.get('blocking_reasons', [])}\n"
                        f"- `N`: {benchmark['n']} (`N=0` válido quando tentativas e bloqueios estão registrados)\n"
                        f"- `closure`: `{benchmark['closure']}`\n")
    return "# RELATORIO_BENCHMARK_SANCTUM\n\n" \
        "Benchmark de fechamento do ciclo adversarial Sanctum. Nenhum campo é " \
        "preenchido por inferência; C permanece fail-closed.\n\n" \
        "| Modo | IDL | Source | Accounts | PDAs | Attack plans | Fork state | Before/after | Independent validation | N | State | Simulation |\n" \
        "|---|---|---|---|---|---|---|---|---|---:|---|---|\n" + "\n".join(rows) + "\n\n" + "\n".join(sections) + \
        "\n## Regra de fechamento\n\n`operator_sequence_required` só é removido quando adapter, planos, " \
        "fork, transações, before/after, validação independente e `real_verification` " \
        "estão simultaneamente comprovados. N=0 é um resultado válido quando as " \
        "tentativas e seus bloqueios permanecem no relatório.\n"


def write_benchmark_report(results: list[dict[str, Any]], path: str | Path = "RELATORIO_BENCHMARK_SANCTUM.md") -> Path:
    target = Path(path)
    target.write_text(render_benchmark_report(results), encoding="utf-8")
    return target


__all__ = ["benchmark_gates", "close_benchmark_result", "render_benchmark_report",
           "write_benchmark_report"]
