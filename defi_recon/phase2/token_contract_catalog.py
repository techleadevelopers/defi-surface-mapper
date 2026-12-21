"""Deterministic architecture catalogs and conservative fork scenario runner."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

ARCHITECTURES = {"token_contract", "amm", "lending_cdp", "stake_pool", "bridge", "launchpad"}
CATALOG_ROOTS = (Path(__file__).resolve().parents[2] / "knowledge",
                 Path(__file__).resolve().parents[1] / "knowledge")
CATALOG_PATH = CATALOG_ROOTS[1] / "token_contract_techniques.yaml"

_TECHNIQUE_LABELS = {
    "signer_check_missing": "Verificação de assinatura",
    "account_signer_owner_writable": "Validação de conta e assinatura",
    "account_substitution": "Troca de conta",
    "fee_bypass": "Bypass de taxa",
    "fee_manipulation": "Manipulação de taxa",
    "fee_rounding": "Arredondamento de taxa",
    "owner_check_missing": "Verificação de proprietário",
    "admin_authorization": "Autorização administrativa",
    "admin_authorization_bypass": "Bypass de autorização",
    "unsafe_cpi": "CPI não validada",
    "cpi_authority_confusion": "Confusão de autoridade em CPI",
    "reentrancy_state_order": "Ordem de estado em reentrância",
    "reentrancy_swap": "Reentrância em troca",
    "upgrade_authority": "Autoridade de upgrade",
    "upgrade_authority_misconfig": "Configuração de upgrade",
    "reinitialization": "Reinicialização de estado",
    "reinit_attack": "Ataque de reinicialização",
    "pda_seed_collision": "Colisão de PDA",
    "integer_overflow": "Overflow aritmético",
    "integer_underflow": "Underflow aritmético",
    "overflow_underflow": "Overflow e underflow",
    "precision_rounding": "Perda de precisão",
    "oracle_price_manipulation": "Manipulação de preço",
    "stale_oracle_price": "Preço desatualizado",
    "pause_bypass": "Bypass de pausa",
    "whitelist_bypass": "Bypass de lista permitida",
    "allocation_limit_bypass": "Bypass de limite de alocação",
    "multiple_purchase_bypass": "Bypass de compra múltipla",
    "fallback_unknown_instruction": "Caminho de instrução desconhecido",
    "unknown_instruction_discriminator": "Discriminador desconhecido",
    "dos_compute_accounts": "DoS por contas e computação",
    "dos_purchase": "DoS na compra",
}


def technique_label(entry: dict[str, Any] | None) -> str:
    """Return a short user-facing label; technical IDs stay in JSON only."""
    entry = entry if isinstance(entry, dict) else {}
    suffix = str(entry.get("id") or "").rsplit(".", 1)[-1]
    if suffix in _TECHNIQUE_LABELS:
        return _TECHNIQUE_LABELS[suffix]
    category_labels = {
        "account_validation": "Validação de conta", "authorization": "Autorização",
        "arithmetic": "Aritmética", "fees": "Taxas", "fee": "Taxas",
        "oracle_pricing": "Preço e oráculo", "lifecycle": "Ciclo de vida",
        "cpi": "CPI", "reentrancy": "Reentrância", "dos": "Resistência a DoS",
    }
    return category_labels.get(str(entry.get("category") or "").lower(), "Verificação de segurança")


def _catalog_path(architecture: str) -> Path:
    filename = f"{architecture}_techniques.yaml"
    for root in CATALOG_ROOTS:
        candidate = root / filename
        if candidate.is_file():
            return candidate
    return CATALOG_ROOTS[0] / filename


def load_architecture_catalog(architecture: str, path: str | Path | None = None) -> dict[str, Any]:
    architecture = str(architecture or "").strip().lower()
    source = Path(path) if path else _catalog_path(architecture)
    with source.open("r", encoding="utf-8") as handle:
        value = yaml.safe_load(handle) or {}
    if not isinstance(value, dict) or not isinstance(value.get("techniques"), list):
        raise ValueError(f"{architecture}_catalog_invalid")
    return value


def load_token_contract_catalog(path: str | Path = CATALOG_PATH) -> dict[str, Any]:
    return load_architecture_catalog("token_contract", path)


def _surfaces(record: dict[str, Any]) -> set[str]:
    values: set[str] = set()
    for source in (record.get("contract_analysis"), record.get("risk_surface"), record.get("surfaces")):
        if isinstance(source, dict):
            raw = source.get("surfaces") if isinstance(source.get("surfaces"), dict) else source
            if isinstance(raw, dict):
                values.update(str(key).lower() for key, value in raw.items() if value)
                for key in ("price_sources", "oracle", "oracles", "fees", "oracle_pricing"):
                    if raw.get(key):
                        values.add(key)
            for key in ("source_surfaces", "risk_surfaces"):
                if isinstance(source.get(key), (list, tuple, set)):
                    values.update(str(item).lower() for item in source[key])
        elif isinstance(source, (list, tuple, set)):
            values.update(str(item).lower() for item in source)
    return values


def _evidence(record: dict[str, Any]) -> dict[str, bool]:
    observation = record.get("onchain_observation") if isinstance(record.get("onchain_observation"), dict) else {}
    provenance = record.get("evidence_provenance") if isinstance(record.get("evidence_provenance"), dict) else {}
    deployment = record.get("deployment") if isinstance(record.get("deployment"), dict) else {}
    for program in record.get("programs") or []:
        if not isinstance(program, dict):
            continue
        deployment = {**deployment, **program}
        for item in program.get("deployment_evidence") or []:
            if isinstance(item, dict):
                deployment = {**deployment, **item}
    owner = deployment.get("program_account_owner") or observation.get("owner") or record.get("program_account_owner")
    executable = (deployment.get("program_account_executable") is True or
                  observation.get("executable") is True or record.get("program_account_executable") is True)
    elf = bool(deployment.get("bytecode_hash") or record.get("bytecode_hash") or observation.get("bytecode_hash")) and bool(
        deployment.get("elf_size") or record.get("elf_size") or observation.get("elf_size") or
        (provenance.get("checks") or {}).get("deployed_bytecode_hash"))
    owner_ok = bool(owner) and (str(owner).startswith("BPFLoader") or (provenance.get("checks") or {}).get("loader") is True)
    return {"program_account": bool(owner or executable or observation), "program_owner_bpf": owner_ok,
            "program_executable": executable, "bytecode_elf": elf}


def _applies(entry: dict[str, Any], evidence: dict[str, bool], surfaces: set[str], record: dict[str, Any]) -> bool:
    rule = entry.get("applies_when")
    if isinstance(rule, dict):
        if rule.get("always") is True:
            return True
        wanted = {str(item).lower() for item in rule.get("surfaces_any", []) if isinstance(item, str)}
        return not wanted or bool(wanted & surfaces)
    if not isinstance(rule, list) or not rule:
        return True
    facts = {"has_bytecode": evidence["bytecode_elf"],
             "has_accounts": bool(record.get("accounts") or record.get("resolved_accounts") or record.get("fork_accounts")),
             "has_oracle": bool({"oracle", "oracles", "oracle_pricing", "price_sources"} & surfaces),
             "has_surface_oracle": bool({"oracle", "oracles", "oracle_pricing", "price_sources"} & surfaces),
             "has_surface_oracle_pricing": bool({"oracle", "oracles", "oracle_pricing", "price_sources"} & surfaces),
             "has_fees": "fees" in surfaces,
             "has_surface_fees": "fees" in surfaces}
    return all(facts.get(str(item).lower(), True) for item in rule)


def _missing_preconditions(entry: dict[str, Any], evidence: dict[str, bool]) -> list[str]:
    aliases = {"elf_present": "bytecode_elf", "has_bytecode": "bytecode_elf",
               "account_executable": "program_executable", "owner_bpf": "program_owner_bpf",
               "program_account": "program_account"}
    missing = []
    for item in entry.get("preconditions", []) if isinstance(entry.get("preconditions"), list) else []:
        key = aliases.get(str(item), str(item))
        if key in evidence and not evidence[key]:
            missing.append(str(item))
    return missing


def build_architecture_catalog(record: dict[str, Any]) -> dict[str, Any]:
    architecture = str(record.get("architecture") or "").lower()
    if architecture not in ARCHITECTURES:
        return {"enabled": False, "source": "catalog", "architecture": architecture,
                "techniques": [], "scenarios": [], "reason": "architecture_catalog_unavailable"}
    catalog = load_architecture_catalog(architecture)
    evidence = _evidence(record)
    mandatory = {"program_account": evidence["program_account"], "owner_bpf": evidence["program_owner_bpf"],
                 "executable": evidence["program_executable"], "bytecode_elf": evidence["bytecode_elf"],
                 "fork_local_available": bool(record.get("fork_local_available", True))}
    mandatory_ready = all(mandatory.values())
    mandatory_missing = [key for key, passed in mandatory.items() if not passed]
    surfaces = _surfaces(record)
    techniques, scenarios = [], []
    for index, entry in enumerate(catalog["techniques"]):
        # Preserve malformed entries as explicit records too. A bad catalog
        # row is data-quality evidence, never a reason to silently shorten the
        # catalog.
        if not isinstance(entry, dict):
            entry = {"id": f"{architecture}.catalog_entry_{index}",
                     "description": "Malformed catalog entry", "source": "catalog"}
            applicable = False
            missing = ["catalog_entry_invalid"]
        else:
            applicable = _applies(entry, evidence, surfaces, record)
            missing = _missing_preconditions(entry, evidence)
            if not applicable:
                missing = ["applies_when_false"] + missing
        if not mandatory_ready:
            missing = [f"mandatory_{item}" for item in mandatory_missing] + missing
        item = {**entry, "source": "catalog", "preconditions_evaluated": evidence,
                "missing_preconditions": list(dict.fromkeys(missing))}
        techniques.append(item)
        scenarios.append({"id": entry.get("id"), "technique_id": entry.get("id"),
                          "label": technique_label(entry), "source": "catalog",
                          "applicable": applicable, "status": "candidate",
                          "reason": ";".join(f"precondition_failed:{x}" for x in missing),
                          "severity_hint": entry.get("severity_hint"), "test_strategy": entry.get("test_strategy"),
                          "handler": entry.get("handler")})
    return {"enabled": True, "source": "catalog", "architecture": architecture,
            "catalog_path": str(_catalog_path(architecture)), "catalog_version": catalog.get("version"),
            "surfaces": sorted(surfaces), "evidence": evidence, "mandatory_gates": mandatory,
            "offensive_ready": mandatory_ready, "techniques": techniques, "scenarios": scenarios,
            "counts": {"techniques": len(techniques), "scenarios": len(scenarios), "total_yaml": len(catalog["techniques"]),
                       "applicable": sum(1 for s in scenarios if s.get("applicable")), "executable": 0,
                       "not_executable": 0}}


def build_token_contract_catalog(record: dict[str, Any]) -> dict[str, Any]:
    return build_architecture_catalog(record)


def catalog_hypotheses(result: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"id": t.get("id"), "label": technique_label(t), "text": t.get("description"), "title": t.get("id"), "category": t.get("category"),
             "description": t.get("description"), "preconditions": t.get("preconditions"),
             "test_strategy": t.get("test_strategy"), "severity_hint": t.get("severity_hint"),
             "source": "catalog", "instruction_names": []} for t in result.get("techniques", []) if isinstance(t, dict)]


def execute_catalog_scenarios(result: dict[str, Any], record: dict[str, Any], *, fork: str = "local") -> list[dict[str, Any]]:
    from ..exploits.run import run_scenario
    if not isinstance(result, dict):
        return []
    program_id = str(record.get("program_id") or (record.get("program_ids") or [""])[0])
    context = {"fork": fork, "fork_available": result.get("mandatory_gates", {}).get("fork_local_available", False),
               "mandatory_gates": result.get("offensive_ready") is True,
               "fork_started": result.get("fork_started") if "fork_started" in result else None,
               "fork_start_reason": result.get("fork_start_reason"),
               "require_real_receipt": result.get("require_real_receipt") is True,
               "rpc_url": record.get("fork_rpc_url") or record.get("rpc_url"),
               "instruction_bindings": (record.get("idl") or {}).get("instructions") if isinstance(record.get("idl"), dict) else None,
               "accounts": record.get("resolved_accounts") or record.get("accounts") or record.get("fork_accounts"),
               "logs_findings_refs": [f"findings_{program_id}.jsonl"] if program_id else []}
    output = []
    for scenario in result.get("scenarios", []):
        if not isinstance(scenario, dict):
            continue
        if scenario.get("applicable") is False:
            output.append({"id": scenario.get("id"), "technique_id": scenario.get("technique_id"),
                           "source": "catalog", "fork": fork, "handler": scenario.get("handler"),
                           "label": scenario.get("label"),
                           "confirmed": False, "execution_attempted": False,
                           "status": "not_executable", "reason": scenario.get("reason") or "precondition_failed",
                           "fork_evidence": {"fork": fork, "transaction_mounted": False,
                                             "transaction_executed": False, "tx_signature_or_hash": None,
                                             "internal_execution_id": f"scenario:{scenario.get('id')}",
                                             "slot": None, "logs": [],
                                             "state_before": None, "state_after": None, "state_diff": None,
                                             "invariants_verified": [], "reason": scenario.get("reason") or "precondition_failed",
                                             "logs_findings_refs": context["logs_findings_refs"]}})
        else:
            output.append(run_scenario(scenario, context))
    counts = result.setdefault("counts", {})
    counts["executable"] = sum(1 for item in output if item.get("status") in {"confirmed", "inconclusive", "rejected"})
    counts["not_executable"] = sum(1 for item in output if item.get("status") == "not_executable")
    counts["confirmed"] = sum(1 for item in output if item.get("status") == "confirmed" and item.get("confirmed") is True)
    return output


def _state_hash(state: Any) -> str | None:
    if isinstance(state, dict):
        for key in ("hash", "state_hash", "snapshot_hash"):
            if isinstance(state.get(key), str):
                return state[key]
    return None


def techniques_applied(results: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Create the stable, export-facing technique execution contract."""
    output = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        evidence = item.get("fork_evidence") if isinstance(item.get("fork_evidence"), dict) else {}
        output.append({
            "id": item.get("technique_id") or item.get("id"),
            "label": item.get("label") or "Verificação de segurança",
            "status": item.get("status") or "not_executable",
            "reason": item.get("reason"),
            "fork_tx": evidence.get("tx_signature_or_hash"),
            "slot": evidence.get("slot"),
            "logs": list(evidence.get("logs") or []),
            "state_before": evidence.get("state_before"),
            "state_after": evidence.get("state_after"),
            "state_diff": evidence.get("state_diff"),
            "before_hash": evidence.get("before_hash") or _state_hash(evidence.get("state_before")),
            "after_hash": evidence.get("after_hash") or _state_hash(evidence.get("state_after")),
            "invariants_checked": list(evidence.get("invariants_verified") or []),
            "logs_ref": list(evidence.get("logs_findings_refs") or []),
        })
    return output


__all__ = ["CATALOG_PATH", "load_architecture_catalog", "load_token_contract_catalog", "build_architecture_catalog",
           "build_token_contract_catalog", "catalog_hypotheses", "execute_catalog_scenarios",
           "technique_label", "techniques_applied"]
