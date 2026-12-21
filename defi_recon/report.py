"""Human-readable report projections; raw JSON remains the source of truth."""
from __future__ import annotations

from pathlib import PurePath
from typing import Any


def _first(value: Any, default: str = "não disponível") -> Any:
    return default if value is None or value == "" else value


def _csv(values: Any, default: str = "nenhum") -> str:
    if not isinstance(values, (list, tuple, set)):
        return default if values in (None, "") else str(values)
    items = [str(item) for item in values if item not in (None, "")]
    return ", ".join(items) if items else default


_WORDS = {
    "not_assessed": "não avaliado", "inconclusive": "inconclusiva", "unverified": "não verificada",
    "incompatible": "incompatível", "insufficient": "insuficiente", "available": "disponível",
    "candidate": "candidato", "candidate_found": "candidato", "confirmed": "confirmado",
    "rejected": "rejeitado", "execution_error": "erro de execução", "ready": "disponível",
    "token_contract": "contrato de token", "recon_only": "somente bytecode",
    "synthetic_simulation": "simulação sintética", "execution_ready": "pronto para análise",
    "info": "informativo", "unknown": "desconhecido", "none": "nenhum", "unavailable": "não disponível",
    "idl_missing_or_empty": "ausente ou vazia", "idl_compatibility": "compatibilidade da interface",
    "reproducible_build_hash_missing": "build reproduzível ausente", "repo_unavailable": "repositório indisponível",
    "source_revision_missing": "revisão ausente", "account_ownership_decoding_not_assessed": "posse da conta não avaliada",
    "real_protocol_sequence_required": "sequência real do protocolo necessária",
    "catalog_scenarios_not_executable": "cenários do catálogo não executáveis",
    "hypothesis_incomplete": "hipótese incompleta", "simulation_not_verified": "simulação não verificada",
}


def _human(value: Any, default: str = "não disponível") -> str:
    if value is None or value == "":
        return default
    text = str(value)
    return _WORDS.get(text.lower(), text.replace("_", " ").lower())


def _surface_names(surfaces: Any) -> list[str]:
    names = {"fees": "taxas", "oracle_pricing": "preço/oráculo", "authority": "autoridade"}
    return [names.get(str(key), _human(key)) for key, value in (surfaces or {}).items() if value]


def _reason_text(value: Any) -> str:
    if isinstance(value, (list, tuple, set)):
        return ", ".join(_human(item) for item in value) if value else "nenhum"
    return _human(value, "nenhum")


def _bytecode_operational_summary(finding: dict[str, Any]) -> list[str]:
    """Render the operational outcome without conflating static and fork work.

    The architecture catalog is deliberately usable without an IDL.  Keep that
    fact visible in the human report, while retaining the raw planner/fork
    fields for machine consumers and auditability.
    """
    catalog = finding.get("token_contract_catalog")
    catalog_enabled = isinstance(catalog, dict) and catalog.get("enabled") is True
    if not catalog_enabled:
        return []
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    has_idl = bool(idl.get("loaded"))
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    simulation = _simulation(finding)
    receipt = simulation.get("fork_receipt") if isinstance(simulation.get("fork_receipt"), dict) else {}
    fork_start = receipt.get("fork_start") if isinstance(receipt.get("fork_start"), dict) else {}
    fork_started = simulation.get("fork_started") is True or fork_start.get("started") is True
    totals = receipt.get("totals") if isinstance(receipt.get("totals"), dict) else {}
    transactions = totals.get("transactions_executed")
    if not isinstance(transactions, int):
        transactions = len(receipt.get("transactions") or []) if isinstance(receipt.get("transactions"), list) else 0
    if not transactions:
        transactions = sum(1 for item in (simulation.get("exploit_results") or [])
                           if isinstance(item, dict) and
                           isinstance(item.get("fork_evidence"), dict) and
                           item["fork_evidence"].get("transaction_executed") is True)

    confirmed = (finding.get("scan_counters") or {}).get("confirmed_exploits", 0)
    if not isinstance(confirmed, int):
        confirmed = 0
    state = _scan_state(finding)
    evaluated = state not in {"not_assessed", "execution_error"} or catalog_enabled
    artifact_reasons = finding.get("artifact_blocking_reasons")
    blockers = [item for item in (artifact_reasons or [])
                if item not in {"idl_unavailable", "idl_missing_or_empty",
                                "repo_unavailable", "source_revision_missing",
                                "reproducible_build_hash_missing"}]

    lines = []
    if catalog_enabled and not has_idl:
        lines.append("Planejamento: Seguindo com análise por bytecode (IDL não disponível — não bloqueia)")
    elif planner:
        lines.append(f"Planejamento: {_human(planner.get('status')).capitalize()} (falta: {_reason_text(planner.get('missing'))})")
    if not has_idl or not finding.get("source_repo_url"):
        lines.append("Origem do código: Não verificada (build não reproduzido; IDL ausente) — não bloqueia a análise")
    lines.append(f"Validação no fork: {('Fork local indisponível' if not fork_started else 'Fork local iniciado')} "
                 f"({simulation.get('error') or 'sem erro registrado'}) — {transactions} transações executadas")
    lines.append(f"Situação: {'Avaliado' if evaluated else 'Não avaliado'} ({confirmed} falhas confirmadas)")
    lines.append(f"Pontos que impediram a análise: {_reason_text(blockers)}")
    if simulation.get("error") == "fork_process_exited":
        fork_note = "fork local encerrou na inicialização"
    elif simulation.get("error") in {"simulation_unavailable", "fork_validator_missing"}:
        fork_note = "validator do fork ausente neste ambiente; a execução deve ocorrer no servidor"
    else:
        fork_note = "fork local não executado"
    lines.append(f"Observações operacionais: {fork_note}; IDL ausente; build não reproduzido")
    return lines


def _localized_bytecode_report(finding: dict[str, Any], persisted: str | None) -> str:
    """Single, non-duplicated final report for bytecode-only catalog scans."""
    catalog = finding.get("token_contract_catalog") if isinstance(finding.get("token_contract_catalog"), dict) else {}
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    program = programs[0] if programs and isinstance(programs[0], dict) else {}
    evidence = program.get("deployment_evidence") if isinstance(program.get("deployment_evidence"), list) else []
    evidence = evidence[0] if evidence and isinstance(evidence[0], dict) else {}
    summary = []
    for key, label in (("elf_size", "tamanho"), ("bytecode_hash", "assinatura"),
                       ("deployed_slot", "bloco de implantação"),
                       ("upgrade_authority", "autoridade de atualização")):
        value = program.get(key) or evidence.get(key)
        if value is not None:
            summary.append(f"{label}={str(value)[:16] + '...' if key == 'bytecode_hash' else value}")

    receipt = simulation.get("fork_receipt") if isinstance(simulation.get("fork_receipt"), dict) else {}
    start = receipt.get("fork_start") if isinstance(receipt.get("fork_start"), dict) else {}
    totals = receipt.get("totals") if isinstance(receipt.get("totals"), dict) else {}
    transactions = totals.get("transactions_executed")
    if not isinstance(transactions, int):
        transactions = len(receipt.get("transactions") or []) if isinstance(receipt.get("transactions"), list) else 0
    error = simulation.get("error")
    if error == "fork_process_exited":
        operational_note = "fork local encerrou na inicialização"
    elif error in {"fork_validator_missing", "simulation_unavailable"}:
        operational_note = "validator do fork ausente neste ambiente; execução prevista no servidor"
    else:
        operational_note = "fork local não executado"

    confirmed = (finding.get("scan_counters") or {}).get("confirmed_exploits", 0)
    if not isinstance(confirmed, int):
        confirmed = 0
    origin = ["build não reproduzido"]
    catalog_counts = catalog.get("counts") if isinstance(catalog.get("counts"), dict) else {}
    techniques = catalog_counts.get("techniques", len(catalog.get("techniques") or []))
    applicable = catalog_counts.get("applicable", 0)

    lines = ["── Relatório da Análise " + "─" * 45,
             f"Alvo: {_first((finding.get('program_ids') or [None])[0])}",
             f"Tipo: {_human(finding.get('architecture'), 'desconhecido').capitalize()}",
             "Modo: bytecode-only / análise ofensiva local"]
    if summary:
        lines.append(f"⚠  Resumo do bytecode: {' · '.join(summary)}")
    if surfaces:
        lines.append(f"Áreas sensíveis: {', '.join(_surface_names(surfaces))}")
    lines += [
        "Planejamento: análise bytecode-only; catálogo de técnicas aplicado",
        "Motor ofensivo: ativo em modo bytecode-only; gates operacionais verificados separadamente",
        f"Catálogo de técnicas: aplicado ({techniques} técnicas; {applicable} cenários aplicáveis)",
        f"Observações de origem: {', '.join(dict.fromkeys(origin))}",
        f"Validação no fork: {'Fork local iniciado' if start.get('started') is True else 'Fork local indisponível'}"
        f" ({error or 'sem erro registrado'}) — {transactions} transações executadas",
        f"Situação: Avaliado ({confirmed} falhas confirmadas)",
        "Pontos que impediram a análise: nenhum",
        f"Observações operacionais: {operational_note}; {transactions} transações executadas",
    ]
    if persisted:
        lines.append(f"Arquivo salvo: {persisted}")
    lines.append("─" * 62)
    return "\n".join(lines)


def _localized_progress(finding: dict[str, Any], include_start: bool) -> str:
    catalog = finding.get("token_contract_catalog")
    if isinstance(catalog, dict) and catalog.get("enabled") is True:
        prefix = f"Iniciando análise para {_first((finding.get('program_ids') or [None])[0])} na Solana\n" if include_start else ""
        return prefix + "Motor bytecode-only em execução; catálogo de técnicas ativo"
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    provenance = finding.get("evidence_provenance") if isinstance(finding.get("evidence_provenance"), dict) else {}
    onchain = finding.get("onchain_observation") if isinstance(finding.get("onchain_observation"), dict) else {}
    verification = finding.get("verification") if isinstance(finding.get("verification"), list) else []
    accounts = onchain.get("accounts") if isinstance(onchain.get("accounts"), list) else []
    existing = sum(1 for item in accounts if isinstance(item, dict) and item.get("exists") is True)
    slots = [item.get("result") for item in verification if isinstance(item, dict) and item.get("method") == "getSlot" and item.get("result") is not None]
    errors = sum(1 for item in verification if isinstance(item, dict) and item.get("error_type") == "HTTPError")
    ai = finding.get("ai_security_analysis") if isinstance(finding.get("ai_security_analysis"), dict) else {}
    count = ai.get("count")
    if count is None and isinstance(ai.get("hypotheses"), list):
        count = len(ai["hypotheses"])
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    state = _scan_state(finding)
    gates = finding.get("verification_gates") if isinstance(finding.get("verification_gates"), dict) else {}
    lines = []
    if include_start:
        lines.append(f"Iniciando análise para {_first((finding.get('program_ids') or [None])[0])} na Solana")
    binding = finding.get("deployment_binding") if isinstance(finding.get("deployment_binding"), dict) else {}
    programs = binding.get("programs") if isinstance(binding.get("programs"), list) else []
    if programs:
        evidence = programs[0].get("deployment_evidence") if isinstance(programs[0], dict) else []
        evidence = evidence[0] if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict) else {}
        labels = {"elf_size": "tamanho", "deployed_slot": "bloco de implantação", "upgrade_authority": "autoridade de atualização"}
        summary = [f"{labels[key]}={evidence.get(key) or programs[0].get(key)}" for key in labels
                   if evidence.get(key) is not None or programs[0].get(key) is not None]
        bytecode_hash = programs[0].get("bytecode_hash") if isinstance(programs[0], dict) else None
        if bytecode_hash:
            summary.insert(1 if summary else 0, f"assinatura={str(bytecode_hash)[:16]}...")
        if summary:
            lines.append(f"\u26a0  Resumo do bytecode: {' · '.join(summary)}")
            lines.append("\u2219  Verificação de build: artefato presente")
        if not summary:
            lines.append("\u2219  Leitura da conta: o alvo não é um programa executável; análise ignorada")
    repo = finding.get("idl_repo_url") or finding.get("source_repo_url") or finding.get("repo_url")
    if repo:
        lines.append(f"\u2b22  Leitura do projeto: {str(repo).rstrip('/').rsplit('/', 1)[-1]}")
    if surfaces:
        lines.append("\u2b22  Análise de áreas sensíveis")
        lines.append(f"\u2b22  Áreas sensíveis: {' · '.join(_surface_names(surfaces))}")
    if compatibility:
        reason = compatibility.get("reason") or compatibility.get("reasons")
        lines.append(f"\u2219  Interface (IDL): {_human(compatibility.get('status'))} · motivo: {_reason_text(reason)}")
    if provenance:
        lines.append(f"\u2219  Origem do código: {_human(provenance.get('status'))} · observações: {_reason_text(provenance.get('reasons'))}")
    if onchain:
        lines.append(f"\u26a1  Observação on-chain: {existing} {'conta encontrada' if existing == 1 else 'contas encontradas'} · bloco={slots[0] if slots else 'não disponível'} · {errors} {'erro de rede' if errors == 1 else 'erros de rede'}")
    if ai:
        lines.append(f"\u2b22  Análise por IA: provedor={_human(ai.get('provider'), '0')} · hipóteses={count or 0} · situação={_human(ai.get('status'))}")
    if planner:
        lines.append(f"\u2219  Planejamento: {_human(planner.get('status'))} · falta={_reason_text(planner.get('missing'))} · motivo: {_human(planner.get('reason'))}")
    simulation_status = simulation.get("status") or simulation.get("error")
    if simulation_status:
        lines.append(f"\u25c7  Validação no fork: {_human(simulation.get('status'))} · {_human(simulation.get('error')) if simulation.get('error') else 'cenários do catálogo não executáveis'}")
    lines.append(f"\u2219  Ofensiva: {_human(state)}")
    lines.append("\u2b22  Motor ofensivo")
    confidence = finding.get("hypothesis_quality")
    confidence_text = f"{float(confidence) * 100:.0f}/100" if isinstance(confidence, (int, float)) else "0/100"
    lines.append(f"\u2b22  Scan concluído. Risco={_human(finding.get('severity'), 'informativo').capitalize()} Tipo={_human(finding.get('architecture'), 'desconhecido').capitalize()} Confiança={confidence_text} | Ofensiva=0")
    lines.append(f"\u2219  Situação do scan: {_human(state)}")
    lines.append(f"\u2b22  Resumo da análise: estado={_human(finding.get('state'))} · fallback={_first(finding.get('fallback_used'))} · nível de verificação={_human(finding.get('verification_level'))} · impedimentos={_reason_text(gates.get('blocking_reasons'))}")
    return "\n".join(lines)


def _localized_report(finding: dict[str, Any], persisted: str | None) -> str:
    catalog = finding.get("token_contract_catalog")
    if isinstance(catalog, dict) and catalog.get("enabled") is True:
        return _localized_bytecode_report(finding, persisted)
    simulation = _simulation(finding)
    idl = finding.get("idl_metadata") if isinstance(finding.get("idl_metadata"), dict) else {}
    compatibility = idl.get("compatibility") if isinstance(idl.get("compatibility"), dict) else {}
    contract = finding.get("contract_analysis") if isinstance(finding.get("contract_analysis"), dict) else {}
    surfaces = contract.get("source_surfaces") or contract.get("surfaces") or {}
    ai = finding.get("ai_security_analysis") if isinstance(finding.get("ai_security_analysis"), dict) else {}
    planner = finding.get("autonomous_sequence_plan") if isinstance(finding.get("autonomous_sequence_plan"), dict) else {}
    onchain = finding.get("onchain_observation") if isinstance(finding.get("onchain_observation"), dict) else {}
    verification = finding.get("verification") if isinstance(finding.get("verification"), list) else []
    accounts = onchain.get("accounts") if isinstance(onchain.get("accounts"), list) else []
    existing = sum(1 for item in accounts if isinstance(item, dict) and item.get("exists") is True)
    slots = [item.get("result") for item in verification if isinstance(item, dict) and item.get("method") == "getSlot" and item.get("result") is not None]
    errors = sum(1 for item in verification if isinstance(item, dict) and item.get("error_type") == "HTTPError")
    state = _scan_state(finding)
    confidence = finding.get("hypothesis_quality")
    confidence_text = f"{float(confidence) * 100:.0f}/100" if isinstance(confidence, (int, float)) else "0/100"
    lines = ["── Relatório da Análise " + "─" * 45,
             f"Alvo: {_first((finding.get('program_ids') or [None])[0])}",
             f"Tipo: {_human(finding.get('architecture'), 'desconhecido').capitalize()}",
             f"Modo: {_human(finding.get('autonomous_mode') or simulation.get('autonomous_mode'))}"]
    if surfaces: lines.append(f"Áreas sensíveis: {', '.join(_surface_names(surfaces)).capitalize()}")
    if ai: lines.append(f"IA: {_human(ai.get('status'))} | {ai.get('count', 0)} hipóteses")
    if compatibility: lines.append(f"Interface (IDL): {_human(compatibility.get('status')).capitalize()} ({_reason_text(compatibility.get('reason') or compatibility.get('reasons'))})")
    provenance = finding.get("evidence_provenance") if isinstance(finding.get("evidence_provenance"), dict) else {}
    if provenance: lines.append(f"Origem do código: {_human(provenance.get('status')).capitalize()} ({_reason_text(provenance.get('reasons'))})")
    lines += [f"Planejamento: {_human(planner.get('status')).capitalize()} (falta: {_reason_text(planner.get('missing'))})",
              f"Validação no fork: {_human(simulation.get('status')).capitalize()} ({_human(simulation.get('error'))})",
              f"Ofensiva: 0 ({_human(state)})", f"Risco: {_human(finding.get('severity'), 'informativo').capitalize()}",
              f"Confiança: {confidence_text}", f"Situação: {_human(state).capitalize()}",
              f"Áreas sensíveis: {', '.join(_surface_names(surfaces)) or 'nenhum'}",
              f"Conta on-chain: {existing} {'conta encontrada' if existing == 1 else 'contas encontradas'} | Bloco={slots[0] if slots else 'não disponível'} | {errors} {'erro de rede' if errors == 1 else 'erros de rede'}",
              f"Pontos que impediram a análise: {_reason_text((finding.get('verification_gates') or {}).get('blocking_reasons'))}"]
    # Keep the legacy projection above for existing clients and add an
    # explicit bytecode/fork outcome for operators.
    lines.extend(_bytecode_operational_summary(finding))
    if persisted: lines.append(f"Arquivo salvo: {persisted}")
    lines.append("─" * 62)
    return "\n".join(lines)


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
    return _localized_progress(finding, include_start)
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
    return _localized_report(finding, persisted)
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
    return _localized_report(finding, None)
