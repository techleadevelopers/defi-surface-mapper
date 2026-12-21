from defi_recon.report import terminal_scan_progress, terminal_scan_report


def _finding():
    return {
        "protocol_id": "program-1", "program_ids": ["program-1"],
        "architecture": "token_contract", "autonomous_mode": "EXECUTION_READY",
        "repo_url": "https://github.com/example/protocol",
        "idl_url": "https://example.test/inf_controller.json",
        "idl_metadata": {"loaded": True, "instruction_count": 27,
                         "compatibility": {"status": "unverified", "reasons": ["reproducible_build_hash_missing"]}},
        "contract_analysis": {"source_surfaces": {"authority": True, "fees": True}},
        "ai_security_analysis": {"provider": "gemini", "count": 5, "status": "ready"},
        "autonomous_sequence_plan": {"status": "insufficient", "missing": ["idl_compatibility"],
                                     "reason": "idl_bytecode_compatibility_unverified"},
        "simulation": {"fork": "local", "status": "inconclusive", "error": "operator_sequence_required"},
        "exploit_results": [], "severity": "info", "hypothesis_quality": 0,
        "state": "candidate", "fallback_used": "C", "verification_level": "synthetic_simulation",
        "verification_gates": {"blocking_reasons": ["hypothesis_incomplete"]},
    }


def test_terminal_report_is_generic_and_has_no_placeholder_literals():
    output = terminal_scan_report(_finding(), "findings_program-1.jsonl")
    assert "MINI" not in output
    assert "Alvo: program-1" in output
    assert "Interface (IDL): Não verificada (build reproduzível ausente)" in output
    assert "Ofensiva: 0 (não avaliado)" in output
    assert "reproducible_build_hash_missing" not in output
    assert "N/A" not in output
    assert "<" not in output and ">" not in output


def test_terminal_progress_uses_finding_data():
    output = terminal_scan_progress(_finding())
    assert "program-1" in output
    assert "Leitura do projeto: protocol" in output
    assert "Áreas sensíveis: autoridade · taxas" in output
    assert "⬢" in output
