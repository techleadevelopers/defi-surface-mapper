from defi_recon import cli


def _case():
    return {
        "id": "11111111111111111111111111111111",
        "program_ids": ["11111111111111111111111111111111"],
        "programs": [{"program_id": "11111111111111111111111111111111"}],
        "architecture": "token_contract",
        "protocol": "generic",
        "risk_surface": {},
        "contract_analysis": {"surfaces": {}},
        "source_snapshot": {"status": "captured"},
        "idl": {"instructions": [{"name": "mint", "args": []}]},
    }


def test_ia_false_skips_openrouter_and_stays_c(monkeypatch):
    def fail_if_called(**_kwargs):
        raise AssertionError("OpenRouter must not be called when IA=false")

    monkeypatch.setattr(cli, "generate_security_hypotheses", fail_if_called)
    monkeypatch.setattr(cli, "generate_executable_p3_batch", fail_if_called)
    _, finding = cli._verify_case(_case(), {}, {
        "IA": "false", "OPENROUTER_API_KEY": "present-but-disabled",
    }, dry_run=True)
    assert finding.ai_enabled is False
    assert finding.ai_disabled_reason == "ai_disabled_by_config"
    assert finding.ai_generation["status"] == "disabled"
    assert finding.p3_executables == []
    assert finding.fallback_used == "C"
    assert finding.verification_level == "synthetic_simulation"


def test_ia_true_without_key_falls_back_without_openrouter(monkeypatch):
    def fail_if_called(**_kwargs):
        raise AssertionError("OpenRouter must not be called without a key")

    monkeypatch.setattr(cli, "generate_security_hypotheses", fail_if_called)
    _, finding = cli._verify_case(_case(), {}, {"IA": "true"}, dry_run=True)
    assert finding.ai_enabled is False
    assert finding.ai_disabled_reason == "ai_disabled_no_key"
    assert finding.ai_security_analysis["status"] == "disabled"
    assert finding.state == "candidate"
