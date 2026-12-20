from defi_recon import cli
from defi_recon.phase2.fork_sim import run_simulation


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
    assert finding.verification_level == "recon_only"
    assert finding.verification_level_reason == "no_scenarios_executed"


def test_ia_true_without_key_falls_back_without_openrouter(monkeypatch):
    def fail_if_called(**_kwargs):
        raise AssertionError("OpenRouter must not be called without a key")

    monkeypatch.setattr(cli, "generate_security_hypotheses", fail_if_called)
    _, finding = cli._verify_case(_case(), {}, {"IA": "true"}, dry_run=True)
    assert finding.ai_enabled is False
    assert finding.ai_disabled_reason == "ai_disabled_no_key"
    assert finding.ai_security_analysis["status"] == "disabled"
    assert finding.state == "candidate"


def test_deterministic_fork_flag_does_not_run_without_ready_p3():
    case = _case() | {
        "protocol": "hylo", "_ai_enabled": False,
        "_deterministic_fork_enabled": True, "p3_executables": [],
        "ai_disabled_reason": "ai_disabled_by_config",
    }
    result = run_simulation(case, {}, {}, dry_run=False)
    assert result.error == "ai_disabled_by_config"
    assert result.autonomous_mode == "ANALYSIS_READY"


def test_deterministic_fork_flag_reaches_local_preflight_when_p3_is_ready():
    case = _case() | {
        "protocol": "hylo", "_ai_enabled": False,
        "_deterministic_fork_enabled": True,
        "p3_executables": [{"instructions": [{"name": "mint"}], "sequence": []}],
    }
    result = run_simulation(case, {}, {}, dry_run=False)
    assert result.error != "ai_disabled_by_config"
    assert result.error in {"operator_sequence_required", "simulation_unavailable", "fork_accounts_missing"}


def test_non_ready_plan_is_analysis_only_even_when_ai_is_enabled():
    case = _case() | {
        "protocol": "sanctum", "_ai_enabled": True,
        "_analysis_only": True,
        "execution_blocking": ["idl_bytecode_compatibility_unverified"],
        "ai_security_analysis": {"status": "ready", "hypotheses": [{"id": "h1"}]},
    }
    result = run_simulation(case, {}, {}, dry_run=False)
    assert result.autonomous_mode == "ANALYSIS_READY"
    assert result.error == "idl_bytecode_compatibility_unverified"
    assert result.fork == "local"
