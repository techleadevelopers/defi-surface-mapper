from defi_recon.phase1 import source_intel
from defi_recon.phase1 import onchain_binding
from defi_recon.phase2 import verification
from defi_recon.models import SimulationResult, verification_level_for_simulation
from defi_recon import cli
from defi_recon.report import terminal_scan_progress


def test_public_github_metadata_does_not_require_token(monkeypatch):
    class Response:
        ok = True

        def __init__(self, payload):
            self._payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    calls = []

    def get(url, headers, timeout):
        calls.append((url, headers))
        if "/commits/" in url:
            return Response({"sha": "abc123"})
        return Response({"default_branch": "main", "archived": False})

    monkeypatch.setattr(source_intel.requests, "get", get)
    result = source_intel.inspect_public_source(
        "https://github.com/acme/protocol", "PROGRAM", {},
    )
    assert result["status"] == "available"
    assert result["deployment"]["commit_hash"] == "abc123"
    assert all("Authorization" not in headers for _, headers in calls)


def test_rpc_summary_deduplicates_secondary_provider_ids():
    sources = [
        {"role": "primary", "provider_id": "helius"},
        {"role": "secondary_1", "provider_id": "helius"},
        {"role": "secondary_2", "provider_id": "helius"},
        {"role": "secondary_3", "provider_id": "quicknode"},
    ]
    summary = verification.summarize_rpc_diagnostics([], sources=sources)
    assert summary["secondary_providers"] == ["helius", "quicknode"]


def test_fallback_c_without_results_is_not_called_synthetic_simulation():
    simulation = SimulationResult(status="inconclusive", fallback_used="C")
    assert verification_level_for_simulation(simulation) == (
        "recon_only", "no_scenarios_executed"
    )


def test_executable_program_deployment_retains_program_account_type(monkeypatch):
    class Response:
        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    program = {
        "context": {"slot": 10},
        "value": {"owner": source_intel.UPGRADEABLE_LOADER_ID,
                   "executable": True, "data": ["", "base64"]},
    }
    monkeypatch.setattr(source_intel, "_rpc", lambda *_args: {"result": program})
    result = source_intel.inspect_program_deployment("rpc", "PROGRAM")
    assert result["account_type"] == "program_account"
    assert result["program_account_executable"] is True


def test_non_program_deployment_is_terminal_for_autonomous_analysis():
    record = {"programs": [{"deployment_evidence": [{
        "status": "not_program", "account_type": "token_mint_account",
        "program_account_executable": False,
    }]}]}
    reason = cli._non_program_reason(record)
    assert reason == "not_program_account"
    cli._apply_non_program_gate(record, reason)
    assert record["architecture"] == "unknown"
    assert record["contract_analysis"] == {}
    assert record["risk_surface"] == {}
    assert record["ai_enabled"] is False
    assert record["execution_blocking"] == ["not_program_account"]


def test_platform_tools_sdk_resolves_nested_volume_layout(tmp_path):
    sdk = tmp_path / "v1.52" / "platform-tools" / "platform-tools-sdk" / "sbf"
    sdk.mkdir(parents=True)
    assert onchain_binding._sbf_sdk_path({
        "SOLANA_PLATFORM_TOOLS_DIR": str(tmp_path),
        "SBF_SDK_PATH": str(tmp_path / "missing"),
    }) == str(sdk)


def test_report_does_not_emit_bytecode_for_non_program():
    finding = {
        "program_ids": ["MINT"], "autonomous_mode": "ANALYSIS_READY",
        "simulation": {"fork": "local"}, "programs": [],
        "deployment_binding": {"programs": [{
            "deployment_evidence": [{"account_type": "token_mint_account"}]
        }]},
        "architecture": "unknown", "architecture_basis": "onchain_not_program",
        "contract_analysis": {}, "scan_state": "not_assessed",
        "severity": "info", "state": "not_assessed", "fallback_used": "C",
        "verification_level": "recon_only", "verification_gates": {},
    }
    output = terminal_scan_progress(finding)
    assert "Leitura da conta: o alvo não é um programa executável" in output
    assert "Bytecode intake" not in output
