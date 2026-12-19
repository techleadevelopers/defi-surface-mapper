"""Phase 7 regression contract: incomplete evidence never becomes a negative result."""

import json

from defi_recon import cli
from defi_recon.models import SimulationResult
from defi_recon.phase1.onchain_binding import (
    assess_evidence_provenance,
    bind_idl_to_deployment,
    run_embedded_drift_verifier,
)
from defi_recon.phase2.fork_sim import _independent_validation, run_simulation
from defi_recon.phase2.p3_generator import generate_security_hypotheses
from defi_recon.phase2 import p3_generator
from defi_recon.phase2.scorer import canonical_scan_result
from defi_recon.phase2 import verification
from defi_recon.report import terminal_scan_report
from defi_recon.storage import write_jsonl


def _ai_case(status="unavailable", hypotheses=None):
    return {
        "ai_security_analysis": {
            "status": status,
            "provider": "gemini" if status == "ready" else None,
            "hypotheses": hypotheses or [],
        },
        "hypothesis_inventory": {"plans": []},
    }


def test_ai_unavailable_zero_hypotheses_is_not_assessed():
    result = canonical_scan_result(_ai_case(), [], SimulationResult(status="inconclusive"))
    assert result["state"] == "not_assessed"
    assert result["counters"]["hypotheses_generated"] == 0
    assert result["counters"]["confirmed_exploits"] == 0
    assert result["state"] != "no_viable_path_found"


def test_three_loaded_hypotheses_have_consistent_counters():
    hypotheses = [{"text": f"h-{i}"} for i in range(3)]
    record = _ai_case("ready", hypotheses)
    record["hypothesis_inventory"] = {"plans": [
        {"hypothesis_id": f"h-{i}", "status": "ready"} for i in range(3)
    ]}
    result = canonical_scan_result(record, hypotheses, SimulationResult(status="inconclusive"))
    assert result["counters"]["hypotheses_generated"] == 3
    assert result["counters"]["hypotheses_loaded"] == 3
    assert result["counters"]["hypotheses_executable"] == 3
    assert result["counters"]["scenarios_total"] == 3
    assert result["state"] == "inconclusive"


def test_ai_provider_timeout_is_explicitly_unavailable():
    def timeout(*args, **kwargs):
        raise TimeoutError("provider timeout")

    result = generate_security_hypotheses(
        idl={"instructions": [{"name": "mint", "args": []}]},
        contract_analysis={}, risk_surface={}, source_snapshot={},
        env={"OPENROUTER_API_KEY": "test-key"}, http_post=timeout,
    )
    assert result["status"] == "unavailable"
    assert result["provider_attempts"][0]["diagnostic"]["error_category"] == "network_timeout"


def test_ai_fallback_continues_after_provider_503(monkeypatch):
    calls = []
    content = json.dumps({"hypotheses": [{
        "id": "h1", "title": "fee control", "surface": "fees",
        "instruction_names": ["mint"], "preconditions": [],
        "expected_observation": "fee changes", "refutation_criterion": "no change",
        "confidence": "low"
    }]})

    def fake_call(provider, body, env):
        calls.append(provider)
        if provider == "gemini":
            return {"provider": provider, "status": "unavailable",
                    "error": "provider_http_error", "http_status": 503}
        return {"choices": [{"message": {"content": content}}]}

    monkeypatch.setattr(p3_generator, "_call_provider", fake_call)
    result = generate_security_hypotheses(
        idl={"instructions": [{"name": "mint", "args": []}]},
        contract_analysis={}, risk_surface={}, source_snapshot={},
        env={"AI_FALLBACK_ORDER": "gemini,groq", "GEMINI_API_KEY": "g",
             "GROQ_API_KEY": "q"})
    assert calls == ["gemini", "groq"]
    assert result["status"] == "ready"
    assert result["provider"] == "groq"


def test_rpc_429_and_5xx_are_diagnosed(monkeypatch):
    class Response:
        def __init__(self, code):
            self.status_code = code

        def raise_for_status(self):
            raise RuntimeError(str(self.status_code))

    for code, category in ((429, "rate_limited"), (503, "provider_outage")):
        monkeypatch.setattr(verification.requests, "post", lambda *a, _code=code, **k: Response(_code))
        result = verification.read_only_rpc(
            {"name": "rpc", "url": "https://rpc.example.invalid", "read_only": True}, "getSlot")
        assert result["rpc_diagnostics"][0]["http_status"] == code
        assert result["rpc_diagnostics"][0]["error_category"] == category


def test_partial_rpc_failure_preserves_successful_observation(monkeypatch):
    class Response:
        status_code = 200

        def __init__(self, payload):
            self.payload = payload

        def raise_for_status(self):
            return None

        def json(self):
            return self.payload

    calls = iter([
        RuntimeError("first provider failed"),
        Response({"result": {"value": {"owner": "OWNER", "lamports": 1}}}),
    ])

    def post(*args, **kwargs):
        value = next(calls)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr(verification.requests, "post", post)
    result = verification.check_onchain_observation(
        {"pools": [{"account": "POOL"}]},
        {"SOLANA_RPC_URL": "https://rpc-one.invalid", "SOLANA_RPC_URL_1": "https://rpc-two.invalid"},
    )
    assert result["accounts"][0]["exists"] is True
    assert len(result["rpc_diagnostics"]) == 2
    assert result["attempted_rpcs"] == ["https://rpc-one.invalid", "https://rpc-two.invalid"]


def test_invalid_idl_compatibility_is_not_promoted():
    result = bind_idl_to_deployment(
        "PROGRAM", {"address": "OTHER", "instructions": [{"name": "mint"}]},
        {"bytecode_hash": "a" * 64}, source_bytecode_hash="a" * 64,
    )
    assert result["status"] == "incompatible"
    assert "idl_program_address_mismatch" in result["reasons"]


def test_missing_reproducible_build_hash_is_a_blocker():
    result = run_embedded_drift_verifier(
        "PROGRAM", {"address": "PROGRAM", "instructions": [{"name": "mint"}]},
        {"bytecode_hash": "a" * 64},
    )
    assert result["status"] == "unverified"
    assert result["reason"] == "reproducible_build_hash_missing"
    provenance = assess_evidence_provenance(
        "PROGRAM", {"address": "PROGRAM", "instructions": [{"name": "mint"}]},
        {"program_id": "PROGRAM", "program_account_owner": "BPFLoader2111111111111111111111111111111111",
         "program_account_executable": True, "bytecode_hash": "a" * 64},
        {"status": "available", "commit_hash": "abc"}, result,
    )
    assert provenance["status"] == "unverified"
    assert "reproducible_build_hash_missing" in provenance["reasons"]


def test_fork_provider_outage_is_unavailable_not_negative(monkeypatch):
    monkeypatch.setattr("defi_recon.phase2.fork_sim.validator_available", lambda *a, **k: False)
    result = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": "operator_sequence.py"},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "missing-validator"}, dry_run=False,
    )
    assert result.status == "unavailable"
    assert result.verification_level != "real_verification"


def test_synthetic_simulation_is_distinct_from_real_execution():
    result = canonical_scan_result(
        {"ai_security_analysis": {"status": "ready", "hypotheses": [{"text": "h"}]},
         "hypothesis_inventory": {"plans": [{"status": "ready"}]}},
        [{"text": "h"}],
        SimulationResult(status="inconclusive", data_source="synthetic_fixture",
                         verification_level="synthetic_simulation"),
    )
    assert result["state"] == "inconclusive"
    assert result["counters"]["confirmed_exploits"] == 0


def test_independent_validation_failure_is_explicit():
    result = _independent_validation(
        {"invariant_violated": True}, {"invariant_violated": False,
        "slot": 10, "before": {"POOL": {"x": 1}}, "after": {"POOL": {"x": 1}},
        "diff": {"POOL": {}}}, {},
        [{"account": "POOL", "slot": 10, "before": {"x": 1}, "after": {"x": 1},
          "diff": {}, "criterion": "invariant"}],
    )
    assert result["passed"] is False
    assert result["status"] == "invalid"


def test_successful_execution_without_confirmation_is_not_a_negative_claim():
    sim = SimulationResult(status="verified", fork="local", exploit_results=[{"status": "rejected"}])
    result = canonical_scan_result(
        {"ai_security_analysis": {"status": "ready", "hypotheses": [{"text": "h"}]},
         "hypothesis_inventory": {"plans": [{"status": "ready"}]}}, [{"text": "h"}], sim)
    assert result["state"] == "rejected"
    assert result["counters"]["confirmed_exploits"] == 0


def test_cli_json_jsonl_and_terminal_share_canonical_state(tmp_path):
    finding = {
        "protocol_id": "sanctum", "program_ids": ["PROGRAM"], "architecture": "token_contract",
        "scan_state": "inconclusive", "scan_counters": {"hypotheses_generated": 3,
        "confirmed_exploits": 0}, "ai_security_analysis": {"status": "ready", "count": 3},
        "simulation": {"fork": "local", "status": "inconclusive", "data_source": "synthetic_fixture"},
        "verification_gates": {"blocking_reasons": ["simulation_not_verified"]},
        "state": "candidate", "severity": "info", "verification_level": "synthetic_simulation",
    }
    payload = cli._finding_json(finding)
    path = tmp_path / "finding.jsonl"
    write_jsonl(str(path), [payload])
    persisted = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    report = terminal_scan_report(payload, str(path))
    assert persisted["scan_state"] == payload["scan_state"] == "inconclusive"
    assert persisted["scan_counters"] == payload["scan_counters"]
    assert "Scan state:      inconclusive" in report
    assert "Evidence stages:" in report
