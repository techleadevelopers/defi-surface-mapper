from defi_recon.phase2 import verification
from defi_recon.phase2.p3_generator import generate_security_hypotheses


def test_rpc_failure_persists_sanitized_diagnostic(monkeypatch):
    def fail(*args, **kwargs):
        raise TimeoutError("request timed out; api-key=SECRET must not persist")

    monkeypatch.setattr(verification.requests, "post", fail)
    result = verification.check_onchain_observation(
        {"pools": [{"account": "POOL"}]},
        {"SOLANA_RPC_URL": "https://mainnet.helius-rpc.com/?api-key=SECRET"},
    )
    assert result["status"] == "unavailable"
    diagnostic = result["rpc_diagnostics"][0]
    assert diagnostic["provider"] == "solana_rpc"
    assert diagnostic["operation"] == "getAccountInfo"
    assert diagnostic["endpoint_classification"] == "rpc:helius"
    assert diagnostic["error_category"] == "network_timeout"
    assert diagnostic["timed_out"] is True
    assert diagnostic["final_outcome"] == "failed"
    assert "SECRET" not in str(result)


def test_rpc_http_status_is_classified_without_endpoint_credentials(monkeypatch):
    class Response:
        status_code = 429

        def raise_for_status(self):
            raise RuntimeError("429")

    monkeypatch.setattr(verification.requests, "post", lambda *args, **kwargs: Response())
    result = verification.read_only_rpc(
        {"name": "helius", "url": "https://mainnet.helius-rpc.com/?api-key=SECRET"},
        "getSlot",
    )
    diagnostic = result["rpc_diagnostics"][0]
    assert diagnostic["http_status"] == 429
    assert diagnostic["error_category"] == "rate_limited"
    assert diagnostic["endpoint_classification"] == "rpc:helius"
    assert "SECRET" not in str(diagnostic)


def test_ai_valid_empty_hypothesis_result_is_distinct_from_invalid_response():
    def post(url, key, body, env):
        return {"choices": [{"message": {"content": '{"hypotheses": []}'}}]}

    result = generate_security_hypotheses(
        idl={"instructions": [{"name": "mint", "args": []}]},
        contract_analysis={}, risk_surface={}, source_snapshot={},
        env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=post,
    )
    assert result["status"] == "valid_empty"
    assert result["hypotheses"] == []
    assert result["count"] == 0


def test_ai_does_not_call_provider_without_idl():
    def fail(*args, **kwargs):
        raise AssertionError("provider must not be called without an IDL")

    result = generate_security_hypotheses(
        idl={}, contract_analysis={}, risk_surface={}, source_snapshot={},
        env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=fail,
    )
    assert result == {"status": "unavailable", "error": "idl_missing_or_empty", "hypotheses": []}


def test_ai_transport_failure_keeps_category_and_final_outcome():
    def post(*args, **kwargs):
        raise TimeoutError("provider timeout")

    result = generate_security_hypotheses(
        idl={"instructions": [{"name": "mint", "args": []}]},
        contract_analysis={}, risk_surface={}, source_snapshot={},
        env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=post,
    )
    assert result["status"] == "unavailable"
    attempt = result["provider_attempts"][0]
    assert attempt["status"] == "unavailable"
    assert attempt["diagnostic"]["error_category"] == "network_timeout"
    assert attempt["diagnostic"]["final_outcome"] == "failed"
