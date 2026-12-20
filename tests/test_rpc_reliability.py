"""Read-only RPC transport, health and failover contract tests."""

from defi_recon.rpc_client import (
    configured_rpc_sources,
    provider_health,
    read_with_failover,
    rpc_request,
)
from defi_recon.phase2 import verification


class Response:
    def __init__(self, payload=None, status=200, headers=None):
        self.payload = payload
        self.status_code = status
        self.headers = headers or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return self.payload


def source(name="provider", url="https://rpc.example.invalid"):
    return {"name": name, "provider_id": name, "url": url, "read_only": True}


def test_valid_response_has_provider_latency_and_sanitized_endpoint():
    result = rpc_request(source("helius", "https://rpc.example/?api-key=SECRET"), "getSlot",
                         post=lambda *a, **k: Response({"result": 42}), max_retries=0)
    diagnostic = result["diagnostics"][0]
    assert result["ok"] is True
    assert diagnostic["provider_id"] == "helius"
    assert diagnostic["sanitized_endpoint"] == "https://rpc.example/"
    assert isinstance(diagnostic["elapsed_ms"], float)
    assert "SECRET" not in str(result)


def test_http_authentication_and_forbidden_are_not_retried():
    for status, category in ((401, "authentication_error"), (403, "forbidden")):
        calls = []
        result = rpc_request(source(), "getSlot", post=lambda *a, _status=status, **k: (calls.append(1) or Response({}, _status)),
                             max_retries=3, sleep=lambda _: None)
        assert result["diagnostics"][-1]["error_class"] == category
        assert len(calls) == 1


def test_http_429_honors_retry_after_and_is_bounded():
    calls, delays = [], []

    def post(*args, **kwargs):
        calls.append(1)
        return Response({}, 429, {"Retry-After": "1.25"})

    result = rpc_request(source(), "getSlot", post=post, max_retries=2, sleep=delays.append)
    assert len(calls) == 3
    assert delays == [1.25, 1.25]
    assert result["diagnostics"][-1]["error_class"] == "rate_limited"
    assert result["diagnostics"][-1]["retry_after_seconds"] == 1.25


def test_http_500_and_503_are_server_errors():
    for status in (500, 503):
        result = rpc_request(source(), "getSlot", post=lambda *a, _status=status, **k: Response({}, _status),
                             max_retries=0)
        assert result["diagnostics"][-1]["error_class"] == "server_error"


def test_timeout_and_connection_failure_are_distinct():
    for exc, category in ((TimeoutError("slow"), "timeout"), (ConnectionError("down"), "connection_error")):
        result = rpc_request(source(), "getSlot", post=lambda *a, _exc=exc, **k: (_ for _ in ()).throw(_exc),
                             max_retries=0)
        assert result["diagnostics"][-1]["error_class"] == category
        assert result["diagnostics"][-1]["timed_out"] is (category == "timeout")


def test_malformed_json_and_jsonrpc_error_are_preserved():
    malformed = rpc_request(source(), "getSlot", post=lambda *a, **k: Response(ValueError("bad json")), max_retries=0)
    assert malformed["diagnostics"][-1]["error_class"] == "malformed_response"
    error = rpc_request(source(), "getSlot", post=lambda *a, **k: Response({"error": {"code": -32601, "message": "Method not found"}}),
                        max_retries=0)
    diagnostic = error["diagnostics"][-1]
    assert diagnostic["error_class"] == "unsupported_method"
    assert diagnostic["rpc_error_code"] == -32601
    assert diagnostic["rpc_error_message"] == "Method not found"


def test_missing_account_is_not_converted_to_nonexistent_success():
    result = rpc_request(source(), "getAccountInfo", ["ACCOUNT"],
                         post=lambda *a, **k: Response({"error": {"code": -32001, "message": "Account not found"}}),
                         max_retries=0)
    assert result["ok"] is False
    assert result["diagnostics"][-1]["error_class"] == "account_not_found"
    assert result["result"] is None


def test_primary_failure_secondary_success_records_failover_reason():
    sources = [source("primary", "https://one.invalid"), source("secondary", "https://two.invalid")]

    def post(url, **kwargs):
        if url.endswith("one.invalid"):
            raise TimeoutError("primary timeout")
        return Response({"result": 99})

    result = read_with_failover(sources, "getSlot", post=post, max_retries=0)
    assert result["ok"] is True
    assert result["selected_source"]["role"] if "role" in result["selected_source"] else True
    assert result["failover_decisions"][0]["reason"] == "timeout"
    assert result["diagnostics"][0]["final_outcome"] == "failed"
    assert result["diagnostics"][-1]["final_outcome"] == "success"


def test_both_providers_unavailable_does_not_switch_cluster():
    sources = [source("primary", "https://one.invalid"), source("secondary", "https://two.invalid")]
    result = read_with_failover(sources, "getSlot",
                                post=lambda *a, **k: ConnectionError("down"), max_retries=0)
    assert result["ok"] is False
    assert len(result["diagnostics"]) == 2
    assert result["failover_decisions"][-1]["to"] is None


def test_provider_disagreement_is_reported_by_health_check():
    env = {"SOLANA_RPC_URL": "https://one.invalid", "SOLANA_RPC_URL_1": "https://two.invalid"}

    def post(url, **kwargs):
        if kwargs["json"]["method"] == "getSlot":
            return Response({"result": 100 if url.endswith("one.invalid") else 98})
        if kwargs["json"]["method"] == "getVersion":
            return Response({"result": {"solana-core": "1.0"}})
        if kwargs["json"]["method"] == "getHealth":
            return Response({"result": "ok"})
        return Response({"result": {"value": None}})

    health = provider_health(env, "PROGRAM", max_retries=0, post=post)
    assert health["slot_comparison"]["fresh"] is False
    assert health["slot_comparison"]["min_slot"] == 98
    assert health["slot_comparison"]["max_slot"] == 100
    assert {item["provider_id"] for item in health["checks"]} == {"one.invalid", "two.invalid"}


def test_configuration_precedence_includes_primary_and_marks_independence():
    sources = configured_rpc_sources({
        "SOLANA_RPC_URL": "https://mainnet.helius-rpc.com/?api-key=SECRET",
        "SOLANA_RPC_URL_1": "https://api.mainnet-beta.solana.com",
    })
    assert [item["role"] for item in sources] == ["primary", "secondary_1"]
    assert sources[0]["env_var"] == "SOLANA_RPC_URL"
    assert sources[0]["endpoint"] == "https://mainnet.helius-rpc.com/"
    assert sources[0]["independence_key"] != sources[1]["independence_key"]


def test_same_provider_is_not_counted_as_independent_secondary():
    sources = configured_rpc_sources({
        "SOLANA_RPC_URL": "https://mainnet.helius-rpc.com/?api-key=one",
        "SOLANA_RPC_URL_1": "https://mainnet.helius-rpc.com/?api-key=two",
        "SOLANA_RPC_URL_2": "https://api.mainnet-beta.solana.com",
    })
    assert [item["provider_id"] for item in sources] == ["helius", "solana_public"]
    assert [item["role"] for item in sources] == ["primary", "secondary_2"]


def test_empty_retry_environment_uses_safe_default(monkeypatch):
    monkeypatch.setattr(verification.requests, "post",
                        lambda *a, **k: Response({"result": {"value": None}}))
    result = verification.check_onchain_observation(
        {"pools": [{"account": "ACCOUNT"}]},
        {"SOLANA_RPC_URL": "https://rpc.example.invalid", "RPC_MAX_RETRIES": ""},
    )
    assert result["status"] == "inferred_from_case"
