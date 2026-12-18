from defi_recon.phase2.hylo_runtime import attach_hylo_runtime, make_idl_decoder, runtime_preflight


def test_runtime_preflight_is_fail_closed_without_local_resources():
    missing = runtime_preflight({"protocol": "hylo", "idl": {}}, {}, "http://127.0.0.1:8899")
    assert "hylo_idl_account_layout_missing" in missing
    assert "hylo_accounts_missing" in missing
    assert "legitimate_liquidity_provider_missing" in missing
    assert "fork_reset_command_missing" in missing


def test_runtime_rejects_non_local_endpoint():
    result = attach_hylo_runtime({"protocol": "hylo"}, {}, "https://api.mainnet-beta.solana.com")
    assert result["_hylo_runtime_error"] == "non_local_execution_endpoint"


def test_idl_decoder_requires_explicit_account_layout_and_decodes_primitives():
    decoder = make_idl_decoder({"accounts": [{"name": "Hylo", "type": {
        "kind": "struct", "fields": [{"name": "amount", "type": "u64"}]}}]})
    assert decoder is not None
    result = decoder("hylo", b"\0" * 8 + (7).to_bytes(8, "little"), {})
    assert result["fields"] == {"amount": 7}
