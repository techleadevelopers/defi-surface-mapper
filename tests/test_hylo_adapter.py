import base64

from defi_recon.phase2.hylo import (HyloForkExecutor, HyloStateResolver,
                                    build_hylo_anchor_instructions, _hylo_adapter)


PROGRAM = "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn"
STATE = "11111111111111111111111111111111"
IDL = {"address": PROGRAM, "instructions": [{"name": "mint_stablecoin_exo"}],
       "accounts": [{"name": "Hylo", "discriminator": [0] * 8}]}


def _rpc_accounts(method, params):
    if method == "getProgramAccounts":
        return []
    if method == "getAccountInfo":
        return {"value": {"owner": PROGRAM, "data": [base64.b64encode(b"\x00" * 16).decode(), "base64"],
                           "lamports": 1}}
    return None


def test_hylo_resolver_missing_role_is_c():
    resolver = HyloStateResolver("https://paid-rpc.invalid", rpc_call=_rpc_accounts,
                                 decoder=lambda role, raw, layout: {"role": role})
    result = resolver.resolve({"idl": IDL, "discover": False,
                               "required_accounts": ["hylo"], "accounts": {}})
    assert result.status == "candidate"
    assert result.fallback_used == "C"
    assert "hylo:address_missing" in result.missing


def test_hylo_resolver_decodes_and_validates_account():
    resolver = HyloStateResolver("https://paid-rpc.invalid", rpc_call=_rpc_accounts,
                                 decoder=lambda role, raw, layout: {"role": role, "size": len(raw)})
    result = resolver.resolve({"idl": IDL, "discover": False,
                               "required_accounts": ["hylo"],
                               "accounts": {"hylo": {"address": STATE, "owner": PROGRAM}}})
    assert result.resolved
    assert result.accounts["hylo"]["decoded"]["size"] == 16


def test_hylo_resolver_uses_single_discovered_account_without_env_json():
    from defi_recon.phase2.hylo import _anchor_discriminator
    raw = _anchor_discriminator("Hylo") + b"\0" * 8

    def discover_rpc(method, params):
        if method == "getProgramAccounts":
            return [{"pubkey": STATE, "account": {"data": [base64.b64encode(raw).decode(), "base64"]}}]
        return _rpc_accounts(method, params)

    resolver = HyloStateResolver("https://paid-rpc.invalid", rpc_call=discover_rpc,
                                 decoder=lambda role, raw, layout: {"role": role})
    result = resolver.resolve({"idl": IDL, "required_accounts": ["hylo"], "accounts": {}})
    assert result.resolved
    assert result.accounts["hylo"]["address"] == STATE


def test_hylo_executor_without_liquidity_is_c():
    executor = HyloForkExecutor("http://127.0.0.1:8899", keypair_factory=lambda: object(),
                                airdrop=lambda *args: True, liquidity_provider=lambda *args: False,
                                instruction_builder=lambda **kwargs: [{}], signer=lambda *args: object(),
                                sender=lambda *args: True)
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    result = executor.execute({"p3_sequence": [{"instruction": "mint_stablecoin_exo"}]}, resolution)
    assert result.status == "candidate"
    assert result.error == "legitimate_local_liquidity_missing"


def test_hylo_executor_promotes_only_after_observation_validation_and_economics():
    snapshots = iter([1, 2])
    executor = HyloForkExecutor(
        "http://127.0.0.1:8899", keypair_factory=lambda: object(),
        airdrop=lambda *args: True, liquidity_provider=lambda *args: True,
        instruction_builder=lambda **kwargs: [{"instruction": kwargs["sequence"][0]["instruction"]}],
        signer=lambda instructions, keypair: {"signed": instructions}, sender=lambda *args: "sig",
        rpc_call=lambda method, params: ({"value": {"owner": PROGRAM, "data": ["AA==", "base64"]}}
                                         if method == "getAccountInfo" else next(snapshots)),
        independent_validator=lambda before, after, state: {"passed": True},
        economic_calculator=lambda before, after, state: {"net_usd": 1.0, "pnl_usd": 2.0,
                                                          "fees_costs_usd": 1.0},
    )
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    result = executor.execute({"p3_sequence": [{"instruction": "mint_stablecoin_exo"}]}, resolution)
    assert result.status == "verified"
    assert result.verification_level == "real_verification"
    assert result.fallback_used == "B"


def test_hylo_anchor_builder_requires_explicit_p3_accounts_and_args():
    idl = {"address": PROGRAM, "instructions": [{"name": "mint", "args": [{"name": "amount", "type": "u64"}]}]}
    built = build_hylo_anchor_instructions(
        idl, [{"instruction": "mint", "args": {"amount": 5},
               "accounts": [{"name": "hylo", "isMut": True}]}], {"hylo": STATE})
    assert built[0]["instruction"] == "mint"
    assert built[0]["data"][:8]
    assert built[0]["accounts"][0]["address"] == STATE


def test_hylo_executor_without_p3_sequence_is_c():
    executor = HyloForkExecutor("http://127.0.0.1:8899")
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    result = executor.execute({}, resolution)
    assert result.status == "candidate"
    assert result.error == "p3_sequence_missing"


def test_hylo_descriptive_p3_never_reaches_executor():
    executor = HyloForkExecutor("http://127.0.0.1:8899")
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    result = executor.execute({"p3_research": {"status": "supplied",
                                                 "sequence": ["mint_stablecoin_lst"]}}, resolution)
    assert result.status == "candidate"
    assert result.error == "p3_research_descriptive"


def test_hylo_executable_p3_requires_decoder_and_materialized_liquidity():
    executor = HyloForkExecutor("http://127.0.0.1:8899")
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    manifest = {"instructions": [{"name": "mint", "args": {"amount": 5},
                                   "accounts": [{"name": "hylo", "address": STATE}]}],
                "sequence": [{"instruction": "mint"}]}
    result = executor.execute({"p3_research": manifest, "liquidity": {}}, resolution)
    assert result.error == "p3_decoder_missing"


def test_hylo_batch_requires_fork_reset_and_fails_closed():
    executor = HyloForkExecutor("http://127.0.0.1:8899")
    manifests = [{"exploit_id": "one"}, {"exploit_id": "two"}]
    resolution = type("Resolution", (), {"resolved": True, "accounts": {"hylo": {"address": STATE}},
                                          "state": {}})()
    result = executor.execute_many({}, resolution, manifests)
    assert result.fallback_used == "C"
    assert result.error == "fork_reset_missing"
    assert len(result.exploit_results) == 2


def test_hylo_analysis_ready_calls_ai_without_execution(monkeypatch):
    calls = []

    def fake_generate(**kwargs):
        calls.append(kwargs)
        return {"status": "ready", "exploits": [{"exploit_id": "candidate-1",
                                                    "instructions": [], "sequence": []}]}

    monkeypatch.setattr("defi_recon.phase2.hylo.generate_executable_p3_batch", fake_generate)
    result = _hylo_adapter(
        case={"protocol": "hylo", "_analysis_only": True,
              "hylo_runtime_preflight": ["idl_bytecode_compatibility_unverified"],
              "idl": IDL, "risk_surface": {"stale_pricing": True},
              "contract_analysis": {"surfaces": {"oracle_pricing": {}}}},
        plan={"status": "ready"}, rpc_url=None, env={"OPENROUTER_API_KEY": "test"})
    assert calls
    assert result["ai_generation"]["mode"] == "ANALYSIS_READY"
    assert result["fallback_used"] == "C"
    assert result["hylo_runtime"]["fork_execution"] is False
    assert result["exploit_results"][0]["error"] == "not_executed_analysis_only"
