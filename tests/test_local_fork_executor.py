from defi_recon.phase2.local_fork_executor import LocalForkAttackExecutor


KEY = "11111111111111111111111111111111"


def _plan(identifier):
    return {"hypothesis_id": identifier, "status": "ready", "instructions": [{
        "instruction": "swap", "args": {"amount": 1},
        "accounts": [{"name": "pool", "address": KEY}],
    }]}


def _rpc_factory():
    slots = iter([1, 2, 3, 4, 5, 6])
    def rpc(method, params):
        if method == "getHealth":
            return "ok"
        if method == "getSlot":
            return next(slots, 10)
        if method == "getAccountInfo":
            return {"value": {"owner": "owner", "lamports": 100, "data": ["AQ==", "base64"]}}
        raise AssertionError(method)
    return rpc


def _executor(**overrides):
    kwargs = {
        "rpc_url": "http://127.0.0.1:8899",
        "rpc_call": _rpc_factory(),
        "keypair_factory": lambda: "local-keypair",
        "instruction_builder": lambda **kw: kw["plan"]["instructions"],
        "signer": lambda built, keypair: {"signed": built},
        "sender": lambda signed, url: "tx-signature",
        "liquidity_provider": lambda keypair, url, liquidity: True,
        "independent_validator": lambda before, after, plan: {"passed": True},
        "economic_calculator": lambda before, after, plan: {
            "pnl_usd": 2.0, "fees_costs_usd": 0.2, "slippage_usd": 0.3,
            "capital_usd": 0.5, "artificial_conditions": False,
        },
    }
    kwargs.update(overrides)
    return LocalForkAttackExecutor(**kwargs)


def test_executes_local_plan_and_captures_before_after_diff():
    result = _executor().execute_many([_plan("h1")])
    assert result.status == "verified"
    assert result.verification_level == "real_verification"
    assert result.exploit_results[0]["simulation_evidence"][0]["executor_state_diff"]


def test_validator_missing_is_fail_closed():
    result = _executor(rpc_url="https://mainnet.example").execute_many([_plan("h1")])
    assert result.status == "candidate"
    assert result.error == "validator_missing"


def test_multiple_plans_require_reset_and_reset_between_plans():
    resets = []
    executor = _executor(fork_reset=lambda url, index, plan: resets.append(index) or True)
    result = executor.execute_many([_plan("h1"), _plan("h2")])
    assert result.status == "verified"
    assert resets == [1]


def test_multiple_plans_without_reset_are_fail_closed():
    result = _executor().execute_many([_plan("h1"), _plan("h2")])
    assert result.status == "candidate"
    assert result.error == "reset_missing"


def test_missing_liquidity_is_fail_closed():
    result = _executor(liquidity_provider=None).execute_many([_plan("h1")])
    assert result.error == "liquidity_missing"


def test_signing_child_environment_does_not_inherit_secrets(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "must-not-pass")
    env = _executor()._child_env([KEY])
    assert "OPENROUTER_API_KEY" not in env
    assert "GITHUB_TOKEN" not in env
    assert env["DEFI_RECON_FORK_RPC_URL"] == "http://127.0.0.1:8899"
