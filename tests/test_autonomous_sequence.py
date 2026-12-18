from defi_recon.phase2.autonomous_sequence import (
    build_sequence_plan,
    execute_plan,
    parse_idl,
)
from defi_recon.phase2.hypothesis import generate_hypotheses
from defi_recon.phase2 import fork_sim


def _idl(*names):
    return {"instructions": [{
        "name": name,
        "accounts": [{"name": "state", "isMut": True, "isSigner": False,
                      "pda": {"seeds": [{"kind": "const", "value": [1]}]}}],
        "args": [{"name": "amount", "type": "u64"}],
    } for name in names]}


def test_idl_parser_preserves_accounts_pdas_and_arguments():
    instructions = parse_idl(_idl("buy"))
    assert instructions[0].name == "buy"
    assert instructions[0].args == [{"name": "amount", "type": "u64"}]
    assert instructions[0].accounts[0]["pda"]["seeds"]


def test_launchpad_plan_uses_only_idl_instructions():
    case = {"protocol": "mockpump", "architecture": "launchpad",
            "idl": _idl("create", "buy", "migrate", "sell")}
    plan = build_sequence_plan(case)
    assert plan.status == "ready"
    assert [step["instruction"] for step in plan.steps] == [
        "create", "buy", "migrate", "sell"]
    assert all(step["source"] == "case.idl" for step in plan.steps)


def test_missing_idl_is_fail_closed():
    plan = build_sequence_plan({"protocol": "mockpump", "architecture": "launchpad"})
    assert plan.status == "insufficient"
    assert plan.reason == "real_protocol_sequence_required"


def test_hylo_stablecoin_plan_and_hypothesis_are_idl_driven():
    case = {
        "protocol": "hylo", "architecture": "stablecoin",
        "risk_surface": {"cache_window": "epoch", "price_sources": ["live", "stored"]},
        "contract_analysis": {"surfaces": {"minting": ["mint_stablecoin_lst"]}},
        "idl": _idl("mint_stablecoin_lst", "redeem_stablecoin_lst",
                     "initialize_protocol", "update_lst_prices", "register_lst",
                     "pause_protocol", "update_lst_swap_fee"),
    }
    plan = build_sequence_plan(case)
    assert plan.status == "ready"
    assert {step["stage"] for step in plan.steps} >= {
        "mint_burn", "authority_admin", "oracle_price", "collateral",
        "freeze_pause", "fees_taxes",
    }
    hypotheses = generate_hypotheses(case)
    assert hypotheses[0].text == "stablecoin mint/redeem paths can mix live and epoch-stored prices"
    assert hypotheses[0].quality == 1.0


def test_hylo_token_contract_uses_stablecoin_price_hypothesis_first():
    case = {
        "protocol": "hylo", "architecture": "token_contract",
        "risk_surface": {"cache_window": "epoch", "price_sources": ["live", "stored"]},
        "contract_analysis": {"surfaces": {}},
    }
    hypotheses = generate_hypotheses(case)
    assert hypotheses[0].text == "stablecoin mint/redeem paths can mix live and epoch-stored prices"
    assert hypotheses[0].quality == 1.0


def test_ready_plan_requires_registered_adapter_and_then_executes(monkeypatch):
    case = {"protocol": "mockpump", "architecture": "launchpad",
            "idl": _idl("create", "buy", "migrate", "sell")}
    plan = build_sequence_plan(case)
    assert execute_plan(case, plan) is None

    called = {}

    def adapter(**kwargs):
        called.update(kwargs)
        return {"status": "verified", "reproduction": True,
                "invariant_violated": True, "observed": {"state": "after"}}

    monkeypatch.setitem(__import__(
        "defi_recon.phase2.autonomous_sequence", fromlist=["_ADAPTERS"]
    )._ADAPTERS, "mockpump", adapter)
    result = execute_plan(case, plan, rpc_url="http://127.0.0.1:8899")
    assert result["status"] == "verified"
    assert called["plan"]["steps"][1]["instruction"] == "buy"


def test_autonomous_adapter_uses_fork_observation_before_promoting(monkeypatch, tmp_path):
    case = {"protocol": "mockpump", "architecture": "launchpad",
            "program_ids": ["PROGRAM"], "fork_accounts": ["PROGRAM"],
            "idl": _idl("create", "buy", "migrate", "sell"),
            "simulation_result_path": str(tmp_path / "result.json"),
            "simulation_result_dir": str(tmp_path)}

    def adapter(**kwargs):
        return {"status": "verified", "reproduction": True,
                "invariant_violated": True, "net_usd": 10.0,
                "artificial_conditions": False}

    monkeypatch.setitem(__import__(
        "defi_recon.phase2.autonomous_sequence", fromlist=["_ADAPTERS"]
    )._ADAPTERS, "mockpump", adapter)
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k:
                        type("Proc", (), {"returncode": None,
                                           "terminate": lambda self: None,
                                           "wait": lambda self, timeout: None})())
    snapshots = iter([
        {"slot": 1, "accounts": {"PROGRAM": {"lamports": 1}}},
        {"slot": 2, "invariant_violated": True,
         "economic": {"pnl_usd": 20.0, "fees_costs_usd": 1.0,
                       "slippage_usd": 1.0, "capital_usd": 8.0},
         "accounts": {"PROGRAM": {"lamports": 2}}},
    ])
    monkeypatch.setattr(fork_sim, "_read_fork_state", lambda *a, **k: next(snapshots))
    result = fork_sim.run_simulation(case, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.verification_level == "real_verification", result.__dict__
    assert result.independent_validation["passed"] is True
    assert result.autonomous_sequence_plan["status"] == "ready"
