from pathlib import Path

import yaml

from defi_recon.exploits.run import run_scenario
from defi_recon.phase2.token_contract_catalog import (
    ARCHITECTURES,
    build_architecture_catalog,
    execute_catalog_scenarios,
)


def _record(architecture: str) -> dict:
    return {
        "architecture": architecture,
        "fork_local_available": True,
        "fork_accounts": ["program"],
        "onchain_observation": {
            "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
            "executable": True,
            "bytecode_hash": "abc",
            "elf_size": 100,
        },
        "contract_analysis": {"source_surfaces": {"fees": True, "oracle_pricing": True}},
    }


def test_every_architecture_catalog_entry_is_loaded_without_truncation():
    for architecture in ARCHITECTURES:
        path = Path("knowledge") / f"{architecture}_techniques.yaml"
        expected = len((yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("techniques", []))
        result = build_architecture_catalog(_record(architecture))
        assert result["counts"]["total_yaml"] == expected
        assert len(result["techniques"]) == expected
        assert len(result["scenarios"]) == expected


def test_applicable_handlers_without_real_fork_execution_are_not_executable():
    result = build_architecture_catalog(_record("token_contract"))
    executions = execute_catalog_scenarios(result, _record("token_contract"))
    assert len(executions) == result["counts"]["total_yaml"]
    assert any(item["reason"] == "handler_stub_or_unavailable" for item in executions)
    assert all(item["status"] in {"inconclusive", "not_executable", "rejected", "confirmed"}
               for item in executions)
    assert all(not item.get("execution_attempted")
               for item in executions if item.get("reason") == "handler_stub_or_unavailable")


def test_non_applicable_scenarios_are_explicit_not_executable():
    scenario = {"id": "catalog.no_oracle", "applicable": False, "reason": "precondition_failed:no_oracle_surface"}
    result = run_scenario(scenario, {"fork": "local", "fork_available": True, "mandatory_gates": True})
    assert result["status"] == "not_executable"
    assert "no_oracle_surface" in result["reason"]


def test_handler_contract_accepts_run_context(monkeypatch):
    from defi_recon.exploits import run as runner

    monkeypatch.setattr(runner, "_load_handler", lambda _: lambda context: {
        "status": "inconclusive",
        "reason": "observação insuficiente",
        "fork_evidence": {"transaction_executed": False},
    })
    result = runner.run_scenario(
        {"id": "catalog.context_handler", "handler": "ignored"},
        {"fork": "local", "fork_available": True, "mandatory_gates": True},
    )
    assert result["status"] == "not_executable"
    assert result["reason"] == "handler_stub_no_real_fork_execution"


def test_mandatory_gate_failure_is_not_executable_for_every_scenario():
    result = build_architecture_catalog({**_record("token_contract"), "onchain_observation": {}})
    executions = execute_catalog_scenarios(result, {**_record("token_contract"), "onchain_observation": {}})
    assert len(executions) == result["counts"]["total_yaml"]
    assert all(item["status"] == "not_executable" for item in executions)
