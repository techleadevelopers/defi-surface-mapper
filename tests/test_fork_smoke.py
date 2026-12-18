"""Smoke coverage for the local fork boundary.

These tests mock the external validator process. They do not claim an on-chain
or mainnet verification; they only exercise the contract consumed by the
scorer and the fail-closed unavailable path.
"""

import json
import hashlib
import os
import runpy
import pytest
from pathlib import Path
from types import SimpleNamespace

from defi_recon import cli
from defi_recon.phase2.fork_sim import run_simulation
from defi_recon.phase2.hypothesis import generate_hypotheses
from defi_recon.phase2.scorer import finalize_finding


def _runpy_in_cwd(command, kwargs):
    original = os.getcwd()
    try:
        os.chdir(kwargs["cwd"])
        runpy.run_path(command[1])
    finally:
        os.chdir(original)
    return type("Result", (), {"returncode": 0})()


def test_local_fork_smoke_verified_result_advances_state(tmp_path, monkeypatch):
    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "run_case.py"
    script.write_text(
        "import json; json.dump({"
            "'status': 'verified', 'reproduction': True, 'invariant_violated': True, "
            "'artificial_conditions': False, 'pnl_usd': 12, 'fees_costs_usd': 2, "
            "'observed': {'cap_after': 0, 'state_diff': {'invariant': 'violated'}}, "
            "'evidence': [{'type': 'state_diff', 'account': 'POOL'}], "
            "'economic': {'pnl_usd': 12, 'fees_costs_usd': 2, 'slippage_usd': 0, "
            "'capital_usd': 0, 'net_usd': 10}"
            "}, open(r'" + str(result_path).replace("\\", "\\\\") + "', 'w'))",
        encoding="utf-8",
    )
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "artificial_conditions": False, "pnl_usd": 12, "fees_costs_usd": 2,
        "observed": {"cap_after": 0, "state_diff": {"invariant": "violated"}},
        "evidence": [{"type": "state_diff", "account": "POOL"}],
        "economic": {"pnl_usd": 12, "fees_costs_usd": 2, "slippage_usd": 0,
                     "capital_usd": 0, "net_usd": 10},
    }), encoding="utf-8")

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    monkeypatch.setattr("defi_recon.phase2.fork_sim.shutil.which", lambda _: "validator")
    monkeypatch.setattr("defi_recon.phase2.fork_sim.subprocess.Popen", lambda *a, **k: Process())
    rpc_reads = iter([
        {"slot": 10, "accounts": {"POOL": {"lamports": 100}}},
        {"slot": 11, "accounts": {"POOL": {"lamports": 90}},
         "cap_exceeded": False, "invariant_violated": True,
         "economic": {"pnl_usd": 12, "fees_costs_usd": 2,
                      "slippage_usd": 0, "capital_usd": 0}},
    ])
    monkeypatch.setattr("defi_recon.phase2.fork_sim._read_fork_state",
                        lambda *a, **k: next(rpc_reads))
    monkeypatch.setattr(
        "defi_recon.phase2.fork_sim.subprocess.run",
        lambda *a, **k: type("Result", (), {"returncode": 0})(),
    )

    monkeypatch.setattr("defi_recon.phase2.fork_sim.template_for_architecture",
                        lambda architecture: str(script) if architecture == "lending_cdp" else None)
    simulation = run_simulation(
        {"architecture": "lending_cdp", "fork_accounts": ["POOL", "ORACLE"],
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator", "FORK_URL": "mainnet-beta"}, dry_run=False,
    )
    assert simulation.status == "verified", simulation
    assert simulation.reproduction is True
    assert simulation.invariant_violated is True
    assert simulation.cloned_accounts == ["POOL", "ORACLE"]
    assert simulation.simulation_script == str(script)
    assert simulation.observed["slot_reference"] == 10
    assert simulation.net_usd == 10

    finding = finalize_finding(
        {
            "id": "lending-smoke",
            "gates_passed": True,
            "gates": [
                {"name": "evidence_quality", "passed": True},
                {"name": "verifiability", "passed": True},
            ],
            "search_evidence": [{"source": "idl_catalog", "status": "ok",
                                 "program_id": "P", "idl": {"name": "mock"}}],
        },
        [{"text": "mock invariant", "invariant": "oracle_consistent == True",
          "reproduction_method": "local fork", "refutation_criterion": "invariant holds",
          "quality": 1.0}],
        [], simulation, False,
        {"phase2": {"severity": {}}},
    )
    assert finding.verification_gates["simulation_verified"] is True
    assert "simulation_not_verified" not in finding.verification_gates["blocking_reasons"]
    assert finding.state == "economic_impact_confirmed"
    assert finding.economic_impact["net_usd"] == 10
    assert finding.fork_accounts == ["POOL", "ORACLE"]
    assert simulation.data_source == "operator_script"
    assert finding.verification_level == "real_verification"
    assert finding.verification_level_reason == "operator_script_observed"


def test_operator_script_without_executor_proof_remains_candidate():
    from defi_recon.models import SimulationResult
    from defi_recon.phase2.cap_check import check_caps

    simulation = SimulationResult(
        fork="local", status="verified", reproduction=True,
        invariant_violated=True, caps_bypassed=True,
        data_source="operator_script", simulation_script="operator_sequence.py",
        artificial_conditions=False, pnl_usd=20.0, fees_costs_usd=2.0,
        economic={"pnl_usd": 20.0, "fees_costs_usd": 2.0,
                  "slippage_usd": 1.0, "capital_usd": 5.0},
        independent_validation={}, observed={}, evidence=[],
    )
    case = {"id": "operator-missing-proof", "architecture": "amm",
            "risk_surface": {}}
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert finding.verification_level != "real_verification"
    assert "observed_state_missing" in finding.verification_gates["blocking_reasons"]
    assert "simulation_evidence_missing" in finding.verification_gates["blocking_reasons"]
    assert "independent_validation_missing" in finding.verification_gates["blocking_reasons"]


def test_local_fork_missing_script_is_inconclusive_with_context(monkeypatch):
    from defi_recon.phase2 import fork_sim

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    result = run_simulation(
        {"architecture": "lending_cdp", "fork_accounts": ["POOL"],
         "simulation_script": "missing-script.py"},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, dry_run=False,
    )
    assert result.status == "inconclusive"
    assert result.error == "simulation_script_missing"
    assert result.cloned_accounts == ["POOL"]
    assert result.validator_command


def test_local_fork_smoke_without_validator_fails_closed():
    simulation = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": "template.py",
         "simulation_result_path": "simulation_result.json"},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "definitely-missing-validator"}, dry_run=False,
    )
    assert simulation.status == "unavailable"
    assert simulation.cloned_accounts == ["POOL"]
    assert simulation.validator_command[:4] == [
        "definitely-missing-validator", "--reset", "--url", "mainnet-beta"
    ]

    finding = finalize_finding(
        {"id": "unavailable-smoke"},
        [{"text": "mock invariant", "invariant": "x == True",
          "reproduction_method": "local fork", "refutation_criterion": "x holds",
          "quality": 1.0}],
        [], simulation, False, {"phase2": {"severity": {}}},
    )
    assert finding.state == "candidate"
    assert "simulation_not_verified" in finding.verification_gates["blocking_reasons"]
    assert finding.exploitable is False


def test_architecture_template_without_protocol_sequence_is_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(
        fork_sim.subprocess, "run",
        lambda command, **kwargs: _runpy_in_cwd(command, kwargs),
    )
    result = run_simulation(
        {"architecture": "launchpad", "fork_accounts": ["POOL"]},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, dry_run=False,
    )
    assert result.status == "inconclusive"
    assert result.error == "operator_launch_pool_sequence_required"
    assert result.reproduction is False
    assert result.invariant_violated is False
    assert result.cloned_accounts == ["POOL"]


def test_protocol_reference_sequence_verifies_and_advances_economic_state(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "simulation_result.json"

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    def execute_local_script(command, **kwargs):
        original = os.environ.copy()
        os.environ.update(kwargs["env"])
        try:
            try:
                runpy.run_path(command[1], run_name="__main__")
            except SystemExit as exc:
                assert exc.code in (None, 0)
        finally:
            os.environ.clear()
            os.environ.update(original)
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run", execute_local_script)
    case = {
        "id": "pumpfun-reference",
        "protocol": "pumpfun",
        "architecture": "launchpad",
        "fork_accounts": ["PUMP_PROGRAM", "LAUNCH_POOL"],
        "risk_surface": {"pool_reserves": ["LAUNCH_POOL"]},
        "simulation_result_dir": str(tmp_path),
        "simulation_result_path": str(result_path),
    }
    simulation = run_simulation(
        case, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator", "FORK_URL": "mainnet-beta"},
        dry_run=False,
    )
    assert simulation.status == "inconclusive", simulation
    assert simulation.reproduction is False
    assert simulation.invariant_violated is False
    assert simulation.net_usd is None
    assert simulation.error == "real_protocol_sequence_required"
    assert simulation.command
    assert simulation.script_hash == simulation.simulation_script_sha256
    assert simulation.script_version == "1.0.0"
    assert simulation.cloned_accounts == case["fork_accounts"]
    assert simulation.simulation_script.endswith("scripts\\pumpfun_launchpad.py") or \
        simulation.simulation_script.endswith("scripts/pumpfun_launchpad.py")
    assert json.loads(result_path.read_text(encoding="utf-8"))["accounts_used"] == case["fork_accounts"]

    hypotheses = generate_hypotheses(case)
    assert hypotheses and hypotheses[0].invariant == "launch_state_consistent == True"
    from defi_recon.phase2.cap_check import check_caps
    finding = finalize_finding(case, hypotheses, [], simulation, check_caps(case, simulation),
                               {"phase2": {"severity": {}}})
    assert finding.verification_gates["simulation_verified"] is False
    assert finding.state == "candidate"
    assert finding.data_source == "synthetic_fixture"
    assert "simulation_not_verified" in finding.verification_gates["blocking_reasons"]
    assert finding.economic_impact["net_usd"] is None
    assert finding.simulation.command == simulation.command
    assert finding.simulation.script_hash == simulation.script_hash
    assert finding.simulation.script_version == simulation.script_version
    assert finding.simulation.artificial_conditions is None
    assert simulation.reference_only is True
    assert finding.reference_only is True
    assert finding.economic_impact["reference_only"] is True


def test_operator_sequence_requires_observed_evidence_and_validation():
    from defi_recon.phase2 import fork_sim
    from defi_recon.phase2.cap_check import check_caps

    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True,
        invariant_violated=True, artificial_conditions=False,
        data_source="operator_script", caps_bypassed=True,
        pnl_usd=12.0, fees_costs_usd=2.0,
        independent_validation={"passed": True},
    )
    case = {"id": "operator-missing-observation", "architecture": "launchpad",
            "risk_surface": {"pool_reserves": ["POOL"]}}
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert "observed_state_missing" in finding.verification_gates["blocking_reasons"]
    assert "simulation_evidence_missing" in finding.verification_gates["blocking_reasons"]


def test_kamino_marginfi_lending_template_is_inconclusive_fail_closed(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim
    from defi_recon.phase2.scorer import finalize_finding

    template = Path(__file__).parents[1] / "defi_recon" / "phase2" / "simulation_templates" / "lending_cdp.py"
    monkeypatch.chdir(tmp_path)
    for protocol in ("kamino", "marginfi"):
        runpy.run_path(str(template), run_name="__main__")
        result = json.loads((tmp_path / "simulation_result.json").read_text(encoding="utf-8"))
        assert result == {
            "status": "inconclusive",
            "error": "real_protocol_sequence_required",
            "reference_only": True,
            "data_source": "synthetic_fixture",
            "reproduction": False,
            "invariant_violated": False,
            "artificial_conditions": None,
            "caps_bypassed": None,
            "pnl_usd": None,
            "fees_costs_usd": None,
            "net_usd": None,
            "message": "sequência real de lending_cdp requer pesquisa; o operador fornece o script",
        }
        simulation = fork_sim.SimulationResult(
            status=result["status"], error=result["error"],
            data_source=result["data_source"], reference_only=result["reference_only"],
            reproduction=result["reproduction"],
            invariant_violated=result["invariant_violated"],
            artificial_conditions=result["artificial_conditions"],
            caps_bypassed=result["caps_bypassed"], net_usd=result["net_usd"],
        )
        case = {"id": protocol, "protocol": protocol, "architecture": "lending_cdp"}
        finding = finalize_finding(case, generate_hypotheses(case), [], simulation, None,
                                   {"phase2": {"severity": {}}})
        reasons = finding.verification_gates["blocking_reasons"]
        assert finding.state == "candidate"
        assert simulation.status == "inconclusive"
        assert "simulation_not_verified" in reasons
        assert "observed_state_missing" in reasons
        assert "simulation_evidence_missing" in reasons
        assert "independent_validation_missing" in reasons
        assert "caps_not_proven_bypassed" not in reasons


def test_declared_caps_without_observable_evidence_do_not_promote():
    from defi_recon.phase2.cap_check import check_caps
    from defi_recon.phase2 import fork_sim

    case = {
        "id": "pumpfun-evidence-separated",
        "protocol": "pumpfun",
        "architecture": "launchpad",
        "program_ids": ["11111111111111111111111111111111"],
        "risk_surface": {"pool_reserves": ["POOL"]},
        "gates_passed": False,
        "precision_gates": [{"name": "evidence_quality", "passed": False}],
    }
    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True,
        invariant_violated=True, pnl_usd=12.0, fees_costs_usd=2.0,
        artificial_conditions=False, caps_bypassed=True,
        command=["python", "pumpfun_launchpad.py"], script_hash="hash", script_version="1.0.0",
    )
    hypotheses = generate_hypotheses(case)
    finding = finalize_finding(case, hypotheses, [], simulation, check_caps(case, simulation),
                               {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert "caps_not_proven_bypassed" in finding.verification_gates["blocking_reasons"]


def test_caps_not_bypassed_remain_a_blocking_reason():
    from defi_recon.phase2.cap_check import check_caps
    from defi_recon.phase2 import fork_sim

    case = {"id": "caps-block", "architecture": "launchpad",
            "risk_surface": {"pool_reserves": ["POOL"]}}
    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True,
        invariant_violated=True, pnl_usd=12.0, fees_costs_usd=2.0,
        artificial_conditions=False, caps_bypassed=False,
    )
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert "caps_not_proven_bypassed" in finding.verification_gates["blocking_reasons"]


def test_lending_economic_confirmation_requires_complete_cost_model():
    from defi_recon.phase2.cap_check import check_caps
    from defi_recon.phase2 import fork_sim

    case = {"id": "lending-costs", "architecture": "lending_cdp",
            "risk_surface": {"oracle": "ORACLE", "pool_reserves": ["POOL"]}}
    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True, invariant_violated=True,
        artificial_conditions=False, data_source="operator_script", caps_bypassed=True,
        pnl_usd=12.0, fees_costs_usd=2.0,
        observed={"cap_after": 0, "state_diff": {"invariant": "violated"}},
        evidence=[{"type": "state_diff", "account": "POOL"}],
        independent_validation={"passed": True},
        economic={"pnl_usd": 12.0, "fees_costs_usd": 2.0, "net_usd": 10.0},
    )
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "verified_invariant"
    assert finding.economic_impact["economic_complete"] is False


def test_executor_observation_and_independent_validation_can_promote():
    from defi_recon.models import SimulationResult
    from defi_recon.phase2.cap_check import check_caps

    simulation = SimulationResult(
        fork="local", status="verified", reproduction=True,
            invariant_violated=True, caps_bypassed=True, pnl_usd=20,
            fees_costs_usd=2, data_source="operator_script",
            simulation_script="operator_sequence.py",
            artificial_conditions=False,
        observed={"cap_exceeded": True, "invariant_violated": True},
        evidence=[{"account": "POOL", "slot": 11, "diff": {"lamports": {"before": 1, "after": 2}}}],
        independent_validation={"passed": True, "status": "valid"},
        economic={"pnl_usd": 20, "fees_costs_usd": 2,
                  "slippage_usd": 1, "capital_usd": 5},
    )
    case = {"id": "observed-cap", "architecture": "amm",
            "risk_surface": {"caps_per_tx": False, "cooldown": False}}
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "economic_impact_confirmed", (finding.economic_impact,
                                                            finding.verification_gates)
    assert finding.verification_level == "real_verification"
    assert finding.verification_level_reason == "operator_script_observed"
    assert finding.economic_impact["net_usd"] == 12


def test_declared_cap_without_executor_observation_remains_blocked():
    from defi_recon.models import SimulationResult
    from defi_recon.phase2.cap_check import check_caps

    simulation = SimulationResult(fork="local", status="verified", reproduction=True,
                                  invariant_violated=True, caps_bypassed=True,
                                  data_source="operator_script",
                                  independent_validation={"passed": False})
    case = {"id": "declared-cap", "architecture": "amm", "risk_surface": {}}
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert "caps_not_proven_bypassed" in finding.verification_gates["blocking_reasons"]


def test_declared_and_executor_observed_invariant_contradiction_is_invalid():
    from defi_recon.phase2.fork_sim import _independent_validation

    result = _independent_validation(
        {"invariant_violated": True},
        {"invariant_violated": False},
        {},
    )
    assert result["passed"] is False
    assert result["fields"]["invariant_violated"]["status"] == "invalid"


def test_executor_observation_is_idempotent_without_duplicate_evidence():
    from defi_recon.phase2.fork_sim import _observed_diff

    before = {"slot": 10, "accounts": {"POOL": {"lamports": 100}}}
    after = {"slot": 11, "accounts": {"POOL": {"lamports": 90}}}
    first = _observed_diff(before, after)
    second = _observed_diff(before, after)
    assert first == second
    assert len(first[1]) == 1
    evidence = first[1][0]
    assert set(("account", "slot", "before", "after", "diff", "criterion")) <= set(evidence)
    assert evidence["criterion"] == "executor_state_diff"


def test_identical_snapshots_produce_no_evidence():
    from defi_recon.phase2.fork_sim import _observed_diff

    snapshot = {"slot": 10, "slot_reference": 10,
                "accounts": {"POOL": {"lamports": 100}}}
    observed, evidence = _observed_diff(snapshot, snapshot)
    assert observed["diff"] == {}
    assert evidence == []


def test_inconsistent_slots_fail_closed():
    from defi_recon.phase2.fork_sim import _observed_diff

    before = {"slot": 11, "accounts": {"POOL": {"lamports": 100}}}
    after = {"slot": 10, "accounts": {"POOL": {"lamports": 90}}}
    assert _observed_diff(before, after) == ({}, [])


def test_evidence_that_does_not_match_observed_state_cannot_validate():
    from defi_recon.phase2.fork_sim import _independent_validation

    observed = {
        "slot": 12,
        "before": {"POOL": {"lamports": 100}},
        "after": {"POOL": {"lamports": 90}},
        "diff": {"POOL": {"lamports": {"before": 100, "after": 90}}},
        "invariant_violated": True,
    }
    forged = [{"account": "POOL", "slot": 12,
               "before": {"lamports": 100}, "after": {"lamports": 1},
               "diff": {"lamports": {"before": 100, "after": 1}},
               "criterion": "executor_state_diff"}]
    result = _independent_validation({"invariant_violated": True}, observed, {}, forged)
    assert result["passed"] is False
    assert result["provenance"]["evidence_status"] == "missing_or_invalid"


def test_script_supplied_evidence_is_not_independent_proof():
    from defi_recon.phase2.fork_sim import _independent_validation

    result = _independent_validation(
        {"invariant_violated": True},
        {"slot": 2, "invariant_violated": True},
        {},
        [{"type": "textual_claim", "account": "POOL"}],
    )
    assert result["passed"] is False
    assert result["status"] == "missing"
    assert result["provenance"]["evidence_status"] == "missing_or_invalid"


def test_result_size_limit_is_fail_closed(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "oversized-result.json"
    script = tmp_path / "sequence.py"
    script.write_text("pass\n", encoding="utf-8")
    result_path.write_bytes(b"{" + b" \"padding\": \"" + b"x" * (fork_sim.MAX_SIMULATION_RESULT_BYTES + 1) + b"\"}")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *a, **k: type("Result", (), {"returncode": 0})())
    result = fork_sim.run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "simulation_result_too_large"


def test_observation_rpc_rejects_nonlocal_endpoint():
    from defi_recon.phase2.fork_sim import _fork_rpc_url

    assert _fork_rpc_url({}, {"FORK_RPC_URL": "https://api.mainnet-beta.solana.com"}) == \
        "http://127.0.0.1:8899"


def test_fork_snapshot_is_incomplete_when_any_required_account_is_absent(monkeypatch):
    from defi_recon.phase2 import fork_sim

    def rpc(_url, method, params):
        if method == "getSlot":
            return 42
        account = params[0]
        if method == "getAccountInfo":
            return {"value": {} if account == "POOL" else None}
        if method == "getBalance":
            return {"value": 100}
        return None

    monkeypatch.setattr(fork_sim, "_rpc_call", rpc)
    assert fork_sim._read_fork_state("http://127.0.0.1:8899", ["POOL", "MISSING"]) == {}


def test_executor_economic_assessment_ignores_declared_net_and_rejects_bad_units():
    from defi_recon.phase2.fork_sim import _executor_economic_assessment

    observed = {"pnl_usd": 100, "fees_costs_usd": 10,
                "slippage_usd": 5, "capital_usd": 20, "net_usd": 999999}
    result = _executor_economic_assessment(observed)
    assert result["net_usd"] == 65
    invalid = _executor_economic_assessment({**observed, "units": "SOL"})
    assert invalid["net_usd"] is None
    assert invalid["units_valid"] is False


def test_contradictory_observation_blocks_promotion():
    from defi_recon.phase2.cap_check import check_caps
    from defi_recon.phase2 import fork_sim

    case = {"id": "lending-contradiction", "architecture": "lending_cdp",
            "risk_surface": {"oracle": "ORACLE", "pool_reserves": ["POOL"]}}
    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True, invariant_violated=True,
        artificial_conditions=False, data_source="operator_script", caps_bypassed=True,
        pnl_usd=12.0, fees_costs_usd=2.0,
        observed={"cap_after": 0, "state_diff": {"invariant": "violated"},
                  "contradictions": [{"field": "cap"}]},
        evidence=[{"type": "contradiction", "account": "POOL"}],
        independent_validation={"passed": False},
        economic={"pnl_usd": 12.0, "fees_costs_usd": 2.0, "net_usd": 10.0,
                  "capital_usd": 100.0, "slippage_usd": 1.0},
    )
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "candidate"
    assert "contradictory_simulation_observation" in finding.verification_gates["blocking_reasons"]


def test_synthetic_lending_fixture_is_not_economic_confirmation():
    from defi_recon.phase2.cap_check import check_caps
    from defi_recon.phase2 import fork_sim

    case = {"id": "synthetic-lending", "architecture": "lending_cdp",
            "risk_surface": {"oracle": "ORACLE", "pool_reserves": ["POOL"]}}
    simulation = fork_sim.SimulationResult(
        fork="local", status="verified", reproduction=True, invariant_violated=True,
        artificial_conditions=False, data_source="synthetic_fixture", caps_bypassed=True,
        pnl_usd=12.0, fees_costs_usd=2.0,
        observed={"cap_after": 0, "state_diff": {"invariant": "violated"}},
        evidence=[{"type": "state_diff", "account": "POOL"}],
        independent_validation={"passed": True},
        economic={"pnl_usd": 12.0, "fees_costs_usd": 2.0, "net_usd": 10.0,
                  "capital_usd": 100.0, "slippage_usd": 1.0},
    )
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               check_caps(case, simulation), {"phase2": {"severity": {}}})
    assert finding.state == "verified_invariant"
    assert finding.data_source == "synthetic_fixture"
    assert finding.economic_impact["data_source"] == "synthetic_fixture"
    assert finding.verification_level == "synthetic_simulation"
    assert finding.verification_level_reason == "synthetic_fixture_not_promoted"


def test_dry_run_is_recon_only_and_never_promotes():
    from defi_recon.models import SimulationResult

    simulation = SimulationResult(fork="dry_run", status="dry_run",
                                  verification_level="recon_only",
                                  verification_level_reason="dry_run")
    case = {"id": "recon-only", "architecture": "amm", "risk_surface": {}}
    finding = finalize_finding(case, generate_hypotheses(case), [], simulation,
                               False, {"phase2": {"severity": {}}})
    assert finding.verification_level == "recon_only"
    assert finding.verification_level_reason == "dry_run"
    assert finding.state == "candidate"


def test_real_data_source_is_rejected_by_local_executor():
    from defi_recon.phase2.fork_sim import run_simulation

    result = run_simulation({"data_source": "real", "fork_accounts": ["POOL"]}, {}, {}, False)
    assert result.status == "inconclusive"
    assert result.error == "real_data_source_not_allowed_in_local_fork"


def test_protocol_without_reference_sequence_falls_back_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(
        fork_sim.subprocess, "run",
        lambda command, **kwargs: _runpy_in_cwd(command, kwargs),
    )
    result = run_simulation(
        {"protocol": "unknown_protocol", "architecture": "launchpad", "fork_accounts": ["POOL"]},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, dry_run=False,
    )
    assert result.status == "inconclusive"
    assert result.error == "operator_launch_pool_sequence_required"
    assert result.reproduction is False
    assert result.invariant_violated is False


def test_script_security_boundary_sanitizes_environment_and_records_hash(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "secure.py"
    script.write_text(
        "import json, os\n"
        "json.dump({'status': 'inconclusive', 'reproduction': False, "
        "'invariant_violated': False, 'pnl_usd': None, 'fees_costs_usd': None, "
        "'artificial_conditions': None, 'secret_seen': bool(os.environ.get('SOLSCAN_API_KEY'))}, "
        "open(os.environ['DEFI_RECON_SIMULATION_RESULT_PATH'], 'w'))\n"
        "",
        encoding="utf-8",
    )

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
        def terminate(self):
            return None

    def execute(command, **kwargs):
        original = os.environ.copy()
        os.environ.clear()
        os.environ.update(kwargs["env"])
        try:
            runpy.run_path(command[1], run_name="__main__")
        finally:
            os.environ.clear()
            os.environ.update(original)
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run", execute)
    monkeypatch.setenv("SOLSCAN_API_KEY", "must-not-cross-boundary")
    result = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False,
    )
    assert result.status == "inconclusive"
    assert result.simulation_script_sha256 == hashlib.sha256(script.read_bytes()).hexdigest()
    assert result.simulation_script_version == "unknown"
    assert json.loads(result_path.read_text())["secret_seen"] is False


def test_script_timeout_fails_closed_and_preserves_metadata(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    script = tmp_path / "timeout.py"
    script.write_text("pass\n", encoding="utf-8")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
        def terminate(self):
            self.terminated = True

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(
        fork_sim.subprocess, "run",
        lambda *a, **k: (_ for _ in ()).throw(fork_sim.subprocess.TimeoutExpired("script", 0.01)),
    )
    result = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator", "FORK_SCRIPT_TIMEOUT_S": "0.01"}, False,
    )
    assert result.status == "inconclusive"
    assert result.error == "simulation_script_timeout"
    assert result.simulation_script_sha256


def test_default_result_paths_are_isolated_between_jobs(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    script = tmp_path / "job.py"
    script.write_text("pass\n", encoding="utf-8")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
        def terminate(self):
            return None

    snapshot = {"slot": 1, "accounts": {"POOL": {"lamports": 1}}}
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim, "_read_fork_state", lambda *a, **k: dict(snapshot))

    def execute(_command, **kwargs):
        Path(kwargs["env"]["DEFI_RECON_SIMULATION_RESULT_PATH"]).write_text(
            json.dumps({"status": "inconclusive", "reproduction": False,
                        "invariant_violated": False, "pnl_usd": None,
                        "fees_costs_usd": None}), encoding="utf-8")
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(fork_sim.subprocess, "run", execute)
    case = {"fork_accounts": ["POOL"], "simulation_script": str(script)}
    first = run_simulation(case, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    second = run_simulation(case, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert first.result_path != second.result_path
    assert not Path(first.result_path).exists()
    assert not Path(second.result_path).exists()


def test_result_path_traversal_is_rejected_before_script_execution(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    script = tmp_path / "path.py"
    script.write_text("pass\n", encoding="utf-8")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not start")))
    result = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(tmp_path / ".." / "outside.json")},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False,
    )
    assert result.status == "inconclusive"
    assert result.error == "simulation_result_path_traversal"
    assert result.simulation_script_sha256


def test_invalid_result_schema_is_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "invalid.py"
    script.write_text(
        "import json, os\n"
        "json.dump({'status': 'verified', 'reproduction': 'yes', 'invariant_violated': True, "
        "'pnl_usd': 'not-a-number', 'fees_costs_usd': 1, 'artificial_conditions': False}, "
        "open(os.environ['DEFI_RECON_SIMULATION_RESULT_PATH'], 'w'))\n",
        encoding="utf-8",
    )

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
        def terminate(self):
            return None

    def execute(command, **kwargs):
        original = os.environ.copy()
        os.environ.clear()
        os.environ.update(kwargs["env"])
        try:
            runpy.run_path(command[1], run_name="__main__")
        finally:
            os.environ.clear()
            os.environ.update(original)
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run", execute)
    result = run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False,
    )
    assert result.status == "inconclusive"
    assert result.error == "simulation_result_schema_invalid"
    assert result.simulation_script_sha256


def test_verify_from_recon_no_dry_run_forwards_local_execution(tmp_path, monkeypatch):
    recon = tmp_path / "recon.jsonl"
    recon.write_text(json.dumps({"id": "case", "queue": "verify"}) + "\n", encoding="utf-8")
    observed = []

    class Finding:
        def to_dict(self):
            return {"protocol_id": "case", "state": "candidate"}

    def fake_verify(case, cfg, env, dry_run):
        observed.append(dry_run)
        return case, Finding()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "_verify_case", fake_verify)
    cli.cmd_verify(SimpleNamespace(
        from_recon=str(recon), manual_overrides=str(tmp_path / "none.jsonl"),
        max_candidate=0, json=True, no_dry_run=True,
    ), {}, {})
    assert observed == [False]


@pytest.mark.parametrize("case_overrides", [
    {"data_source": "synthetic_fixture"},
    {"reference_only": True},
])
def test_positive_declared_fixture_never_verifies_real_exploit(tmp_path, monkeypatch, case_overrides):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "fixture-result.json"
    script = tmp_path / "fixture.py"
    script.write_text("pass\n", encoding="utf-8")
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "caps_bypassed": True, "pnl_usd": 100, "fees_costs_usd": 1,
        "net_usd": 99, "artificial_conditions": False,
        "observed": {"state_diff": "violated"},
        "evidence": [{"type": "state_diff"}],
        "independent_validation": {"passed": True},
    }), encoding="utf-8")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *a, **k: type("Result", (), {"returncode": 0})())
    case = {"fork_accounts": ["POOL"], "simulation_script": str(script),
            "simulation_result_path": str(result_path), **case_overrides}
    result = fork_sim.run_simulation(case, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.declared_result["net_usd"] == 99
    assert result.observed_state == {}
    assert result.declared_result["script_observed"]["state_diff"] == "violated"
    assert result.independent_validation["status"] == "missing"
    assert result.independent_validation["provenance"]["source"] == "executor_fork_rpc"


def test_empty_observed_state_is_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "empty-result.json"
    script = tmp_path / "real-sequence.py"
    script.write_text("pass\n", encoding="utf-8")
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "pnl_usd": 10, "fees_costs_usd": 1, "artificial_conditions": False,
    }), encoding="utf-8")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *a, **k: type("Result", (), {"returncode": 0})())
    result = fork_sim.run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "observed_state_missing"


def test_declared_observed_contradiction_is_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    result_path = tmp_path / "contradiction-result.json"
    script = tmp_path / "real-sequence.py"
    script.write_text("pass\n", encoding="utf-8")
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "observed": {"reproduction": False, "state_diff": "none"},
        "evidence": [{"type": "state_diff"}],
        "independent_validation": {"passed": True},
    }), encoding="utf-8")

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *a, **k: type("Result", (), {"returncode": 0})())
    result = fork_sim.run_simulation(
        {"fork_accounts": ["POOL"], "simulation_script": str(script),
         "simulation_result_path": str(result_path)},
        {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "observed_state_missing"
    assert result.observed_state == {}
