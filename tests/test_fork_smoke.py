"""Smoke coverage for the local fork boundary.

These tests mock the external validator process. They do not claim an on-chain
or mainnet verification; they only exercise the contract consumed by the
scorer and the fail-closed unavailable path.
"""

import json
import runpy
from types import SimpleNamespace

from defi_recon import cli
from defi_recon.phase2.fork_sim import run_simulation
from defi_recon.phase2.scorer import finalize_finding


def test_local_fork_smoke_verified_result_advances_state(tmp_path, monkeypatch):
    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "run_case.py"
    script.write_text(
        "import json; json.dump({"
        "'status': 'verified', 'reproduction': True, 'invariant_violated': True, "
        "'artificial_conditions': False, 'pnl_usd': 12, 'fees_costs_usd': 2"
        "}, open(r'" + str(result_path).replace("\\", "\\\\") + "', 'w'))",
        encoding="utf-8",
    )
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "artificial_conditions": False, "pnl_usd": 12, "fees_costs_usd": 2,
    }), encoding="utf-8")

    class Process:
        returncode = 0

        def wait(self, timeout):
            return None

        def terminate(self):
            return None

    monkeypatch.setattr("defi_recon.phase2.fork_sim.shutil.which", lambda _: "validator")
    monkeypatch.setattr("defi_recon.phase2.fork_sim.subprocess.Popen", lambda *a, **k: Process())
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
        lambda command, **kwargs: (runpy.run_path(command[1]),
                                   type("Result", (), {"returncode": 0})())[1],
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
