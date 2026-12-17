from __future__ import annotations

import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from defi_recon.models import SimulationResult
from defi_recon.phase2.economic import assess_economic_impact
from defi_recon.phase2.scorer import finalize_finding
from defi_recon.phase2.state import transition_state
from defi_recon.phase1.precision import score_precision


def _verified_simulation() -> SimulationResult:
    return SimulationResult(
        fork="local", status="verified", reproduction=True,
        invariant_violated=True, pnl_usd=100.0, fees_costs_usd=1.0,
        artificial_conditions=False,
    )


def test_contradictory_documentation_blocks_promotion():
    finding = finalize_finding(
        {
            "id": "target",
            "risk_surface": {"cache_window": "epoch"},
            "audit": [{"auditor": "A", "date": "2026-01", "finding": "stale price",
                       "severity": "high", "remediated": True}],
        },
        [{"text": "h", "invariant": "cache_window_is_fresh == True",
          "reproduction_method": "local_invariant_test",
          "refutation_criterion": "observed state violates invariant"}],
        [], _verified_simulation(), False, {"phase2": {"severity": {}}},
    )
    assert finding.exploitable is False
    assert finding.state == "candidate"
    assert "contradictory_evidence" in finding.verification_gates["blocking_reasons"]
    assert finding.contradictions


def test_failed_precision_gates_block_final_promotion():
    finding = finalize_finding(
        {"id": "target", "risk_surface": {}, "gates_passed": False},
        [{"text": "h", "invariant": "x == True",
          "reproduction_method": "local_invariant_test",
          "refutation_criterion": "x is false"}],
        [], _verified_simulation(), False, {"phase2": {"severity": {}}},
    )
    assert finding.exploitable is False
    assert "precision_gates_failed" in finding.verification_gates["blocking_reasons"]


def test_nonfinite_economic_values_never_confirm():
    result = assess_economic_impact(
        {"state": "verified_invariant", "reproduction": True,
         "simulation": {"pnl_usd": math.inf, "fees_costs_usd": 0,
                         "artificial_conditions": False}},
        {},
    )
    assert result["state"] == "verified_invariant"
    assert result["pnl_usd"] is None


def test_failed_validator_does_not_execute_simulation_script(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    script = tmp_path / "simulation.py"
    script.write_text("raise AssertionError('must not run')", encoding="utf-8")
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k:
                        type("Proc", (), {"returncode": 1, "wait": lambda self, timeout: None})())
    called = []
    monkeypatch.setattr(fork_sim.subprocess, "run", lambda *a, **k: called.append(a))
    result = fork_sim.run_simulation(
        {"fork_accounts": ["pool"], "simulation_script": str(script)}, {},
        {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False,
    )
    assert result.status == "error"
    assert result.error == "validator_nonzero_exit"
    assert called == []


def test_missing_fork_accounts_is_inconclusive_and_preserves_context(monkeypatch):
    from defi_recon.phase2 import fork_sim
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    result = fork_sim.run_simulation({}, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "fork_accounts_missing"
    assert result.cloned_accounts == []
    assert result.validator_command == ["validator", "--reset"]


def test_string_false_does_not_enable_surfpool(monkeypatch):
    from defi_recon.phase2 import fork_sim
    seen = []
    monkeypatch.setattr(fork_sim.shutil, "which", lambda name: seen.append(name) or "found")
    assert fork_sim.validator_available(
        {}, {"SURFPOOL_BIN": "surfpool", "SURFPOOL_ENABLED": "false",
             "SOLANA_TEST_VALIDATOR_BIN": "validator"}
    ) is True
    assert seen == ["validator"]


def test_invalid_precision_configuration_fails_closed_and_is_deterministic():
    candidate = {"architecture": "amm", "risk_surface": {},
                 "state_freshness": {"status": "observed", "age_slots": "NaN"}}
    config = {"verify_threshold": float("nan"),
              "gates": {"evidence_quality_min": 2, "verifiability_min": -1}}
    first = score_precision(candidate, config)
    second = score_precision(candidate, config)
    assert first == second
    assert first["gates_passed"] is False
    assert any(gate["name"] == "configuration" and not gate["passed"]
               for gate in first["gates"])
    assert all(value == value for value in first["precision_breakdown"].values())


def test_unavailable_state_freshness_cannot_become_high_confidence():
    result = score_precision({"architecture": "financial", "resolution": "resolved",
                              "programs": [{"program_id": "P"}],
                              "fork_accounts": ["P"], "evidence": [{"source": "rpc"}],
                              "state_freshness": {"status": "unavailable"},
                              "risk_surface": {"price_sources": ["a", "b"]}},
                             {"verify_threshold": 0})
    assert result["precision_breakdown"]["state_freshness"] == 0.0
    assert result["confidence"] != "high"


def test_invalid_economic_units_or_slippage_block_exploitability():
    result = assess_economic_impact(
        {"state": "verified_invariant", "reproduction": True,
         "simulation": {"pnl_usd": 100, "fees_costs_usd": 1,
                         "artificial_conditions": False,
                         "economic_validation": {"units_valid": False,
                                                  "slippage_valid": True}}},
        {},
    )
    assert result["state"] == "verified_invariant"


def test_verified_simulation_without_invariant_or_net_never_promotes():
    simulation = SimulationResult(fork="local", status="verified", reproduction=True,
                                  invariant_violated=False, pnl_usd=100,
                                  fees_costs_usd=100, artificial_conditions=False)
    finding = finalize_finding(
        {"id": "target", "risk_surface": {}},
        [{"text": "h", "invariant": "x == True",
          "reproduction_method": "local_invariant_test",
          "refutation_criterion": "x is false"}],
        [], simulation, False, {"phase2": {"severity": {}}},
    )
    assert finding.exploitable is False
    assert finding.state == "candidate"


def test_state_machine_rejects_unproven_or_invalid_transitions():
    import pytest
    with pytest.raises(ValueError):
        transition_state("candidate", "verified_invariant", {})
    with pytest.raises(ValueError):
        transition_state("verified_invariant", "confirmed",
                         {"invariant_verified": True})
    with pytest.raises(ValueError):
        transition_state("candidate", "rejected", {})
    with pytest.raises(ValueError):
        transition_state("candidate", "inconclusive", {})
    assert transition_state("candidate", "inconclusive",
                            {"inconclusive_reason": "validator_timeout"}) == "inconclusive"


def test_state_and_verification_gates_survive_serialization():
    finding = finalize_finding(
        {"id": "target", "risk_surface": {}}, [], [],
        SimulationResult(fork="dry_run", status="dry_run"), None, {},
    )
    payload = finding.to_dict()
    assert payload["state"] == "candidate"
    assert payload["verification_gates"]["passed"] is False
