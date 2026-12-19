from defi_recon.benchmark_sanctum import close_benchmark_result, render_benchmark_report


def _base():
    before = {"slot": 1, "accounts": {"pool": {"lamports": 10}}}
    after = {"slot": 2, "accounts": {"pool": {"lamports": 9}}}
    return {
        "ai_enabled": True, "contract_analysis": {"status": "available", "instruction_count": 27},
        "source_snapshot": {"status": "available"}, "accounts": {"pool": "account"},
        "pdas_resolved": True, "hypotheses": [{"id": "h1"}],
        "attack_plans": [{"status": "ready"}], "fork_state": after,
        "transactions": ["tx"], "observed_state": {"before": before, "after": after},
        "simulation_evidence": [{"before": before, "after": after}],
        "independent_validation": {"passed": True}, "verification_level": "real_verification",
        "exploit_results": [{"status": "candidate"}], "state": "candidate",
        "blocking_reasons": ["operator_sequence_required"],
    }


def test_complete_benchmark_removes_operator_sequence_required():
    result = close_benchmark_result(_base(), ai_enabled=True)
    assert result["benchmark"]["complete"] is True
    assert "operator_sequence_required" not in result["blocking_reasons"]


def test_n_zero_is_valid_but_incomplete_stays_c():
    case = _base()
    case.update({"exploit_results": [], "transactions": [], "attack_plans": [],
                 "verification_level": "synthetic_simulation", "pdas_resolved": False})
    result = close_benchmark_result(case, ai_enabled=False)
    assert result["benchmark"]["n"] == 0
    assert result["benchmark"]["n_zero_valid"] is True
    assert result["state"] == "candidate"
    assert "operator_sequence_required" in result["blocking_reasons"]


def test_report_contains_both_modes_and_n_zero_rule():
    report = render_benchmark_report([_base(), {**_base(), "ai_enabled": False,
                                                  "exploit_results": [],
                                                  "verification_level": "synthetic_simulation"}])
    assert "IA=true" in report
    assert "IA=false" in report
    assert "N=0" in report
    assert "operator_sequence_required" in report
