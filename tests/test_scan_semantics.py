from types import SimpleNamespace

from defi_recon.phase2.scorer import canonical_scan_result
from defi_recon.report import terminal_scan_progress, terminal_scan_report


def _record():
    return {
        "ai_security_analysis": {
            "status": "ready",
            "hypotheses": [{"id": "h1"}, {"id": "h2"}],
        },
        "hypothesis_inventory": {
            "plans": [
                {"hypothesis_id": "h1", "status": "hypothesis_not_executable"},
                {"hypothesis_id": "h2", "status": "hypothesis_not_executable"},
            ]
        },
    }


def test_unexecutable_hypotheses_are_not_no_viable_path_found():
    result = canonical_scan_result(_record(), [{"id": "h1"}, {"id": "h2"}],
                                   SimpleNamespace(status="inconclusive", exploit_results=[]))
    assert result["state"] == "not_assessed"
    assert result["counters"]["hypotheses_generated"] == 2
    assert result["counters"]["hypotheses_executable"] == 0
    assert result["counters"]["not_executable_scenarios"] == 2


def test_rejected_execution_is_distinct_from_not_assessed():
    record = _record()
    record["hypothesis_inventory"]["plans"] = [{"hypothesis_id": "h1", "status": "ready"}]
    sim = SimpleNamespace(status="verified", exploit_results=[{"status": "rejected"}])
    result = canonical_scan_result(record, [{"id": "h1"}], sim)
    assert result["state"] == "rejected"
    assert result["counters"]["scenarios_attempted"] == 1
    assert result["counters"]["rejected_scenarios"] == 1


def test_confirmed_execution_has_confirmed_state():
    record = _record()
    record["hypothesis_inventory"]["plans"] = [{"hypothesis_id": "h1", "status": "ready"}]
    sim = SimpleNamespace(status="verified", reproduction=True, invariant_violated=True,
                          exploit_results=[{"status": "confirmed", "confirmed": True,
                                            "fork_evidence": {"transaction_executed": True}}])
    result = canonical_scan_result(record, [{"id": "h1"}], sim)
    assert result["state"] == "confirmed"
    assert result["counters"]["confirmed_exploits"] == 1


def test_terminal_ui_uses_canonical_state_for_incomplete_scan():
    finding = {"scan_state": "not_assessed", "scan_counters": {"hypotheses_generated": 2},
               "exploit_results": [], "ai_security_analysis": {"status": "ready", "hypotheses": [{}, {}]}}
    progress = terminal_scan_progress(finding)
    report = terminal_scan_report(finding)
    assert "hipóteses=2" in progress
    assert "Situação do scan: não avaliado" in progress
    assert "Situação: Não avaliado" in report
    assert "no viable exploit paths" not in progress
