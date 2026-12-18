from defi_recon.evidence import evidence_intelligence, is_usable_evidence
from defi_recon.phase1 import source_intel
from defi_recon.phase1.precision import score_precision
from defi_recon.phase2.scorer import _record_evidence_provenance, finalize_finding
from defi_recon.models import SimulationResult


def _candidate(observation):
    return {
        "architecture": "lending_cdp",
        "resolution": "resolved",
        "programs": [{"program_id": "P"}],
        "risk_surface": {"oracle": "O"},
        "search_evidence": [observation],
        "evidence_origins": {"direct": ["idl_catalog"], "inferred": []},
    }


def test_shared_evidence_policy_is_identical_for_success_and_failure():
    success = {"source": "idl_catalog", "status": "ok", "program_id": "P",
               "idl": {"name": "mock"}}
    failure = {"source": "idl_catalog", "status": "http_404", "program_id": "P"}

    assert is_usable_evidence(success) is True
    assert is_usable_evidence(failure) is False

    for observation, expected in ((success, ["idl_catalog"]), (failure, [])):
        source_provenance = source_intel._provenance_from_evidence([observation])
        precision = score_precision(_candidate(observation), {})
        finding_basis, finding_origins = _record_evidence_provenance(
            {"search_evidence": [observation],
             "evidence_origins": {"direct": ["idl_catalog"], "inferred": []}}
        )
        assert source_provenance["direct"] == expected
        assert precision["evidence_basis"]["direct"] == expected
        assert finding_origins == expected
        assert finding_basis == ("direct" if expected else None)


def test_finding_scalar_basis_matches_recon_direct_map():
    observation = {"source": "idl_catalog", "status": "ok", "program_id": "P",
                   "idl": {"name": "mock"}}
    record = {
        **_candidate(observation),
        "gates_passed": True,
        "gates": [{"name": "evidence_quality", "passed": True}],
    }
    finding = finalize_finding(
        record,
        [{"text": "invariant", "invariant": "x == True",
          "reproduction_method": "local fork", "refutation_criterion": "x holds",
          "quality": 1.0}],
        [], SimulationResult(fork="dry_run", status="dry_run"), False,
        {"phase2": {"severity": {}}},
    )
    assert finding.evidence_basis == "direct"
    assert finding.evidence_origins == ["idl_catalog"]


def test_failed_recon_map_cannot_recreate_direct_finding_basis():
    record = {
        **_candidate({"source": "idl_catalog", "status": "http_404", "program_id": "P"}),
        "gates_passed": False,
        "gates": [{"name": "evidence_quality", "passed": False}],
    }
    finding = finalize_finding(
        record,
        [{"text": "invariant", "invariant": "x == True",
          "reproduction_method": "local fork", "refutation_criterion": "x holds",
          "quality": 1.0}],
        [], SimulationResult(fork="dry_run", status="dry_run"), False,
        {"phase2": {"severity": {}}},
    )
    assert finding.evidence_basis != "direct"
    assert "idl_catalog" not in finding.evidence_origins


def test_evidence_intelligence_hashes_deduplicates_and_preserves_conflicts():
    items = [
        {"source": "provider_a", "url": "https://example.test/report?copy=1",
         "status": "ok", "payload": {"invariant": "violated"}},
        {"source": "provider_b", "url": "https://example.test/report?copy=2",
         "status": "ok", "payload": {"invariant": "violated"}},
        {"source": "provider_c", "url": "https://example.test/report",
         "status": "ok", "payload": {"invariant": "holds"}},
    ]
    result = evidence_intelligence(items)
    assert result["artifact_count"] == 2
    assert result["correlated_duplicate_count"] == 1
    assert result["duplicates"][0]["sha256"]
    assert result["conflicts"]
    assert result["conflicts"][0]["status"] == "contradictory"


def test_evidence_intelligence_does_not_promote_without_simulation():
    from defi_recon.phase2.verification import verify_finding

    record = {"id": "p2-only", "architecture": "amm",
              "risk_surface": {"pool_reserves": ["POOL"]},
              "search_evidence": [{"source": "report", "status": "ok",
                                   "url": "https://example.test/report",
                                   "payload": {"finding": "x"}}]}
    verify_finding(record, [], {})
    assert record["evidence_intelligence"]["artifact_count"] == 1
    assert record["evidence_intelligence"]["quality_signal"] > 0

    finding = finalize_finding(
        record,
        [{"text": "invariant", "invariant": "x", "reproduction_method": "fork",
          "refutation_criterion": "not x", "quality": 1.0}],
        [], SimulationResult(fork="dry_run", status="dry_run"), False,
        {"phase2": {"severity": {}}},
    )
    assert finding.state == "candidate"
    assert finding.exploitable is False


def test_evidence_intelligence_requires_reassessment_after_upgrade():
    from defi_recon.phase2.verification import verify_finding

    record = {"id": "upgraded", "temporal_anomalies": [
                  {"type": "upgrade_authority_changed", "account": "PROGRAM"}],
              "search_evidence": [{"source": "report", "status": "ok",
                                   "url": "https://example.test/report",
                                   "payload": {"version": 1}}]}
    verify_finding(record, [], {})
    assert record["evidence_intelligence"]["reassessment_required"] is True
