from defi_recon.evidence import is_usable_evidence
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
