from __future__ import annotations

import math
import json
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from defi_recon.models import SimulationResult
from defi_recon.phase2.economic import assess_economic_impact
from defi_recon.phase2.scorer import finalize_finding
from defi_recon.phase2.state import transition_state
from defi_recon.phase1.precision import score_precision
from defi_recon.phase2.hypothesis import generate_hypotheses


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


def test_precision_blocking_reason_names_the_failed_gate():
    finding = finalize_finding(
        {"id": "target", "risk_surface": {}, "gates_passed": False,
         "precision_gates": [{"name": "evidence_quality", "passed": False},
                              {"name": "verifiability", "passed": True}]},
        [{"text": "h", "invariant": "x == True",
          "reproduction_method": "local_invariant_test",
          "refutation_criterion": "x is false"}],
        [], _verified_simulation(), False, {"phase2": {"severity": {}}},
    )
    assert "precision_gate:evidence_quality" in finding.verification_gates["blocking_reasons"]
    assert "precision_gate:verifiability" not in finding.verification_gates["blocking_reasons"]


def test_nonfinite_economic_values_never_confirm():
    result = assess_economic_impact(
        {"state": "verified_invariant", "reproduction": True,
         "simulation": {"pnl_usd": math.inf, "fees_costs_usd": 0,
                         "artificial_conditions": False}},
        {},
    )
    assert result["state"] == "verified_invariant"
    assert result["pnl_usd"] is None


def test_missing_observation_and_evidence_never_confirm_economic_impact():
    result = assess_economic_impact(
        {"state": "verified_invariant", "reproduction": True,
         "simulation": {"pnl_usd": 100, "fees_costs_usd": 1,
                         "artificial_conditions": False,
                         "data_source": "operator_script"}},
        {},
    )
    assert result["state"] == "verified_invariant"
    assert result["evidence_complete"] is False


def test_missing_independent_validation_never_confirms_economic_impact():
    result = assess_economic_impact(
        {"state": "verified_invariant", "reproduction": True,
         "simulation": {"pnl_usd": 100, "fees_costs_usd": 1,
                         "artificial_conditions": False,
                         "data_source": "operator_script",
                         "observed": {"state_diff": "invariant"},
                         "evidence": [{"type": "state_diff"}]}},
        {},
    )
    assert result["state"] == "verified_invariant"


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
    assert result.validator_command[:4] == ["validator", "--reset", "--url", "mainnet-beta"]


def test_recon_account_derivation_uses_only_explicit_protocol_entities():
    from defi_recon.cli import _fork_accounts_reason, _known_fork_accounts

    candidate = {"fork_accounts": [], "risk_surface": {
        "oracle_account": "ORACLE", "vault_accounts": ["VAULT"]
    }}
    entity = {
        "programs": [{"program_id": "PROGRAM"}],
        "mints": [{"mint": "MINT"}],
        "pools": [{"account": "POOL", "vaults": ["POOL_VAULT"]}],
    }
    accounts = _known_fork_accounts(candidate, entity)
    assert accounts == ["PROGRAM", "MINT", "POOL", "POOL_VAULT", "ORACLE", "VAULT"]
    assert _fork_accounts_reason({"programs": [], "pools": [], "mints": []}, []) == \
        "program_pool_mint_data_missing"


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


def test_precision_structured_hypothesis_and_independent_source_passes_gates():
    candidate = {
        "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "solscan", "programs": [{
            "program_id": "P", "source_evidence": [{"source": "github", "status": "ok",
                                                       "repo_url": "https://github.com/official/repo"}],
        }], "mints": [{"mint": "M"}], "fork_accounts": ["P"],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
            "evidence": [{"source": "rpc", "status": "ok", "program_id": "P"}],
        "search_evidence": [{"source": "solscan", "status": "ok", "program_id": "P"}],
    }
    result = score_precision(candidate, {})
    assert result["gates_passed"] is True
    assert result["precision_breakdown"]["evidence_quality"] >= 0.5
    assert result["precision_breakdown"]["verifiability"] >= 0.4
    assert result["evidence_basis"]["direct"] == ["github", "rpc", "solscan"]
    assert "structured_enrichment" in result["evidence_basis"]["inferred"]


def test_manual_override_is_inferred_and_cannot_pass_without_source():
    result = score_precision({
        "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "manual_override", "programs": [{"program_id": "P"}],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
    }, {})
    assert result["evidence_basis"]["direct"] == []
    assert "manual_override" in result["evidence_basis"]["inferred"]
    assert result["precision_breakdown"]["evidence_quality"] < 0.5
    assert result["gates_passed"] is False


def test_hypothesis_text_is_not_counted_as_direct_evidence():
    result = score_precision({
        "architecture": "amm", "risk_surface": {"cache_window": "epoch"},
        "evidence": [{"source": "hypothesis", "status": "ok"}],
    }, {})
    assert result["evidence_basis"]["direct"] == []
    assert result["precision_breakdown"]["evidence_quality"] < 0.5


def test_missing_reproduction_or_simulation_keeps_verifiability_gate_closed():
    result = score_precision({
        "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "solscan", "programs": [{"program_id": "P"}],
        "mints": [{"mint": "M"}], "fork_accounts": ["P"],
        "risk_surface": {"oracle": "oracle"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
        "evidence": [{"source": "rpc", "status": "ok"}],
        "search_evidence": [{"source": "solscan", "status": "ok", "program_id": "P"}],
    }, {})
    assert result["precision_breakdown"]["verifiability"] < 0.4
    assert result["gates_passed"] is False
    assert any(g["name"] == "verifiability" and not g["passed"] for g in result["gates"])


def test_precision_evidence_and_verifiability_are_deterministic():
    candidate = {
        "architecture": "launchpad", "resolution": "resolved",
        "resolution_source": "idl_catalog", "programs": [{"program_id": "P"}],
        "risk_surface": {"pool_reserves": ["POOL"], "reproduction_method": "local fork",
                         "refutation_criterion": "state remains consistent"},
        "hypothesis_invariant": "launch_state_consistent == True",
        "evidence": [{"source": "rpc", "status": "ok"}],
    }
    assert score_precision(candidate, {}) == score_precision(candidate, {})


def test_verify_rescores_stale_precision_after_enrichment():
    from defi_recon import cli
    program_id = "11111111111111111111111111111111"
    case = {
        "id": "enriched", "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "solscan", "programs": [{"program_id": program_id}],
        "mints": [{"mint": "M"}], "fork_accounts": ["P"],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "evidence": [{"source": "rpc", "status": "ok"}],
        "search_evidence": [{"source": "solscan", "status": "ok", "program_id": program_id}],
        "gates_passed": False,
        "precision_gates": [{"name": "evidence_quality", "passed": False}],
    }
    rec, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert rec["gates_passed"] is True
    assert "precision_gates_failed" not in finding.verification_gates["blocking_reasons"]


def test_verify_finding_inherits_enrichment_provenance_without_hypothesis_sources():
    from defi_recon import cli
    case = {
        "id": "enriched-provenance", "architecture": "amm", "resolution": "resolved",
        "resolution_source": "github", "search_evidence": [
            {"source": "github", "status": "ok", "repo_url": "https://github.com/official/protocol"},
            {"source": "github", "status": "ok", "repo_url": "https://github.com/official/protocol"},
            {"source": "hypothesis", "status": "ok"},
        ], "risk_surface": {"liquidity_accounting_consistent": False,
                             "reproduction_method": "local fork",
                             "refutation_criterion": "invariant holds"},
        "evidence_origins": {"direct": ["github", "github"],
                             "inferred": ["structured_enrichment"]},
    }
    _, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert finding.evidence_basis == "direct"
    assert finding.evidence_origins == ["github"]
    assert "hypothesis" not in finding.evidence_origins
    assert "structured_enrichment" not in finding.evidence_origins


def test_verify_manual_only_provenance_is_inferred_not_independent():
    from defi_recon import cli
    case = {
        "id": "manual-provenance", "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "manual_override",
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "evidence_origins": {"inferred": ["manual_override", "manual_override"]},
    }
    _, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert finding.evidence_basis == "inferred"
    assert finding.evidence_origins == ["manual_override"]


def test_known_program_uses_independent_cascade_when_github_is_rate_limited(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "_resolve_protocol_identity",
                        lambda *args, **kwargs: {
                            "reason": "github_rate_limited",
                            "search_evidence": [{"source": "github", "status": "github_rate_limited"}],
                        })
    monkeypatch.setattr(source_intel, "resolve_rpc_program_cascade",
                        lambda *args, **kwargs: {
                            "resolution_source": "idl_catalog",
                            "search_evidence": [{"source": "idl_catalog", "status": "ok",
                                                  "program_id": program_id}],
                        })
    result = source_intel.enrich_unresolved_candidate({
        "protocol": "Known Protocol", "resolution": "unresolved",
        "provenance": [{"extraction": "protocol_name_only"}],
    }, {"PROTOCOL_PROGRAM_IDS": f"known protocol={program_id}"}, github_only=True)
    assert result["resolution"] == "resolved"
    assert result["resolution_source"] == "idl_catalog"
    assert any(item.get("source") == "idl_catalog" for item in result["search_evidence"])


def test_third_party_github_repository_does_not_resolve_identity(monkeypatch):
    from defi_recon.phase1 import source_intel
    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            if self.url.endswith("/repositories"):
                return {"items": [{"full_name": "Kamino-Finance/Kamino-Meteora-DLMM-Rebalancer"}]}
            return {"incomplete_results": False, "total_count": 1,
                    "items": [{"program_id": "11111111111111111111111111111111",
                               "repository": {"full_name": "Kamino-Finance/Kamino-Meteora-DLMM-Rebalancer"}}]}
    def get(url, **kwargs):
        response = Response()
        response.url = url
        return response
    monkeypatch.setattr(source_intel.requests, "get", get)
    result = source_intel.resolve_protocol_identity(
        "kamino", {"GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "1"})
    assert "id" not in result
    assert result["reason"] in {"github_search_inconclusive", "empty"}


def test_github_all_tokens_rate_limited_does_not_block_independent_idl(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "_github_request",
                        lambda *args, **kwargs: (None, {"reason": "github_rate_limited",
                                                        "retry_after": 52,
                                                        "rate_limit_reset": "future"}))
    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            return {"items": [{"name": "Rate Protocol", "program_id": program_id}]}
    monkeypatch.setattr(source_intel.requests, "get", lambda *args, **kwargs: Response())
    result = source_intel.resolve_protocol_identity(
        "Rate Protocol", {"GITHUB_TOKEN": "T1,T2", "SOLANA_IDLS_URL": "https://idl.test/catalog"})
    assert result["id"] == program_id
    assert result["resolution_source"] == "idl_catalog"


def test_direct_cascade_provenance_is_recorded_for_otter_solscan_and_idl(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "derive_otter_verify_pda", lambda value: "PDA111")
    monkeypatch.setattr(source_intel, "_rpc", lambda *args: {
        "result": {"value": {"data": [base64.b64encode(
            b"https://github.com/official/protocol 0123456789abcdef0123456789abcdef01234567"
        ).decode(), "base64"]}}
    })
    result = source_intel.resolve_rpc_program_cascade(program_id, {"SOLANA_RPC_URL": "https://rpc"})
    assert result["evidence_basis"]["direct"] == ["otter_verify_pda"]
    assert result["evidence_origins"]["direct"] == ["otter_verify_pda"]

    monkeypatch.setattr(source_intel, "derive_otter_verify_pda", lambda value: None)
    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (
        {"verified": True, "external_url": "https://github.com/official/protocol"}, {"status": "ok"}
    ))
    result = source_intel.resolve_rpc_program_cascade(
        program_id, {"SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}"})
    assert result["evidence_origins"]["direct"] == ["solscan_verification"]

    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (
        None, {"status": "unavailable", "reason": "timeout"}))
    monkeypatch.setattr(source_intel, "_lookup_idl_by_program", lambda *args: {
        "resolution_source": "idl_catalog", "idl": {"program_id": program_id},
        "search_evidence": [{"source": "idl_catalog", "status": "ok",
                              "program_id": program_id}],
    })
    result = source_intel.resolve_rpc_program_cascade(
        program_id, {"SOLANA_IDLS_URL": "https://idl.test/catalog"})
    assert result["evidence_basis"]["direct"] == ["idl_catalog"]


def test_explicit_third_party_github_never_counts_as_direct():
    result = score_precision({
        "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "github", "programs": [{"program_id": "P"}],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                          "refutation_criterion": "invariant holds"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
        "search_evidence": [{"source": "github", "status": "ok",
                             "official_candidate": False, "repo": "third-party/tools"}],
    }, {})
    assert result["evidence_basis"]["direct"] == []
    assert result["precision_breakdown"]["evidence_quality"] < 0.5


def test_finding_keeps_third_party_github_inferred():
    from defi_recon.phase2.scorer import _record_evidence_provenance
    basis, origins = _record_evidence_provenance({
        "architecture": "amm", "resolution_source": "github",
        "search_evidence": [{"source": "github", "status": "ok",
                             "official_candidate": False, "repo": "third-party/tools"}],
    })
    assert basis == "inferred"
    assert origins == ["github"]


def test_cascade_duplicate_sources_are_deduplicated_and_hypothesis_is_ignored(monkeypatch):
    from defi_recon.phase1 import source_intel
    record = {"architecture": "amm", "risk_surface": {"pool_reserves": ["P"]},
              "evidence_basis": {"direct": ["idl_catalog"], "inferred": []},
              "evidence_origins": {"direct": ["idl_catalog", "idl_catalog"], "inferred": []}}
    source_intel._merge_evidence_provenance(record, [
        {"source": "idl_catalog", "status": "ok"},
        {"source": "idl_catalog", "status": "ok"},
        {"source": "hypothesis", "status": "ok"},
    ])
    assert record["evidence_origins"]["direct"] == ["idl_catalog"]
    assert "hypothesis" not in record["evidence_origins"]["direct"]


def test_configured_fallback_order_is_respected_and_all_fail_is_explicit(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    calls = []
    monkeypatch.setattr(source_intel, "derive_otter_verify_pda", lambda value: calls.append("otter") or "PDA")
    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda url, *args: (
        calls.append("solscan") or ({"verified": True, "external_url": "https://github.com/official/protocol"}, {"status": "ok"})
    ))
    result = source_intel.resolve_rpc_program_cascade(program_id, {
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
        "ENRICHMENT_FALLBACK_ORDER": "solscan_verification,otter_pda,idl_catalog",
    })
    assert result["resolution_source"] == "solscan_verification"
    assert calls == ["solscan"]

    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (None, {
        "status": "unavailable", "reason": "timeout"}))
    result = source_intel.resolve_rpc_program_cascade(program_id, {
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
        "SOLANA_IDLS_URL": "https://idl.test/catalog",
        "ENRICHMENT_FALLBACK_ORDER": "solscan_verification,idl_catalog",
    })
    assert result["resolution_source"] == "none"
    assert result["resolution_reason"] == "all_fallbacks_failed"
    assert result["search_evidence"]


def test_empty_idl_catalog_is_not_configured_without_request(monkeypatch):
    from defi_recon.phase1 import source_intel

    def fail_request(*args, **kwargs):
        raise AssertionError("an absent IDL catalog must not make a request")

    monkeypatch.setattr(source_intel.requests, "get", fail_request)
    result = source_intel._lookup_idl_catalog("missing-idl", {})
    assert result["reason"] == "not_configured"
    assert result["search_evidence"] == [{"source": "idl_catalog", "status": "not_configured"}]

    by_program = source_intel._lookup_idl_by_program("11111111111111111111111111111111", {})
    assert by_program["search_evidence"][0]["status"] == "not_configured"


def test_idl_catalog_http_404_and_timeout_are_nonblocking(monkeypatch):
    from defi_recon.phase1 import source_intel

    class NotFound:
        status_code = 404

        def raise_for_status(self):
            raise RuntimeError("404")

    monkeypatch.setattr(source_intel.requests, "get", lambda *args, **kwargs: NotFound())
    result = source_intel._lookup_idl_catalog(
        "missing-idl", {"SOLANA_IDLS_URL": "https://idl.test/404"})
    assert result["search_evidence"][0]["status"] == "http_404"

    class ReadTimeout(Exception):
        pass

    def timeout(*args, **kwargs):
        raise ReadTimeout("slow")

    monkeypatch.setattr(source_intel.requests, "get", timeout)
    result = source_intel._lookup_idl_catalog(
        "slow-idl", {"SOLANA_IDLS_URL": "https://idl.test/slow"})
    assert result["search_evidence"][0]["status"] == "timeout"


def test_idl_catalog_http_failures_continue_to_later_cascade_source(monkeypatch):
    from defi_recon.phase1 import source_intel

    program_id = "11111111111111111111111111111111"

    def request(url, *args, **kwargs):
        if "idl" in url:
            return None, {"status": "http_404", "http_status": 404}
        return {"verified": True}, {"status": "ok"}

    monkeypatch.setattr(source_intel, "_onchain_cascade_request", request)
    result = source_intel.resolve_rpc_program_cascade(program_id, {
        "SOLANA_IDLS_URL": "https://idl.test/catalog.json",
        "ENRICHMENT_FALLBACK_ORDER": "idl_catalog,solscan_verification",
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
    })
    assert result["resolution_source"] == "solscan_verification"
    assert any(item.get("status") == "http_404" for item in result["search_evidence"])


def test_idl_catalog_valid_payload_is_direct_and_deterministic(monkeypatch):
    from defi_recon.phase1 import source_intel

    program_id = "11111111111111111111111111111111"

    class Response:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"items": [{"name": "Catalog Protocol", "protocol": "catalog protocol",
                                "program_id": program_id, "idl": {"instructions": []}}]}

    monkeypatch.setattr(source_intel.requests, "get", lambda *args, **kwargs: Response())
    env = {"SOLANA_IDLS_URL": "https://idl.test/catalog.json", "GITHUB_CODE_SEARCH_MAX": "0"}
    first = source_intel.resolve_protocol_identity("Catalog Protocol", env)
    second = source_intel.resolve_protocol_identity("Catalog Protocol", env)
    assert first == second
    assert first["resolution_source"] == "idl_catalog"
    assert first["evidence_basis"]["direct"] == ["idl_catalog"]
    assert first["evidence_origins"]["direct"] == ["idl_catalog"]


def test_unconfigured_idl_catalog_falls_through_to_next_configured_source(monkeypatch):
    from defi_recon.phase1 import source_intel

    program_id = "11111111111111111111111111111111"
    calls = []

    def request(url, *args, **kwargs):
        calls.append(url)
        return {"verified": True}, {"status": "ok"}

    monkeypatch.setattr(source_intel, "_onchain_cascade_request", request)
    result = source_intel.resolve_rpc_program_cascade(program_id, {
        "ENRICHMENT_FALLBACK_ORDER": "idl_catalog,solscan_verification",
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
    })
    assert result["resolution_source"] == "solscan_verification"
    assert calls == [f"https://solscan.test/{program_id}"]
    assert any(item.get("status") == "not_configured"
               for item in result["search_evidence"])


def test_solscan_auth_header_is_scoped_and_http_auth_errors_fall_through(monkeypatch):
    from defi_recon.phase1 import source_intel

    seen = []

    class Unauthorized:
        status_code = 401

        def raise_for_status(self):
            raise RuntimeError("Token is missing")

    def get(url, **kwargs):
        seen.append((url, kwargs.get("headers")))
        return Unauthorized()

    monkeypatch.setattr(source_intel.requests, "get", get)
    source_intel._onchain_cascade_request(
        "https://solscan.test/program/P/verification", headers={"token": "secret"})
    source_intel._onchain_cascade_request("https://idl.test/catalog.json")
    assert seen == [
        ("https://solscan.test/program/P/verification", {"token": "secret"}),
        ("https://idl.test/catalog.json", {}),
    ]

    result = source_intel.resolve_rpc_program_cascade("11111111111111111111111111111111", {
        "SOLSCAN_API_KEY": "secret",
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
        "ENRICHMENT_FALLBACK_ORDER": "solscan_verification,idl_catalog",
    })
    assert result["resolution_source"] == "none"
    assert any(item.get("status") == "http_401" for item in result["search_evidence"])


def test_unconfigured_solscan_endpoints_are_explicitly_unsupported():
    from defi_recon.phase1 import source_intel

    result = source_intel.resolve_rpc_program_cascade(
        "11111111111111111111111111111111", {
            "ENRICHMENT_FALLBACK_ORDER": "solscan_verification,solscan_idl,idl_catalog",
        })
    statuses = {(item.get("source"), item.get("status"))
                for item in result["search_evidence"]}
    assert ("solscan_verification", "unsupported") in statuses
    assert ("solscan_idl", "unsupported") in statuses
    assert ("idl_catalog", "not_configured") in statuses


def test_failed_source_statuses_never_become_direct_or_pass_evidence_gate():
    from defi_recon.phase1 import source_intel

    failures = [
        {"source": "solscan_verification", "status": "http_404", "program_id": "P"},
        {"source": "solscan_idl", "status": "http_401", "program_id": "P"},
        {"source": "idl_catalog", "status": "not_configured"},
        {"source": "otter_verify_pda", "status": "empty", "pda": "PDA"},
    ]
    record = {"search_evidence": failures, "resolution_source": "solscan_verification"}
    source_intel._merge_evidence_provenance(record, failures)
    assert record["evidence_basis"]["direct"] == []
    assert record["evidence_origins"]["direct"] == []

    from defi_recon.phase1.precision import score_precision
    scored = score_precision({
        **record, "architecture": "lending_cdp", "resolution": "resolved",
        "risk_surface": {"oracle": "oracle"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
        "reproduction_method": "local fork", "refutation_criterion": "invariant holds",
    }, {})
    assert scored["evidence_basis"]["direct"] == []
    assert scored["gates_passed"] is False
    assert any(gate["name"] == "evidence_quality" and not gate["passed"]
               for gate in scored["gates"])


def test_success_status_with_useful_payload_becomes_direct():
    from defi_recon.phase1 import source_intel

    evidence = [{"source": "idl_catalog", "status": "ok",
                 "program_id": "11111111111111111111111111111111"}]
    record = {}
    source_intel._merge_evidence_provenance(record, evidence)
    assert record["evidence_basis"]["direct"] == ["idl_catalog"]


def test_placeholder_program_id_is_rejected_before_cascade_and_not_leaked(monkeypatch):
    from defi_recon.phase1 import source_intel

    called = []
    monkeypatch.setattr(source_intel, "resolve_rpc_program_cascade",
                        lambda *args, **kwargs: called.append(args) or {})
    result = source_intel.enrich_unresolved_candidate({
        "protocol": "Allbridge", "resolution": "unresolved",
        "provenance": {"program_id": "PROGRAM_ID_ALLBRIDGE_AQUI"},
    }, {"SOLANA_RPC_URL": "https://rpc"})
    assert result["resolution"] == "unresolved"
    assert result["resolution_reason"] == "invalid_program_id"
    assert called == []
    assert all("PROGRAM_ID_ALLBRIDGE_AQUI" not in json.dumps(item)
               for item in result["search_evidence"])


def test_verify_invalid_program_id_skips_search_and_marks_unresolved():
    from defi_recon import cli

    case = {
        "id": "PROGRAM_ID_ALLBRIDGE_AQUI", "kind": "program",
        "resolution": "resolved", "programs": [{"program_id": "PROGRAM_ID_ALLBRIDGE_AQUI"}],
        "search_evidence": [{"source": "solscan_verification", "program_id": "PROGRAM_ID_ALLBRIDGE_AQUI",
                              "status": "http_404"}],
    }
    rec, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert rec["resolution"] == "unresolved"
    assert rec["resolution_reason"] == "invalid_program_id"
    assert rec["search_evidence"] == [{"source": "program_id_validation",
                                        "status": "invalid_program_id"}]
    assert "PROGRAM_ID_ALLBRIDGE_AQUI" not in json.dumps(finding.to_dict())


def test_discovery_rejects_placeholder_without_rpc_request(monkeypatch):
    from defi_recon.phase1 import discovery

    monkeypatch.setattr(discovery, "_rpc_call",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            AssertionError("invalid program id reached RPC")))
    result = discovery.discover_from_rpc_program("https://rpc", "PROGRAM_ID_ALLBRIDGE_AQUI")
    assert result[0]["resolution_reason"] == "invalid_program_id"
    assert result[0]["search_evidence"] == [{"source": "program_id_validation",
                                               "status": "invalid_program_id"}]


def test_finding_provenance_matches_failed_recon_evidence_gate():
    from defi_recon import cli

    case = {
        "id": "failed-evidence", "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "solscan_verification", "programs": [{
            "program_id": "11111111111111111111111111111111"}],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
        "search_evidence": [
            {"source": "solscan_verification", "status": "http_404", "program_id": "P"},
            {"source": "solscan_idl", "status": "http_401", "program_id": "P"},
            {"source": "idl_catalog", "status": "not_configured"},
            {"source": "otter_verify_pda", "status": "empty"},
        ],
        "evidence_origins": {"direct": [], "inferred": ["manual_override"]},
    }
    rec, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert rec["evidence_basis"]["direct"] == []
    assert finding.evidence_basis != "direct"
    assert finding.evidence_origins == []
    assert "precision_gate:evidence_quality" in finding.verification_gates["blocking_reasons"]


def test_finding_provenance_matches_successful_recon_evidence_gate():
    from defi_recon import cli

    program_id = "11111111111111111111111111111111"
    case = {
        "id": "successful-evidence", "architecture": "lending_cdp", "resolution": "resolved",
        "resolution_source": "idl_catalog", "programs": [{"program_id": program_id}],
        "risk_surface": {"oracle": "oracle", "reproduction_method": "local fork",
                         "refutation_criterion": "invariant holds"},
        "hypothesis_invariant": "collateral_valuation_consistent == True",
        "search_evidence": [{"source": "idl_catalog", "status": "ok",
                              "program_id": program_id, "idl": {"instructions": []}}],
        "evidence_origins": {"direct": ["idl_catalog"], "inferred": []},
    }
    rec, finding = cli._verify_case(case, {}, {}, dry_run=True)
    assert rec["evidence_basis"]["direct"] == ["idl_catalog"]
    assert finding.evidence_basis == "direct"
    assert finding.evidence_origins == ["idl_catalog"]
    assert "precision_gate:evidence_quality" not in finding.verification_gates["blocking_reasons"]


def test_github_rate_continues_to_direct_program_cascade(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "_resolve_protocol_identity", lambda *args, **kwargs: {
        "reason": "github_rate_limited",
        "search_evidence": [{"source": "github", "status": "github_rate_limited",
                             "retry_after": 52, "token_index": 0}],
    })
    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (
        {"verified": True, "external_url": "https://github.com/official/protocol"}, {"status": "ok"}
    ))
    result = source_intel.enrich_unresolved_candidate(
        {"protocol": "Rate Protocol", "resolution": "unresolved",
         "provenance": [{"extraction": "protocol_name_only"}]},
        {"PROTOCOL_PROGRAM_IDS": f"rate protocol={program_id}",
         "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}"},
        github_only=True)
    assert result["resolution_source"] == "solscan_verification"
    assert result["evidence_basis"]["direct"] == ["solscan_verification"]
    assert any(item.get("status") == "github_rate_limited" for item in result["search_evidence"])


def test_github_cache_keeps_distinct_normalized_queries_independent(monkeypatch):
    from defi_recon.phase1 import source_intel

    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            if self.url.endswith("/repositories"):
                return {"items": [{"full_name": "acme/cache", "score": 1}]}
            return {"incomplete_results": True, "total_count": 1, "items": []}

    def get(url, **kwargs):
        response = Response()
        response.url = url
        return response

    monkeypatch.setattr(source_intel.requests, "get", get)
    first = source_intel.resolve_protocol_identity(
        "cache-incomplete", {"GITHUB_TOKEN": "cache-token", "GITHUB_CODE_SEARCH_MAX": "1"})
    second = source_intel.resolve_protocol_identity(
        "cache-rate", {"GITHUB_TOKEN": "cache-token", "GITHUB_CODE_SEARCH_MAX": "1"})
    assert first["reason"] == "github_search_inconclusive"
    assert second["reason"] == "github_search_inconclusive"
    assert first["search_evidence"][0]["query"] != second["search_evidence"][0]["query"]


def test_local_simulation_requires_coherent_verified_result(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim
    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "simulate.py"
    script.write_text("pass", encoding="utf-8")
    result_path.write_text(json.dumps({
        "status": "verified", "reproduction": True, "invariant_violated": True,
        "artificial_conditions": False, "pnl_usd": 10, "fees_costs_usd": 2,
    }), encoding="utf-8")
    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *args, **kwargs: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *args, **kwargs: type("Result", (), {"returncode": 0})())
    result = fork_sim.run_simulation({
        "fork_accounts": ["POOL", "ORACLE"], "simulation_script": str(script),
        "simulation_result_path": str(result_path),
    }, {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "observed_state_missing"
    assert result.reproduction is True
    assert result.invariant_violated is True
    assert result.validator_command[:4] == ["validator", "--reset", "--url", "mainnet-beta"]
    assert result.cloned_accounts == ["POOL", "ORACLE"]


def test_verified_status_without_invariant_or_reproduction_is_inconclusive(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim
    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "simulate.py"
    script.write_text("pass", encoding="utf-8")
    result_path.write_text(json.dumps({"status": "verified", "reproduction": True,
                                       "invariant_violated": False}), encoding="utf-8")
    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *args, **kwargs: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run",
                        lambda *args, **kwargs: type("Result", (), {"returncode": 0})())
    result = fork_sim.run_simulation({"fork_accounts": ["POOL"],
                                      "simulation_script": str(script),
                                      "simulation_result_path": str(result_path)}, {},
                                     {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "observed_state_missing"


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


def test_confirmed_is_legacy_only_and_requires_full_economic_proof():
    import pytest
    from defi_recon.phase2.state import DEPRECATED_STATES

    assert "confirmed" in DEPRECATED_STATES
    proof = {"invariant_verified": True, "economic_impact_confirmed": True,
             "reproduction": True, "net_usd": 1.0,
             "artificial_conditions": False}
    assert transition_state("verified_invariant", "confirmed", proof) == "confirmed"
    for field, value in (("reproduction", False), ("net_usd", 0),
                         ("artificial_conditions", True)):
        invalid = dict(proof)
        invalid[field] = value
        with pytest.raises(ValueError):
            transition_state("verified_invariant", "confirmed", invalid)


def test_finalize_finding_never_emits_legacy_confirmed_state():
    finding = finalize_finding(
        {"id": "legacy-state", "risk_surface": {}},
        [{"text": "h", "invariant": "x == True",
          "reproduction_method": "local", "refutation_criterion": "x is false"}],
        [], _verified_simulation(), False, {"phase2": {"severity": {}}},
    )
    assert finding.state == "verified_invariant"
    assert finding.state != "confirmed"


def test_state_and_verification_gates_survive_serialization():
    finding = finalize_finding(
        {"id": "target", "risk_surface": {}}, [], [],
        SimulationResult(fork="dry_run", status="dry_run"), None, {},
    )
    payload = finding.to_dict()
    assert payload["state"] == "candidate"
    assert payload["verification_gates"]["passed"] is False


def test_verify_structured_hypothesis_for_architecture_and_risk_surface():
    from defi_recon import cli
    base = {"id": "resolved", "architecture": "lending_cdp",
            "risk_surface": {
                "collateral_valuation_consistent": False,
                "reproduction_method": "fork_collateral_valuation",
                "refutation_criterion": "collateral valuation remains consistent",
            }, "mints": [], "programs": [], "pools": [],
            "fork_accounts": []}
    _, finding = cli._verify_case(base, {}, {}, dry_run=True)
    assert finding.hypothesis_invariant == "collateral_valuation_consistent == True"
    assert finding.reproduction_method == "fork_collateral_valuation"
    assert finding.refutation_criterion == "collateral valuation remains consistent"


def test_hypothesis_template_matrix_and_no_template_fail_closed():
    cases = [
        ({"architecture": "lending_cdp", "risk_surface":
          {"collateral_valuation_consistent": False}},
         "collateral_valuation_consistent == True"),
        ({"architecture": "amm", "risk_surface":
          {"liquidity_accounting_consistent": False}},
         "liquidity_accounting_consistent == True"),
        ({"architecture": "stake_pool", "risk_surface": {"cache_window": "epoch"}},
         "cache_window in (epoch, live)"),
    ]
    for record, invariant in cases:
        hypotheses = generate_hypotheses(record)
        assert hypotheses and hypotheses[0].invariant == invariant
    assert generate_hypotheses({"architecture": "amm", "risk_surface": []}) == []
    assert generate_hypotheses({"architecture": "unknown",
                                "risk_surface": {"cache_window": "epoch"}}) == []
    assert generate_hypotheses({"architecture": "bridge",
                                "risk_surface": {"cache_window": "epoch"}}) == []


def test_missing_structured_reproduction_is_not_fabricated():
    hypotheses = generate_hypotheses({"architecture": "amm", "risk_surface":
                                      {"liquidity_accounting_consistent": False}})
    assert hypotheses[0].invariant == "liquidity_accounting_consistent == True"
    assert hypotheses[0].reproduction_method is not None
    assert hypotheses[0].refutation_criterion == "if invariant holds under simulation, refuted"


def test_lending_template_derives_only_when_surface_is_applicable():
    applicable = generate_hypotheses({
        "architecture": "lending_cdp",
        "risk_surface": {"oracle": "oracle", "caps_per_tx": False},
    })[0]
    assert applicable.invariant == "collateral_valuation_consistent == True"
    assert applicable.reproduction_method.startswith("local fork:")
    assert applicable.refutation_criterion == "if invariant holds under simulation, refuted"
    absent = generate_hypotheses({"architecture": "lending_cdp", "risk_surface": {}})
    assert absent == []
    unrelated = generate_hypotheses({"architecture": "lending_cdp",
                                     "risk_surface": {"unrelated_metadata": "x"}})
    assert unrelated == []


def test_bridge_and_launchpad_templates_require_applicable_surface():
    bridge = generate_hypotheses({"architecture": "bridge", "risk_surface": {
        "attestation_consistent": False}})[0]
    assert bridge.invariant == "attestation_consistent == True"
    launchpad = generate_hypotheses({"architecture": "launchpad", "risk_surface": {
        "pool_reserves": {"base": 1, "quote": 1}}})[0]
    assert launchpad.invariant == "launch_state_consistent == True"
    assert generate_hypotheses({"architecture": "bridge", "risk_surface": {}}) == []
    assert generate_hypotheses({"architecture": "launchpad", "risk_surface": {}}) == []


def test_explicit_simulation_evidence_wins_over_derived_template():
    hypothesis = generate_hypotheses({
        "architecture": "lending_cdp",
        "risk_surface": {"oracle": "oracle",
                         "reproduction_method": "executed_snapshot_replay",
                         "refutation_criterion": "snapshot invariant failed"},
        "simulation": {"reproduction_method": "weaker_simulation_method",
                        "refutation_criterion": "weaker refutation"},
    })[0]
    assert hypothesis.reproduction_method == "executed_snapshot_replay"
    assert hypothesis.refutation_criterion == "snapshot invariant failed"


def test_manual_override_preserves_existing_stronger_hypothesis_evidence(tmp_path):
    from defi_recon.cli import _apply_manual_overrides
    overrides = tmp_path / "manual.jsonl"
    overrides.write_text(json.dumps({
        "id": "target", "architecture": "amm",
        "risk_surface": {"reproduction_method": "declared_template",
                          "liquidity_accounting_consistent": True},
    }) + "\n", encoding="utf-8")
    candidate = {"id": "target", "architecture": "unknown",
                 "risk_surface": {"reproduction_method": "executed_fork",
                                  "liquidity_accounting_consistent": False,
                                  "refutation_criterion": "observed invariant failure"}}
    updated = _apply_manual_overrides([candidate], str(overrides))[0]
    assert updated["risk_surface"]["reproduction_method"] == "executed_fork"
    assert updated["risk_surface"]["liquidity_accounting_consistent"] is False
    assert updated["risk_surface"]["refutation_criterion"] == "observed invariant failure"


def test_structured_hypothesis_is_deterministic():
    from defi_recon import cli
    case = {"id": "deterministic", "architecture": "amm",
            "risk_surface": {"liquidity_accounting_consistent": False,
                             "reproduction_method": "fork",
                             "refutation_criterion": "invariant false"},
            "mints": [], "programs": [], "pools": [], "fork_accounts": []}
    _, first = cli._verify_case(case, {}, {}, dry_run=True)
    _, second = cli._verify_case(case, {}, {}, dry_run=True)
    assert (first.hypothesis_invariant, first.reproduction_method,
            first.refutation_criterion, first.state) == \
           (second.hypothesis_invariant, second.reproduction_method,
            second.refutation_criterion, second.state)


def test_verify_from_recon_persists_structured_hypothesis_with_override(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from defi_recon import cli

    recon = tmp_path / "recon.jsonl"
    recon.write_text(json.dumps({
        "id": "from-recon", "queue": "verify", "architecture": "amm",
        "resolution": "unresolved", "risk_surface": {}, "mints": [],
        "programs": [], "pools": [], "fork_accounts": [],
    }) + "\n", encoding="utf-8")
    overrides = tmp_path / "manual.jsonl"
    overrides.write_text(json.dumps({
        "id": "from-recon", "architecture": "amm",
        "risk_surface": {
            "liquidity_accounting_consistent": False,
            "reproduction_method": "fork_liquidity_accounting",
            "refutation_criterion": "reserve accounting remains consistent",
        },
    }) + "\n", encoding="utf-8")
    persisted = []
    monkeypatch.setattr(cli, "_persist_records",
                        lambda env, collection, out, records:
                        persisted.extend(records) or len(records))
    cli.cmd_verify(SimpleNamespace(
        from_recon=str(recon), manual_overrides=str(overrides), max_candidate=0,
        case=None, out=None, dry_run=False, surfpool=False,
    ), {}, {})
    finding = persisted[0]
    assert finding.hypothesis_invariant == "liquidity_accounting_consistent == True"
    assert finding.reproduction_method == "fork_liquidity_accounting"
    assert finding.refutation_criterion == "reserve accounting remains consistent"
