"""Smoke tests for the pipeline (no network, no mainnet)."""
import json
import base64
import os
import sys
import sqlite3
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from defi_recon.phase1.architecture import classify_architecture, is_financial
from defi_recon.phase1.risk_surface import extract_risk_surface
from defi_recon.phase1.queue import score_risk, route_to_queue
from defi_recon.phase2.hypothesis import generate_hypotheses
from defi_recon.phase2.economic import assess_economic_impact
from defi_recon.phase2.static_analysis import analyze_static
from defi_recon.phase2.cap_check import check_caps
from defi_recon.phase2.scorer import finalize_finding, score_documented_vulnerabilities
from defi_recon.phase2.fork_sim import run_simulation
from defi_recon.models import SimulationResult
from defi_recon.phase1.discovery import (
    dedupe, discover_from_rpc_program, discover_from_launchpad,
    discover_from_creation_event, discover_from_helius_webhook, discover_from_incidents,
    run_discovery,
)
from defi_recon.phase1.entity_resolver import resolve_relationships, resolve_pool_account
from defi_recon.phase1.queue import apply_queue
from defi_recon.phase1.precision import score_precision
from defi_recon.phase1.risk_surface import build_cross_program_graph
from defi_recon.phase1.graph import build_dependency_graph, risk_correlation
from defi_recon.phase1.temporal import snapshot, diff_snapshots, state_freshness
from defi_recon.phase1.scheduler import assign_priority
from defi_recon.metrics import calculate_metrics_from_paths
from defi_recon.phase1.source_intel import (
    build_documented_vulnerabilities, inspect_public_source, inspect_program_deployment,
    incident_provider_log, enrich_unresolved_candidate, resolve_protocol_identity,
    resolve_rpc_program_cascade,
)
from defi_recon.phase2.verification import (
    check_economic_quantity, check_update_rules, invariant_liquidity,
    invariant_share_rate, verify_finding, check_onchain_observation,
)
from defi_recon.models import MintInfo, ProgramInfo, PoolInfo
from defi_recon.storage import JsonlStorage, SqliteStorage, get_storage
from defi_recon import cli


def load_case():
    with open(os.path.join(os.path.dirname(__file__), "..", "cases", "hylo.json")) as f:
        return json.load(f)


def test_incident_identity_becomes_program_candidate():
    program_id = "11111111111111111111111111111111"
    candidates = discover_from_incidents([{
        "provider": "github", "title": "Acme exploit",
        "reference": "https://github.com/acme/protocol/issues/1",
        "date": "2026-12", "program_id": program_id,
    }])
    assert candidates == [{
        "kind": "program", "id": program_id, "source": "incident",
        "reference": "https://github.com/acme/protocol/issues/1", "date": "2026-12",
        "provenance": {"provider": "github", "protocol_name": "Acme",
                        "reference": "https://github.com/acme/protocol/issues/1",
                        "extraction": "explicit_address", "text_present": True},
    }]


def test_incident_without_identity_becomes_unresolved_candidate():
    candidates = discover_from_incidents([{
        "provider": "google_news", "title": "Hylo exploit reported",
        "reference": "https://news.example.org/hylo", "date": "2026-12",
        "verified_by": "fallback",
    }])
    assert len(candidates) == 1
    assert candidates[0]["protocol"] == "hylo"
    assert candidates[0]["resolution"] == "unresolved"
    assert candidates[0]["source"] == "incident"
    assert candidates[0]["reference"].startswith("https://")


def test_discovery_diagnostics_report_unresolvable_incidents(monkeypatch):
    from defi_recon.phase1 import discovery, source_intel
    monkeypatch.setattr(source_intel, "search_incidents", lambda *args, **kwargs: [{
        "provider": "google_news", "title": "Hylo exploit", "reference": "https://news.example.org/hylo",
        "date": "2026-12", "verified_by": "fallback",
    }])
    diagnostics = []
    candidates = run_discovery({"phase1": {"discovery": {"sources": []}}},
                               {"INCIDENT_DISCOVERY_TERMS": "hylo"}, diagnostics)
    incident = next(item for item in diagnostics if item["source"] == "incident")
    assert len(candidates) == 1
    assert incident["status"] == "no_resolvable_id"
    assert incident["items_found"] == 1
    assert incident["items_resolved"] == 0


def test_incident_terms_enable_provider_without_config_source(monkeypatch):
    from defi_recon.phase1 import source_intel
    calls = []
    monkeypatch.setattr(source_intel, "search_incidents", lambda term, **kwargs: calls.append(term) or [])
    run_discovery({"phase1": {"discovery": {"sources": []}}},
                  {"INCIDENT_DISCOVERY_TERMS": "hylo"}, [])
    assert calls == ["hylo"]


def test_discovery_modes_isolate_incidents_and_events(monkeypatch, tmp_path):
    from defi_recon.phase1 import source_intel
    monkeypatch.setattr(source_intel, "search_incidents", lambda *args, **kwargs: [{
        "provider": "google_news", "title": "Hylo exploit", "reference": "https://news.example.org/hylo",
        "date": "2026-12", "verified_by": "fallback",
    }])
    event_file = tmp_path / "events.jsonl"
    event_file.write_text(json.dumps({"type": "TRANSACTION", "slot": 12, "signature": "TX",
        "instructions": [{"parsed": {"type": "initializeMint", "info": {"mint": "MintMode111111111111111111111111111111111"}}}]}) + "\n",
        encoding="utf-8")
    env = {"INCIDENT_DISCOVERY_TERMS": "hylo", "HELIUS_WEBHOOK_FILE": str(event_file)}
    incident = run_discovery({"phase1": {"discovery": {"sources": []}}}, env, [], mode="incident")
    events = run_discovery({"phase1": {"discovery": {"sources": []}}}, env, [], mode="new-mints")
    combined = run_discovery({"phase1": {"discovery": {"sources": ["events"]}}}, env, [], mode="all")
    assert incident[0]["resolution"] == "unresolved"
    assert events[0]["kind"] == "mint" and events[0]["source"] == "event"
    assert {item.get("source") for item in combined} == {"incident", "event"}


def test_recon_accepts_multiple_candidate_files(tmp_path, monkeypatch):
    first = tmp_path / "incident.jsonl"
    second = tmp_path / "events.jsonl"
    first.write_text(json.dumps({"id": "incident-id", "source": "incident", "kind": "program"}) + "\n", encoding="utf-8")
    second.write_text(json.dumps({"id": "mint-id", "source": "event", "kind": "mint"}) + "\n", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "build_entity", lambda *args: {
        "mints": [], "programs": [], "pools": [], "relationships": [],
    })
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=[str(first), str(second)], out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 1}, "scoring": {}}}, {})
    assert [record.id for record in captured["records"]] == ["unknown", "mint-id"]


def test_unresolved_enrichment_resolves_solscan_reference():
    candidate = {"protocol": "Hylo", "resolution": "unresolved",
                 "reference": "https://solscan.io/account/11111111111111111111111111111111"}
    enriched = enrich_unresolved_candidate(candidate)
    assert enriched["resolution"] == "resolved"
    assert enriched["kind"] == "program"
    assert enriched["id"] == "11111111111111111111111111111111"


def test_unresolved_enrichment_retains_reason_when_not_resolved():
    enriched = enrich_unresolved_candidate({"protocol": "Unknown", "resolution": "unresolved"})
    assert enriched["resolution"] == "unresolved"
    assert enriched["resolution_reason"] == "no_program_id_found"


def test_unresolved_list_provenance_does_not_crash():
    enriched = enrich_unresolved_candidate({
        "protocol": "Unknown", "resolution": "unresolved",
        "provenance": [{"source": "incident", "reference": "https://news.example.org/report"}],
    })
    assert enriched["resolution"] == "unresolved"
    assert enriched["resolution_reason"] == "no_identity_in_provenance"


def test_unresolved_dict_provenance_resolves_program():
    program_id = "11111111111111111111111111111111"
    enriched = enrich_unresolved_candidate({
        "protocol": "Known", "resolution": "unresolved",
        "provenance": {"program_id": program_id},
    })
    assert enriched["resolution"] == "resolved"
    assert enriched["kind"] == "program"
    assert enriched["id"] == program_id


def test_protocol_lookup_resolves_financial_candidate_without_manual_map(monkeypatch):
    from defi_recon.phase1 import source_intel
    monkeypatch.setattr(source_intel, "resolve_protocol_identity",
                        lambda protocol, env: {"id": "11111111111111111111111111111111",
                                               "method": "github_search"})
    enriched = enrich_unresolved_candidate({
        "protocol": "Hylo", "resolution": "unresolved",
        "provenance": [{"extraction": "protocol_name_only"}],
    }, {})
    assert enriched["resolution"] == "resolved"
    assert enriched["architecture"] == "financial"
    assert enriched["fork_accounts"] == ["11111111111111111111111111111111"]


def test_unresolved_is_unknown_not_token_only():
    assert classify_architecture({"resolution": "unresolved", "mints": [], "programs": []}) == "unknown"


def test_program_surface_names_do_not_prove_token_contract_architecture():
    record = {"resolution": "resolved", "programs": [{"program_id": "PROGRAM"}],
              "mints": [], "contract_analysis": {
                  "surfaces": {"fees": ["set_fee"], "oracle_pricing": ["set_oracle"]}
              }}
    assert classify_architecture(record) == "unknown"


def test_github_code_search_incomplete_is_inconclusive(monkeypatch):
    from defi_recon.phase1 import source_intel

    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            if "repositories" in self.url:
                return {"items": [{"full_name": "acme/hylo", "score": 1}]}
            return {"incomplete_results": True, "total_count": 1, "items": []}

    def get(url, **kwargs):
        response = Response()
        response.url = url
        return response

    monkeypatch.setattr(source_intel.requests, "get", get)
    result = resolve_protocol_identity("hylo-incomplete", {"GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "2"})
    assert result["reason"] == "github_search_inconclusive"
    assert result["search_evidence"]


def test_github_code_search_rate_limit_is_explicit(monkeypatch):
    from defi_recon.phase1 import source_intel

    class Response:
        def __init__(self, status):
            self.status_code, self.headers = status, {"x-ratelimit-reset": "9999999999"}
        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError("rate limited")
        def json(self):
            return {"items": [{"full_name": "acme/hylo", "score": 1}]} if self.status_code == 200 else {}

    def get(url, **kwargs):
        return Response(403 if url.endswith("/code") else 200)

    monkeypatch.setattr(source_intel.requests, "get", get)
    result = resolve_protocol_identity("hylo-rate", {"GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "1"})
    assert result["reason"] == "github_rate_limited"


def test_github_code_search_confirms_identity_with_evidence(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"

    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            if self.url.endswith("/repositories"):
                return {"items": [{"full_name": "acme/hylo", "score": 1}]}
            return {"incomplete_results": False, "total_count": 1,
                    "items": [{"program_id": program_id, "path": "programs/hylo/src/lib.rs",
                               "repository": {"full_name": "acme/hylo"}, "score": 1}]}

    def get(url, **kwargs):
        response = Response()
        response.url = url
        return response

    monkeypatch.setattr(source_intel.requests, "get", get)
    result = resolve_protocol_identity("hylo-resolved", {"GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "1"})
    assert result["id"] == program_id
    assert result["method"] == "github_code_search"
    assert result["search_evidence"][0]["query"].startswith("hylo-resolved") or result["search_evidence"]


def test_incident_titles_clean_protocol_and_identity_cache(monkeypatch):
    from defi_recon.phase1 import source_intel
    titles = ["Cache Protocol exploit", "Cache Protocol hack", "Cache Protocol incident",
              "Cache Protocol vulnerability", "Cache Protocol attack"]
    candidates = [source_intel.incident_to_candidates({"title": title, "url": "https://news.test/x",
                                                        "date": "2026-01"})[0]
                  for title in titles]
    assert {candidate["protocol"] for candidate in candidates} == {"Cache Protocol"}
    calls = []
    program_id = "11111111111111111111111111111111"

    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            if self.url.endswith("/repositories"):
                return {"items": [{"full_name": "acme/cache", "score": 1}]}
            return {"incomplete_results": False, "total_count": 1,
                    "items": [{"program_id": program_id, "path": "programs/cache/src/lib.rs"}]}

    def get(url, **kwargs):
        calls.append(url)
        response = Response()
        response.url = url
        return response
    monkeypatch.setattr(source_intel.requests, "get", get)
    for _ in candidates:
        assert source_intel.resolve_protocol_identity("Cache Protocol", {
            "GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "1"
        })["id"] == program_id
    assert calls.count("https://api.github.com/search/repositories") == 1
    assert sum(url.endswith("/code") for url in calls) == 1


def test_github_rate_limit_returns_retry_after_and_falls_through(monkeypatch):
    from defi_recon.phase1 import source_intel
    class Response:
        status_code = 429
        headers = {"retry-after": "17"}
        def raise_for_status(self):
            raise RuntimeError("rate limited")
    monkeypatch.setattr(source_intel.requests, "get", lambda *args, **kwargs: Response())
    result = source_intel.resolve_protocol_identity("Rate Limited Protocol", {
        "GITHUB_TOKEN": "token", "GITHUB_CODE_SEARCH_MAX": "2"
    })
    assert result["reason"] == "github_rate_limited"
    assert result["retry_after"] == 17


def test_idl_catalog_fallback_resolves_identity(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    class Response:
        status_code = 200
        headers = {}
        def raise_for_status(self):
            return None
        def json(self):
            return {"items": [{"name": "IDL Protocol", "program_id": program_id}]}
    monkeypatch.setattr(source_intel.requests, "get", lambda *args, **kwargs: Response())
    result = source_intel.resolve_protocol_identity("IDL Protocol", {
        "SOLANA_IDLS_URL": "https://idls.test/catalog.json", "GITHUB_CODE_SEARCH_MAX": "0"
    })
    assert result["id"] == program_id
    assert result["resolution_source"] == "idl_catalog"


def test_github_tokens_fail_over_and_record_token_evidence(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    calls = []
    class Response:
        def __init__(self, status, token):
            self.status_code = status
            self.headers = {"retry-after": "9"} if status in (403, 429) else {}
            self.token = token
        def raise_for_status(self):
            if self.status_code >= 400:
                raise RuntimeError("rate limited")
        def json(self):
            if self.status_code != 200:
                return {}
            if self.token == "T2" and self.url.endswith("/code"):
                return {"incomplete_results": False, "total_count": 1,
                        "items": [{"program_id": program_id, "path": "programs/x/src/lib.rs"}]}
            return {"items": []}
    def get(url, **kwargs):
        token = kwargs.get("headers", {}).get("Authorization", "").split()[-1]
        calls.append((url, token))
        response = Response(429 if token == "T1" else 200, token)
        response.url = url
        return response
    monkeypatch.setattr(source_intel.requests, "get", get)
    result = source_intel.resolve_protocol_identity("Multi Token Protocol", {
        "GITHUB_TOKEN": "T1,T2", "GITHUB_CODE_SEARCH_MAX": "2"
    })
    assert result["id"] == program_id
    assert result["resolution_source"] == "github"
    assert any(item.get("token_index") == 1 for item in result["search_evidence"])
    assert calls


def test_incident_protocol_extraction_uses_known_entity_and_stable_id():
    from defi_recon.phase1.source_intel import incident_to_candidates
    cases = {
        "Explained: Kamino Names Yieldstreet Co": "kamino",
        "Asymmetric Research discloses Marginfi exploit": "marginfi",
        "HYLO hack": "hylo",
    }
    for title, expected in cases.items():
        candidate = incident_to_candidates({"title": title, "url": "https://news.test/item"})[0]
        assert candidate["protocol"] == expected
        assert candidate["id"].startswith(expected + "_")
    unknown = incident_to_candidates({"title": "Explained", "url": "https://news.test/item"})[0]
    assert unknown["protocol"] == "unknown"
    assert unknown["id"].startswith("unknown_")


def test_three_same_protocol_incidents_have_distinct_ids():
    from defi_recon.phase1.source_intel import incident_to_candidates
    candidates = [incident_to_candidates({"title": title})[0]
                  for title in ("Kamino exploit", "Kamino hack", "Kamino incident")]
    assert len({candidate["id"] for candidate in candidates}) == 3


def test_manual_override_resolves_candidate_and_generates_todo(tmp_path, monkeypatch, capsys):
    candidate_file = tmp_path / "candidates.jsonl"
    candidate_file.write_text(json.dumps({
        "id": "program-manual", "protocol": "Manual Protocol", "resolution": "unresolved",
        "resolution_reason": "no_program_id_found", "architecture": "unknown",
        "risk_surface": {"price_sources": ["live"]}, "mints": [], "programs": []
    }) + "\n", encoding="utf-8")
    overrides = tmp_path / "manual_overrides.jsonl"
    overrides.write_text(json.dumps({
        "id": "program-manual", "programs": [{"id": "Program111111111111111111111111111111111"}],
        "architecture": "financial", "risk_surface": {"cache_window": "epoch"},
        "fork_accounts": ["Program111111111111111111111111111111111"]
    }) + "\n", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=str(candidate_file), manual_overrides=str(overrides),
                                  max_candidate=0, out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    record = captured["records"][0]
    assert record.resolution == "resolved"
    assert record.resolution_source == "manual_override"
    assert record.queue == "verify"
    assert record.risk_surface.cache_window == "epoch"
    assert "[manual_override] program-manual -> resolved" in capsys.readouterr().out

    no_override = tmp_path / "none.jsonl"
    no_override.write_text(json.dumps({"id": "unresolved", "resolution": "unresolved",
                                       "resolution_reason": "no_program_id_found"}) + "\n",
                            encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    captured.clear()
    cli.cmd_recon(SimpleNamespace(input=str(no_override), manual_overrides=str(tmp_path / "missing.jsonl"),
                                  max_candidate=0, out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    assert captured["records"][0].resolution != "resolved"
    assert (tmp_path / "manual_overrides.todo.jsonl").exists()


def test_manual_override_accepts_string_programs(tmp_path, monkeypatch):
    candidate_file = tmp_path / "candidates.jsonl"
    candidate_file.write_text(json.dumps({
        "id": "unknown", "protocol": "Kamino", "resolution": "unresolved",
        "architecture": "unknown", "mints": [], "programs": []
    }) + "\n", encoding="utf-8")
    overrides = tmp_path / "manual_overrides.jsonl"
    overrides.write_text(json.dumps({
        "protocol": "kamino", "programs": ["Program111111111111111111111111111111111"],
        "architecture": "financial"
    }) + "\n", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=str(candidate_file), manual_overrides=str(overrides),
                                  max_candidate=0, out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    record = captured["records"][0]
    assert record.id.startswith("kamino_")
    assert record.resolution_source == "manual_override"
    assert record.programs[0]["program_id"] == "Program111111111111111111111111111111111"


def test_verify_unknown_candidates_get_distinct_filenames(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "recon.jsonl"
    source.write_text("\n".join(json.dumps({
        "id": "unknown", "protocol": protocol, "queue": "verify", "mints": [],
        "programs": [], "pools": [], "risk_surface": {}, "architecture": "financial"
    }) for protocol in ("kamino", "marginfi")) + "\n", encoding="utf-8")
    outputs = []

    class Finding:
        def to_dict(self):
            return {}

    monkeypatch.setattr(cli, "_verify_case", lambda case, cfg, env, dry_run: (case, Finding()))
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (outputs.append(out), len(records))[1])
    cli.cmd_verify(SimpleNamespace(from_recon=str(source), manual_overrides=str(tmp_path / "none"),
                                   max_candidate=0, case=None, out=None, dry_run=False, surfpool=False),
                   {}, {})
    assert outputs == ["findings_kamino.jsonl", "findings_marginfi.jsonl"]


def test_low_confidence_candidate_stays_in_inventory():
    records = apply_queue([{"id": "generic", "architecture": "financial",
                            "risk_surface": {"price_sources": ["a", "b"]},
                            "low_confidence": True}], {"phase1": {"risk_queue": {"threshold": 1}}})
    assert records[0].queue == "inventory"


def test_resolved_financial_candidate_enters_verify_queue():
    records = apply_queue([{"id": "program", "architecture": "financial",
                            "resolution": "resolved", "risk_surface": {}}],
                          {"phase1": {"risk_queue": {"threshold": 60}}})
    assert records[0].queue == "verify"
    assert records[0].risk_score == 60


def test_precision_high_exposure_with_weak_evidence_is_not_high_confidence():
    result = score_precision({"architecture": "amm", "risk_surface": {
        "price_sources": ["live", "cached"], "cache_window": "epoch",
        "caps_per_tx": False}}, {"verify_threshold": 60})
    assert result["precision_score"] > 0
    assert result["confidence"] != "high"
    assert result["gates_passed"] is False


def test_precision_strong_evidence_can_reach_high_confidence():
    result = score_precision({"architecture": "amm", "resolution": "resolved",
        "programs": [{"program_id": "PROGRAM"}], "mints": [{"mint": "MINT"}],
            "fork_accounts": ["PROGRAM", "POOL"],
            "evidence": [{"source": "rpc", "program_id": "PROGRAM"}],
        "hypothesis_invariant": "liquidity_accounting_consistent == True",
        "reproduction_method": "local fork",
        "refutation_criterion": "invariant holds",
            "search_evidence": [{"source": "idl_catalog", "program_id": "PROGRAM"}], "risk_surface": {
            "price_sources": ["live", "cached"], "cache_window": "epoch",
            "caps_per_tx": False}}, {"verify_threshold": 30})
    assert result["gates_passed"] is True
    assert result["confidence"] == "high"


def test_precision_gate_failure_never_routes_to_verify():
    records = apply_queue([{"id": "weak", "architecture": "amm", "risk_surface": {
        "price_sources": ["live", "cached"], "cache_window": "epoch",
        "caps_per_tx": False}}], {"phase1": {
        "precision": {"verify_threshold": 1, "gates": {
            "evidence_quality_min": 0.9, "verifiability_min": 0.9}},
        "risk_queue": {"threshold": 1}, "scoring": {}}})
    assert records[0].gates_passed is False
    assert records[0].queue != "verify"


def test_pool_provider_recon_decodes_pool_without_source_search(monkeypatch, tmp_path):
    pool_id = "PoolAccount1111111111111111111111111111111"
    owner = "RaydiumProgram111111111111111111111111111111"
    candidate_file = tmp_path / "pool.jsonl"
    candidate_file.write_text(json.dumps({
        "kind": "program_account", "id": pool_id, "source": "pool_provider:raydium",
        "provenance": [{"program_id": owner}],
    }) + "\n", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(cli, "resolve_pool_account", lambda *args: {
        "status": "resolved", "owner": owner, "mints": [
            "BaseMint111111111111111111111111111111111",
            "QuoteMint11111111111111111111111111111111",
        ], "evidence": {"source": "getAccountInfo"},
    })
    monkeypatch.setattr(cli, "attach_source_intel", lambda *args: (_ for _ in ()).throw(
        AssertionError("pool provider must not use GitHub/Solscan enrichment")))
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=str(candidate_file), out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    record = captured["records"][0]
    assert record.architecture == "amm"
    assert [mint["mint"] for mint in record.mints] == [
        "BaseMint111111111111111111111111111111111",
        "QuoteMint11111111111111111111111111111111",
    ]
    assert record.programs[0]["program_id"] == owner
    assert record.queue == "verify"


def test_raydium_rpc_filters_zero_accounts_and_recon_decodes_layout(monkeypatch, tmp_path):
    from defi_recon.phase1 import discovery, entity_resolver
    raydium = "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"
    owner = raydium
    pool_zero = "PoolZero111111111111111111111111111111111"
    pool_oversized = "PoolLarge11111111111111111111111111111111"
    pool_valid = "PoolValid11111111111111111111111111111111"
    raw = bytearray(752)
    raw[336:368] = bytes(range(65, 97))
    raw[368:400] = bytes(range(97, 129))
    raw[400:432] = bytes(range(1, 33))
    raw[432:464] = bytes(range(33, 65))
    encoded_zero = base64.b64encode(bytes(752)).decode()
    encoded_valid = base64.b64encode(raw).decode()
    oversized = bytearray(2208)
    oversized[400:432] = raw[400:432]
    oversized[432:464] = raw[432:464]
    encoded_oversized = base64.b64encode(bytes(oversized)).decode()
    request_config = {}

    def rpc_call(_url, _method, params):
        request_config.update(params[1])
        return {"result": [
            {"pubkey": pool_zero, "account": {"data": [encoded_zero, "base64"]}},
            {"pubkey": pool_oversized, "account": {"data": [encoded_oversized, "base64"]}},
            {"pubkey": pool_valid, "account": {"data": [encoded_valid, "base64"]}},
        ]}
    monkeypatch.setattr(discovery, "_rpc_call", rpc_call)
    candidates = discovery.discover_from_rpc_program("rpc", raydium)
    assert [item["id"] for item in candidates] == [pool_valid]
    assert request_config["filters"] == [{"dataSize": 752}]

    monkeypatch.setattr(entity_resolver, "_rpc", lambda *args: {"result": {"value": {
        "owner": owner, "data": [encoded_valid, "base64"]
    }}})
    parsed = resolve_pool_account("rpc", pool_valid, owner)
    assert parsed["status"] == "resolved"
    assert parsed["resolution_source"] == "rpc"
    assert len(parsed["mints"]) == 2

    candidate_file = tmp_path / "raydium.jsonl"
    candidate_file.write_text(json.dumps({
        "kind": "program_account", "id": pool_valid,
        "source": "pool_provider:raydium", "provenance": [{"program_id": owner}]
    }) + "\n", encoding="utf-8")
    captured = {}
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=str(candidate_file), out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}},
                  {"SOLANA_RPC_URL": "rpc"})
    record = captured["records"][0]
    assert record.architecture == "amm"
    assert record.resolution == "resolved"
    assert record.resolution_source == "rpc"
    assert len(record.fork_accounts) == 6
    assert record.queue == "verify"


def test_summary_is_written_for_discover_and_recon(tmp_path, monkeypatch):
    from defi_recon import cli
    monkeypatch.chdir(tmp_path)
    candidate = {"kind": "mint", "id": "MintSummary111111111111111111111111111111", "source": "event"}
    monkeypatch.setattr(cli, "run_discovery", lambda cfg, env, diagnostics, mode="all": [candidate])
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records: len(records))
    cli.cmd_discover(SimpleNamespace(mode="new-mints", out=None), {}, {})
    summary = json.loads((tmp_path / "recon_summary.json").read_text(encoding="utf-8"))
    assert summary["total"] == 1
    assert summary["by_source"] == {"event": 1}


def test_discover_rpc_source_skips_incident_and_github(monkeypatch, tmp_path):
    from defi_recon.phase1 import discovery, source_intel
    webhook = tmp_path / "events.jsonl"
    webhook.write_text(json.dumps({"logs": ["Instruction: initializeMint"],
                                   "mint": "MintRpc111111111111111111111111111111111",
                                   "slot": 7, "signature": "tx-7"}) + "\n",
                      encoding="utf-8")
    monkeypatch.setattr(source_intel, "search_incidents", lambda *args, **kwargs:
                        (_ for _ in ()).throw(AssertionError("incident provider called")))
    monkeypatch.setattr(source_intel, "resolve_protocol_identity", lambda *args, **kwargs:
                        (_ for _ in ()).throw(AssertionError("GitHub called")))
    diagnostics = []
    candidates = discovery.run_discovery(
        {"phase1": {"discovery": {"sources": ["events"]}}},
        {"HELIUS_WEBHOOK_FILE": str(webhook)}, diagnostics, source="rpc")
    assert any(item["kind"] == "mint" for item in candidates)
    assert all(item.get("source") == "event" for item in candidates)


def test_discover_github_source_enriches_incident_with_github_only(monkeypatch):
    from defi_recon.phase1 import discovery, source_intel
    seen = []
    monkeypatch.setattr(source_intel, "search_incidents", lambda *args, **kwargs: [
        {"title": "Other protocol exploit", "url": "https://news.test/1",
         "date": "2026-01", "provider": "google_news"}])
    def enrich(candidate, env, github_only=False):
        seen.append(github_only)
        return {**candidate, "resolution": "unresolved"}
    monkeypatch.setattr(source_intel, "enrich_unresolved_candidate", enrich)
    candidates = discovery.run_discovery(
        {"phase1": {"discovery": {"sources": ["incidents"]}}},
        {"INCIDENT_DISCOVERY_TERMS": "other"}, [], mode="incident", source="github")
    assert candidates and seen == [True]


def test_verify_from_recon_reports_enrichment_next_step(capsys, tmp_path):
    recon = tmp_path / "unresolved.jsonl"
    recon.write_text(json.dumps({"id": "unknown", "queue": "inventory", "resolution": "unresolved"}) + "\n",
                     encoding="utf-8")
    cli.cmd_verify(SimpleNamespace(case=None, from_recon=str(recon), out=None, dry_run=False), {}, {})
    assert "next: enrichment required (1 unresolved)" in capsys.readouterr().out


def test_verify_from_recon_processes_only_verify_queue(tmp_path, monkeypatch):
    recon = tmp_path / "recon.jsonl"
    rows = [{"id": "program-a", "queue": "verify", "mints": [], "programs": [], "pools": []},
            {"id": "program-b", "queue": "verify", "mints": [], "programs": [], "pools": []},
            {"id": "token-c", "queue": "inventory", "mints": [], "programs": [], "pools": []}]
    recon.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    persisted = []
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        persisted.append((out, records)) or 1)
    cli.cmd_verify(SimpleNamespace(case=None, from_recon=str(recon), out=None, dry_run=False), {}, {})
    assert [item[0] for item in persisted] == ["findings_program-a.jsonl", "findings_program-b.jsonl"]
    assert all(item[1][0].simulation.fork == "dry_run" for item in persisted)


def test_recon_max_candidate_limits_before_enrichment(tmp_path, monkeypatch, capsys):
    candidates = tmp_path / "candidates.jsonl"
    candidates.write_text("".join(json.dumps({
        "kind": "mint", "id": f"MintLimit{i}111111111111111111111111111111"
    }) + "\n" for i in range(2)), encoding="utf-8")
    persisted = []
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        persisted.extend(records) or len(records))
    cli.cmd_recon(SimpleNamespace(input=str(candidates), max_candidate=1, out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    assert len(persisted) == 1
    assert "[limit] processando 1/2 candidatos" in capsys.readouterr().out


def test_verify_from_recon_max_candidate_limits_outputs(tmp_path, monkeypatch, capsys):
    recon = tmp_path / "recon.jsonl"
    rows = [{"id": "program-a", "queue": "verify", "mints": [], "programs": [], "pools": []},
            {"id": "program-b", "queue": "verify", "mints": [], "programs": [], "pools": []}]
    recon.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    persisted = []
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records:
                        persisted.append((out, records)) or 1)
    cli.cmd_verify(SimpleNamespace(case=None, from_recon=str(recon), max_candidate=1,
                                   out=None, dry_run=False), {}, {})
    assert len(persisted) == 1
    assert "[limit] processando 1/2 candidatos" in capsys.readouterr().out


def test_token_only_not_financial():
    rec = {"id": "spl", "mints": [{"symbol": "FOO"}], "programs": []}
    assert classify_architecture(rec) == "token_only"
    assert is_financial("token_only") is False


def test_hylo_architecture_financial():
    rec = load_case()
    assert classify_architecture(rec) == "cdp_stable_lst"
    assert is_financial("cdp_stable_lst") is True


def test_hylo_scores_critical():
    rec = load_case()
    cfg = {"phase1": {"scoring": {"duplicate_price_source": 30, "cache_window_gt_block": 20,
                                  "inflatable_rate": 20, "no_cap_per_tx": 15,
                                  "unmitigated_audit_finding": 20, "recent_incident": 10,
                                  "unverified_or_unaudited": 10, "robust_cap_cooldown": -20,
                                  "pausable_with_insurance": -15},
                      "risk_queue": {"threshold": 60}}}
    rec["risk_surface"] = extract_risk_surface(rec).__dict__
    s = score_risk(rec, cfg)
    assert s >= 60, f"expected >=60, got {s}"
    assert route_to_queue(s, cfg) == "verify"


def test_hypotheses_generated():
    rec = load_case()
    hs = generate_hypotheses(rec)
    assert any("cache" in h or "duplicate" in h or "donation" in h for h in hs)


def test_finalize_finding_dry_run():
    rec = load_case()
    hs = generate_hypotheses(rec)
    ev = analyze_static(rec, hs)
    sim = SimulationResult(fork="dry_run")
    caps = check_caps(rec)
    cfg = {"phase2": {"severity": {"critical_pool_impact_pct": 50, "high_pool_impact_pct": 10}}}
    f = finalize_finding(rec, hs, ev, sim, caps, cfg)
    assert f.exploitable is False  # dry run has no pnl
    assert f.severity == "critical"  # real Accretion citation confirms the historical exploit


def test_finding_preserves_recon_artifacts_and_risk_surface():
    rec = {
        "id": "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn",
        "architecture": "stablecoin",
        "program_ids": ["HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn"],
        "risk_surface": {"cache_window": "epoch", "price_sources": ["live", "stored"],
                         "stale_pricing": True},
        "contract_analysis": {"instruction_count": 76, "status": "available"},
        "source_snapshot": {"status": "available", "files": []},
        "idl": {"instructions": [{"name": "mint_stablecoin_lst"}]},
        "artifact_source": "official_github_idl",
        "repo_url": "https://github.com/hylo-so/sdk",
        "source_repo_url": "https://github.com/hylo-so/sdk",
        "idl_repo_url": "https://crates.io/crates/hylo-idl/2.6.4",
    }
    finding = finalize_finding(rec, [], [], SimulationResult(fork="dry_run"), None, {})
    data = finding.to_dict()
    assert data["risk_surface"]["cache_window"] == "epoch"
    assert data["contract_analysis"]["instruction_count"] == 76
    assert data["idl_metadata"]["loaded"] is True
    assert data["idl_metadata"]["instruction_count"] == 1
    assert data["idl_repo_url"].endswith("hylo-idl/2.6.4")


def test_simulation_result_json_marks_positive_pnl_exploitable(tmp_path, monkeypatch):
    import defi_recon.phase2.fork_sim as fork_sim
    result_path = tmp_path / "simulation_result.json"
    script = tmp_path / "stub.py"
    script.write_text(
        "import json; json.dump({'status': 'verified', 'reproduction': True, 'invariant_violated': True, "
        "'fees_costs_usd': 1.5, 'artificial_conditions': False, 'pnl_usd': 12.5, 'pool_impact_pct': 15}, open(r'" +
        str(result_path).replace("\\", "\\\\") + "', 'w'))",
        encoding="utf-8")
    monkeypatch.setattr(fork_sim.shutil, "which", lambda name: "fake-validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *args, **kwargs:
                        type("Proc", (), {"wait": lambda self, timeout: None})())
    def run_script(*args, **kwargs):
        result_path.write_text(json.dumps({"status": "verified", "reproduction": True,
                                           "invariant_violated": True, "fees_costs_usd": 1.5,
                                           "artificial_conditions": False, "pnl_usd": 12.5,
                                               "pool_impact_pct": 15,
                                               "observed": {"cap_after": 0, "state_diff": {"invariant": "violated"}},
                                               "evidence": [{"type": "state_diff", "account": "pool"}],
                                               "economic": {"pnl_usd": 12.5, "fees_costs_usd": 1.5,
                                                            "slippage_usd": 0, "capital_usd": 0,
                                                            "net_usd": 11.0}}),
                               encoding="utf-8")
    monkeypatch.setattr(fork_sim.subprocess, "run", run_script)
    rpc_reads = iter([
        {"slot": 10, "accounts": {"pool": {"lamports": 100}}},
        {"slot": 11, "accounts": {"pool": {"lamports": 90}},
         "invariant_violated": True,
         "economic": {"pnl_usd": 12.5, "fees_costs_usd": 1.5,
                      "slippage_usd": 0, "capital_usd": 0}},
    ])
    monkeypatch.setattr(fork_sim, "_read_fork_state", lambda *a, **k: next(rpc_reads))
    sim = run_simulation({"fork_accounts": ["pool"], "simulation_script": str(script),
                          "simulation_result_path": str(result_path)},
                         {"phase2": {}}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert sim.pnl_usd == 12.5
    finding = finalize_finding({"id": "amm", "risk_surface": {}}, [{
        "text": "h", "invariant": "liquidity_accounting_consistent == True",
        "reproduction_method": "local_invariant_test",
        "refutation_criterion": "observed state violates invariant", "quality": 1.0
    }], [], sim, False,
                               {"phase2": {"severity": {}}})
    assert finding.exploitable is True


def test_hypothesis_without_invariant_stays_candidate_even_with_positive_pnl():
    finding = finalize_finding({"id": "candidate", "risk_surface": {}},
                               [{"text": "unstructured hypothesis"}], [],
                               SimulationResult(pnl_usd=10, pool_impact_pct=20), False,
                               {"phase2": {"severity": {}}})
    assert finding.exploitable is False
    assert finding.state == "candidate"
    assert finding.hypothesis_invariant is None


def test_economic_impact_requires_reproduction_and_positive_net():
    finding = {"state": "verified_invariant", "simulation": {"pnl_usd": 100,
        "fees_costs_usd": 10, "fork": "local", "artificial_conditions": False,
        "data_source": "operator_script", "observed": {"state_diff": "invariant"},
            "evidence": [{"type": "state_diff"}],
            "independent_validation": {"passed": True},
            "economic": {"pnl_usd": 100, "fees_costs_usd": 10,
                     "slippage_usd": 0, "capital_usd": 0}}, "reproduction": True}
    result = assess_economic_impact(finding, {"protocol": "amm"})
    assert result["state"] == "economic_impact_confirmed"
    assert result["net_usd"] == 90

    finding["reproduction"] = False
    result = assess_economic_impact(finding, {"protocol": "amm"})
    assert result["state"] == "verified_invariant"


def test_missing_fees_or_explicit_reproduction_never_confirms_economic_impact():
    result = assess_economic_impact({"state": "verified_invariant",
                                     "simulation": {"pnl_usd": 100, "fork": "local",
                                                     "reproduction": True}}, {})
    assert result["net_usd"] is None
    assert result["state"] == "verified_invariant"


def test_precision_resolution_does_not_fabricate_evidence_gate():
    result = score_precision({"architecture": "amm", "resolution": "resolved",
                              "programs": [{"program_id": "P"}], "mints": [{"mint": "M"}]}, {})
    assert result["precision_breakdown"]["evidence_quality"] < 0.5
    assert result["gates_passed"] is False


def test_missing_simulation_result_does_not_use_expected_simulation():
    result = run_simulation({"fork_accounts": [], "simulation_script": "missing.py",
                             "expected_simulation": {"pnl_usd": 999}}, {}, {}, False)
    assert result.status == "unavailable"


def test_nonzero_simulation_exit_is_inconclusive(tmp_path, monkeypatch):
    import defi_recon.phase2.fork_sim as fork_sim
    script = tmp_path / "run.py"
    script.write_text("pass", encoding="utf-8")
    monkeypatch.setattr(fork_sim.shutil, "which", lambda name: "fake-validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *args, **kwargs:
                        type("Proc", (), {"wait": lambda self, timeout: None})())
    monkeypatch.setattr(fork_sim.subprocess, "run", lambda *args, **kwargs:
                        type("Result", (), {"returncode": 1})())
    result = run_simulation({"fork_accounts": [], "simulation_script": str(script)},
                            {}, {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"


def test_artificial_conditions_block_economic_confirmation():
    finding = {"state": "verified_invariant", "simulation": {"pnl_usd": 100,
        "fees_costs_usd": 10, "fork": "local"}, "reproduction": True,
        "artificial_conditions": True}
    result = assess_economic_impact(finding, {"protocol": "amm"})
    assert result["state"] == "verified_invariant"


def test_discovery_dedupe_preserves_provenance():
    out = dedupe([
        {"kind": "mint", "id": "M", "source": "dune"},
        {"kind": "mint", "id": "M", "source": "helius_webhook"},
    ])
    assert len(out) == 1
    assert out[0]["sources"] == ["dune", "helius_webhook"]


def test_verification_does_not_confirm_fallback():
    result = verify_finding({
        "fallback_evidence": [{"source": "fallback", "status": "confirmed"}],
    }, [{"source": "audit", "date": "2026-01"}], {})
    assert any(item.get("fallback_does_not_confirm") for item in result)
    assert not any(item.get("status") == "confirmed" for item in result)


def test_duplicate_independent_sources_do_not_corroborate():
    result = verify_finding({"independent_evidence": [
        {"source": "rpc-a", "url": "https://same.example/rpc", "status": "observed", "result": 1},
        {"source": "rpc-b", "url": "https://same.example/rpc", "status": "observed", "result": 2},
    ]}, [], {})
    assert not any(item.get("check") == "source_consensus" and item.get("status") == "corroborated"
                   for item in result)
    assert any(item.get("check") == "duplicate_source" for item in result)


def test_verification_economic_invariants():
    assert check_economic_quantity({"left_quantity": 1, "right_quantity": 1,
                                    "left_unit": "SOL", "right_unit": "USDC"})["status"] == "contradictory"
    assert invariant_share_rate(100, 10, 10)["status"] == "pass"
    assert invariant_liquidity(100, 20, 80)["status"] == "pass"


def test_verification_update_rule_and_source_contradiction():
    assert check_update_rules({"documented_update_rule": "epoch",
                               "observed_update_rule": "slot"})["status"] == "contradictory"
    result = verify_finding({
        "independent_evidence": [
            {"source": "a", "status": "observed", "observation": 1},
            {"source": "b", "status": "observed", "observation": 2},
        ]
    }, [], {})
    assert any(item.get("status") == "contradictory" for item in result)


def test_entity_relationship_requires_direct_basis():
    relationships = resolve_relationships(
        "", [MintInfo(mint="M", mint_authority="P")], [ProgramInfo(program_id="P")],
        [PoolInfo(account="POOL", owner_program="P")],
    )
    assert relationships[0]["status"] == "confirmed"
    assert relationships[0]["basis"] == "mint account mintAuthority"
    assert relationships[1]["status"] == "inferred"


def test_source_statuses_and_deployment_failure():
    assert inspect_public_source(None, "P", {})["status"] == "unavailable"
    assert inspect_public_source("https://github.com/a/b", "P", {})["status"] == "retrieval_failed"
    assert inspect_program_deployment("", "P")["status"] == "retrieval_failed"


def test_mint_account_is_not_a_program_deployment(monkeypatch):
    from defi_recon.phase1 import source_intel
    mint = bytes(82)

    def rpc(_url, _method, _params):
        return {"result": {"context": {"slot": 10}, "value": {
            "owner": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
            "executable": False,
            "data": [base64.b64encode(mint).decode(), "base64"],
        }}}

    monkeypatch.setattr(source_intel, "_rpc", rpc)
    result = inspect_program_deployment("rpc", "PROGRAM")
    assert result["status"] == "not_program"
    assert result["account_type"] == "token_mint_account"
    assert result["bytecode_hash"] is None


def test_missing_account_is_not_a_non_executable_program(monkeypatch):
    from defi_recon.phase1 import source_intel
    monkeypatch.setattr(source_intel, "_rpc",
                        lambda _url, _method, _params: {"result": {"context": {"slot": 11}, "value": None}})
    result = inspect_program_deployment("rpc", "PROGRAM")
    assert result["status"] == "missing"
    assert result["account_type"] == "missing_account"


def test_invalid_program_data_elf_is_not_hashed_as_deployment(monkeypatch):
    from defi_recon.phase1 import source_intel
    raw = (3).to_bytes(4, "little") + (1).to_bytes(8, "little") + b"\x00" + bytes(32) + b"not-an-elf"

    def rpc(_url, _method, params):
        address = params[0]
        if address == "PROGRAM":
            return {"result": {"context": {"slot": 10}, "value": {
                "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
                "executable": True,
                "data": [base64.b64encode(b"\x03" + bytes(44)).decode(), "base64"],
            }}}
        return {"result": {"context": {"slot": 10}, "value": {
            "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
            "data": [base64.b64encode(raw).decode(), "base64"],
        }}}

    monkeypatch.setattr(source_intel, "_rpc", rpc)
    result = inspect_program_deployment("rpc", "PROGRAM", "PROGRAM_DATA")
    assert result["status"] == "invalid_elf"
    assert result["elf_valid"] is False
    assert result["bytecode_hash"] is None


def test_discovery_rpc_provenance(monkeypatch):
    from defi_recon.phase1 import discovery
    monkeypatch.setattr(discovery, "_rpc_call", lambda *args: {"result": [{"pubkey": "POOL"}]})
    program_id = "11111111111111111111111111111111"
    result = discover_from_rpc_program("rpc", program_id)
    assert result[0]["provenance"]["owner"] == program_id


def test_discovery_deduplicates_same_rpc_provider(monkeypatch):
    from defi_recon.phase1 import discovery
    calls = []
    monkeypatch.setattr(discovery, "_rpc_call",
                        lambda url, *_args: (calls.append(url) or {"result": []}))
    discovery.discover_from_incidents(
        [{"program_id": "11111111111111111111111111111111", "source": "incident"}],
        {"SOLANA_RPC_URL": "https://mainnet.helius-rpc.com/?api-key=one",
         "SOLANA_RPC_URL_1": "https://mainnet.helius-rpc.com/?api-key=two"},
    )
    assert calls == ["https://mainnet.helius-rpc.com/?api-key=one"]


def test_open_recon_launchpad_preserves_source_slot_and_separates_inventory(monkeypatch):
    pump_fun = "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P"
    def rpc(*args):
        return {"result": {"context": {"slot": 321}, "value": [
            {"pubkey": "POOL_A"}, {"pubkey": "POOL_B"}, {"pubkey": "POOL_C"},
        ]}}
    from defi_recon.phase1 import discovery
    monkeypatch.setattr(discovery, "_rpc_call", rpc)
    candidates = discover_from_launchpad("https://rpc", pump_fun, limit=10)
    assert len(candidates) >= 3
    assert all(item["source"] == f"launchpad:{pump_fun}" for item in candidates)
    assert all(item["slot"] == 321 for item in candidates)

    open_records = [
        {"id": "MINT_A", "architecture": "token_only", "risk_surface": {}},
        {"id": "POOL_A", "architecture": "amm", "risk_surface": {
            "price_sources": ["live", "cached"], "cache_window": "epoch",
            "caps_per_tx": False}},
        {"id": "POOL_B", "architecture": "unknown", "risk_surface": {}},
    ]
    routed = apply_queue(open_records, {"phase1": {"risk_queue": {"threshold": 1},
        "scoring": {"duplicate_price_source": 30, "cache_window_gt_block": 20,
                     "no_cap_per_tx": 15}}})
    assert [item.queue for item in routed] == ["inventory", "verify", "inventory"]
    assert classify_architecture({"mints": [{"symbol": "TOKEN"}], "programs": []}) == "token_only"


def test_creation_event_initialize_mint_reaches_recon(monkeypatch, tmp_path):
    mint = "MintCreated111111111111111111111111111111111"
    event = {"type": "TRANSACTION", "slot": 777, "signature": "TxMint",
             "instructions": [{"program": "spl-token", "parsed": {
                 "type": "initializeMint2", "info": {"mint": mint}}}]}
    webhook = tmp_path / "events.jsonl"
    webhook.write_text(json.dumps(event) + "\n", encoding="utf-8")
    candidates = discover_from_helius_webhook(str(webhook))
    assert candidates == [{"kind": "mint", "id": mint, "source": "event",
                           "slot": 777, "tx": "TxMint",
                           "provenance": {"provider": "event", "slot": 777, "tx": "TxMint"}}]

    candidates_file = tmp_path / "recon_candidates.jsonl"
    candidates_file.write_text(json.dumps(candidates[0]) + "\n", encoding="utf-8")

    from types import SimpleNamespace
    from defi_recon import cli
    captured = {}
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "build_entity", lambda *args: {
        "mints": [MintInfo(mint=mint)], "programs": [], "pools": [], "relationships": [],
    })
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records: (captured.setdefault("records", records), len(records))[1])
    cli.cmd_recon(SimpleNamespace(input=str(candidates_file), out="out.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 1}, "scoring": {}}}, {})
    record = captured["records"][0]
    assert record.id == mint
    assert record.architecture == "token_only"
    assert record.queue == "inventory"
    assert record.discovered_slot == 777


def test_creation_events_include_deploy_and_pool_candidates():
    deploy = discover_from_creation_event({"slot": 10, "signature": "TxDeploy",
        "logs": ["Program BPFLoader111 DeployWithMaxDataLen"],
        "programId": "ProgramCreated111111111111111111111111111111"})
    pool = discover_from_creation_event({"slot": 11, "signature": "TxPool",
        "logs": ["initialize2 pool"], "pool": "PoolCreated111111111111111111111111111111"})
    merged = dedupe(deploy + pool)
    assert {item["kind"] for item in merged} == {"program", "pool"}
    assert all(item["source"] == "event" and item["slot"] in (10, 11) for item in merged)


def test_cross_program_path_is_explicit():
    record = {"programs": [{"program_id": "A"}, {"program_id": "B"}],
              "relationships": [{"from": "A", "to": "POOL"},
                                 {"from": "POOL", "to": "B"}]}
    paths = build_cross_program_graph(record)
    assert paths[0]["path"] == ["A", "POOL", "B"]


def test_protocol_graph_correlates_stale_oracle_cross_program_risk():
    from defi_recon.phase1.risk_surface import extract_risk_surface
    record = {"pools": [{"account": "POOL", "owner_program": "AMM"}],
              "oracles": [{"id": "ORACLE", "external_program": "SWITCHBOARD"}],
              "risk_surface": {"cache_window": "epoch", "stale_pricing": True}}
    graph = build_dependency_graph(record)
    correlations = risk_correlation(graph, record["risk_surface"])
    assert any(item["from"] == "POOL" and item["to"] == "ORACLE"
               and item["reason"] == "oracle stale" for item in correlations)
    assert any(item["to"] == "SWITCHBOARD" for item in correlations)
    surface = extract_risk_surface(record)
    assert any(item["path"] == ["POOL", "AMM"]
               for item in surface.cross_program_dependencies)


def test_protocol_graph_without_dependencies_has_empty_correlation():
    graph = build_dependency_graph({"pools": [{"account": "POOL"}]})
    assert risk_correlation(graph, {}) == []


def test_temporal_diff_detects_authority_oracle_reserve_and_config_changes():
    prev = snapshot({"POOL": {"authority": "A", "oracle": "O1", "reserve": 100,
                               "config": {"fee": 1}}}, 10)
    curr = snapshot({"POOL": {"authority": "B", "oracle": "O2", "reserve": 80,
                               "config": {"fee": 2}}}, 20)
    kinds = {item["type"] for item in diff_snapshots(prev, curr)}
    assert {"upgrade_authority_changed", "oracle_changed", "reserve_dropped_pct", "config_changed"} <= kinds


def test_temporal_diff_without_change_is_empty_and_timeout_is_unavailable(monkeypatch):
    current = snapshot({"POOL": {"reserve": 100}}, 10)
    assert diff_snapshots(current, snapshot({"POOL": {"reserve": 100}}, 11)) == []
    monkeypatch.setattr("defi_recon.phase1.temporal._rpc", lambda *args, **kwargs: (_ for _ in ()).throw(TimeoutError()))
    unavailable = snapshot(["POOL"], 10, rpc_url="https://rpc")
    assert unavailable["status"] == "unavailable"
    assert state_freshness(unavailable)["status"] == "unavailable"


def test_stale_temporal_and_unknown_provider_payload_remain_unverified():
    from defi_recon.phase2.verification import check_freshness

    stale = check_freshness("not-a-timestamp", max_age_seconds=1)
    assert stale["status"] == "unverified"
    assert stale["reason"] == "missing_or_invalid_timestamp"

    checks = verify_finding(
        {"id": "unknown-provider", "independent_evidence": [{
            "source": "unknown_provider", "payload": {"unrecognized": True}
        }]},
        [{"source": "unknown_provider", "date": "not-a-date",
          "payload": {"unrecognized": True}}],
    )
    assert any(item.get("check") == "freshness" and item.get("status") == "unverified"
               for item in checks)
    assert not any(item.get("direct_evidence") is True and item.get("status") == "confirmed"
                   for item in checks)


def test_scheduler_prioritizes_strong_exposed_candidate():
    result = assign_priority({"resolution": "resolved", "architecture": "amm",
        "evidence_quality": 0.9, "exposure": 0.9, "verifiability": 0.8})
    assert result["priority"] == "P1"
    assert result["queue"] == "priority"


def test_scheduler_routes_incomplete_and_ambiguous_candidates():
    incomplete = assign_priority({"resolution": "resolved", "architecture": "amm",
                                  "evidence_quality": 0.3, "exposure": 0.4,
                                  "verifiability": 0.4})
    ambiguous = assign_priority({"resolution": "unresolved", "architecture": "unknown"})
    assert incomplete["priority"] == "P2"
    assert ambiguous["priority"] == "P3"


def test_metrics_calculate_quality_rates_from_jsonl(tmp_path):
    recon = tmp_path / "recon.jsonl"
    findings = tmp_path / "findings.jsonl"
    recon.write_text("\n".join(json.dumps(item) for item in [
        {"id": "a", "precision_score": 90, "state_freshness": {"age_days": 2}, "scheduler_cost": 4},
        {"id": "b", "precision_score": 80, "state_freshness": {"age_days": 4}, "scheduler_cost": 2},
    ]) + "\n", encoding="utf-8")
    findings.write_text("\n".join(json.dumps(item) for item in [
        {"protocol_id": "a", "state": "verified_invariant", "verification": [{"check": "independent_source", "status": "observed"}],
         "reproduction_method": "local", "refutation_criterion": "invariant false"},
        {"protocol_id": "b", "state": "rejected"},
    ]) + "\n", encoding="utf-8")
    result = calculate_metrics_from_paths(recon, findings)
    assert result["precision_at_10"] == 0.5
    assert result["false_positive_rate"] == 0.5
    assert result["verification_rate"] == 0.5
    assert result["evidence_coverage"] == 0.5
    assert result["data_freshness"] == 3.0
    assert result["reproducibility_rate"] == 0.5


def test_hylo_documented_exploit_golden():
    rec = load_case()
    docs = build_documented_vulnerabilities(rec)
    exploited = next(item for item in docs if item["status"] == "documented_and_exploited")
    assert exploited["reference"].startswith("https://github.com/accretion-xyz/")
    assert exploited["matched_risk_surface"] == ["cache_window:epoch", "price_sources:2"]
    finding = finalize_finding(rec, [], [], SimulationResult(fork="dry_run"), None,
                               {"phase2": {"severity": {}}})
    assert finding.severity == "critical"
    assert finding.documented_risk_score >= 50


def test_healthy_target_has_no_documented_false_positive():
    rec = {"id": "healthy", "risk_surface": {"cache_window": "block",
            "price_sources": ["live"]}, "programs": []}
    docs = build_documented_vulnerabilities(rec)
    score, _ = score_documented_vulnerabilities(rec, {})
    finding = finalize_finding(rec, [], [], SimulationResult(fork="dry_run"), None, {})
    assert docs == []
    assert score == 0
    assert finding.severity == "info"


def test_uncited_mention_never_confirms_or_scores():
    rec = {"risk_surface": {"cache_window": "epoch", "price_sources": ["a", "b"]},
           "news": [{"source": "report", "title": "stale price", "date": "2026-07"}]}
    docs = build_documented_vulnerabilities(rec)
    assert docs[0]["evidence_status"] == "placeholder"
    assert docs[0]["status"] == "unverified"
    assert docs[0]["confirmation"] == "unverified"
    assert docs[0]["reference"] is None
    assert score_documented_vulnerabilities(rec, {})[0] == 0


def test_fixed_documentation_with_active_detector_is_contradiction():
    rec = {"risk_surface": {"cache_window": "epoch"},
           "documented_vulnerabilities": [{
               "source": "audit", "reference": "https://audit.accretion.org/report", "date": "2026-01",
               "title": "stale epoch price", "remediated": True,
               "remediation_evidence": "https://audit.accretion.org/fix",
           }]}
    doc = build_documented_vulnerabilities(rec)[0]
    assert doc["status"] == "documented_fixed"
    assert doc["contradiction"] is True


def test_jsonl_sqlite_storage_payload_parity_and_tables():
    records = [{"id": "hylo", "risk_score": 90,
                "documented_vulnerabilities": [{"status": "documented_and_exploited"}]}]
    with tempfile.TemporaryDirectory() as directory:
        jsonl = JsonlStorage(directory)
        jsonl.write("recon.jsonl", records)
        db_path = os.path.join(directory, "defi_recon.db")
        sqlite = SqliteStorage(db_path)
        assert sqlite.write("recon", jsonl.read("recon.jsonl")) == 1
        assert sqlite.read("recon") == records
        connection = sqlite3.connect(db_path)
        try:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )}
        finally:
            connection.close()
        assert {"recon", "findings", "documented_vulnerabilities", "incident_cache"} <= tables
        assert sqlite.read("documented_vulnerabilities") == records[0]["documented_vulnerabilities"]


def test_sqlite_incident_cache_ttl():
    with tempfile.TemporaryDirectory() as directory:
        sqlite = SqliteStorage(os.path.join(directory, "cache.db"))
        sqlite.cache_set("incident", [{"title": "cached"}])
        assert sqlite.cache_get("incident", 3600) == [{"title": "cached"}]
        connection = sqlite3.connect(sqlite.path)
        try:
            connection.execute("UPDATE incident_cache SET fetched_at = fetched_at - 10")
            connection.commit()
        finally:
            connection.close()
        assert sqlite.cache_get("incident", 1) is None


def test_storage_selection_defaults_to_jsonl_and_import_cli(tmp_path, monkeypatch):
    assert isinstance(get_storage(env={}), JsonlStorage)
    source = tmp_path / "recon.jsonl"
    source.write_text(json.dumps({"id": "migrated"}) + "\n", encoding="utf-8")
    db_path = tmp_path / "import.db"
    monkeypatch.setenv("DEFI_RECON_SQLITE_PATH", str(db_path))
    from defi_recon.cli import main
    assert main(["storage", "import", "--from", str(source), "--to", "sqlite"]) == 0
    assert SqliteStorage(str(db_path)).read("recon") == [{"id": "migrated"}]


def test_fallback_provider_never_confirms_and_is_cached(monkeypatch):
    from defi_recon.phase1 import source_intel
    calls = {"count": 0}

    def fallback(*args, **kwargs):
        calls["count"] += 1
        return [{"source": "report", "reference": "https://example.com/rss", "date": "2026-07",
                 "title": "stale price", "verified_by": "fallback"}]

    monkeypatch.setattr(source_intel, "fetch_google_news_incidents", fallback)
    config = {"phase1": {"incidents": {"cache_ttl_seconds": 3600,
        "providers": {"defillama": False, "rekt": False, "google_news": True,
                       "github": False, "helius": False}}}}
    first = source_intel.search_incidents("cache-test", config=config, env={})
    second = source_intel.search_incidents("cache-test", config=config, env={})
    assert first == second
    assert calls["count"] == 1
    docs = build_documented_vulnerabilities({
        "risk_surface": {"cache_window": "epoch"}, "news": first,
    })
    assert docs[0]["evidence_status"] == "placeholder"
    assert docs[0]["confirmation"] == "unverified"


def test_verification_is_deterministic_for_same_record():
    rec = load_case()
    evidence = [{"source": "audit", "date": "2026-07", "finding": "stale price"}]
    first = verify_finding(dict(rec), evidence, {})
    second = verify_finding(dict(rec), evidence, {})
    assert first == second


def test_placeholder_reference_is_unverified_and_real_provider_wins():
    rec = {"id": "target", "risk_surface": {"cache_window": "epoch"},
           "documented_vulnerabilities": [
               {"source": "report", "reference": "https://example.com/report",
                "date": "2026-07", "title": "stale price"},
               {"source": "incident", "reference": "https://accretion.org/report",
                "date": "2026-08", "title": "stale price",
                "exploited_in_incident": True},
           ]}
    docs = build_documented_vulnerabilities(rec)
    assert len(docs) == 1
    assert docs[0]["reference"] == "https://accretion.org/report"
    assert docs[0]["confirmation"] == "confirmed"


def test_placeholder_reference_is_retained_but_never_confirms():
    docs = build_documented_vulnerabilities({
        "risk_surface": {"cache_window": "epoch"},
        "documented_vulnerabilities": [{
            "source": "audit", "reference": "https://example.com/report",
            "date": "2026-07", "title": "stale price",
        }],
    })
    assert docs[0]["evidence_status"] == "placeholder"
    assert docs[0]["confirmation"] == "unverified"


def test_provider_log_includes_disabled_and_empty_states(monkeypatch):
    from defi_recon.phase1 import source_intel
    monkeypatch.setattr(source_intel, "fetch_defillama_incidents", lambda *args: [])
    monkeypatch.setattr(source_intel, "fetch_rekt_incidents", lambda *args: [])
    config = {"phase1": {"incidents": {"providers": {
        "defillama": True, "rekt": False, "google_news": False,
        "github": False, "helius": False}}}}
    source_intel.search_incidents("provider-log", config=config, env={})
    statuses = {item["provider"]: item["status"] for item in incident_provider_log(
        "provider-log", config=config, env={})}
    assert statuses["defillama"] == "empty"
    assert statuses["rekt"] == "disabled"


def test_onchain_rpc_failure_is_unavailable_and_preserves_finding(monkeypatch):
    from defi_recon.phase2 import verification
    def fail(*args, **kwargs):
        raise RuntimeError("rpc down")
    monkeypatch.setattr(verification.requests, "post", fail)
    result = check_onchain_observation({
        "pools": [{"account": "POOL"}],
        "risk_surface": {"cache_window": "epoch"},
    }, {"SOLANA_RPC_URL": "https://rpc.invalid"})
    assert result["status"] == "unavailable"
    assert result["preserved_finding"] is True


def test_healthy_target_does_not_become_exploitable_from_provider_evidence(monkeypatch):
    from defi_recon.phase2 import verification
    monkeypatch.setattr(verification, "search_incidents", lambda *args, **kwargs: [])
    record = {"protocol_id": "jito", "risk_surface": {"cache_window": "block",
              "price_sources": ["live"]}, "pools": []}
    result = verify_finding(record, [], {"SOLANA_RPC_URL": "https://rpc.invalid"})
    assert record["documented_vulnerabilities"] == []
    assert record["onchain_observation"]["status"] == "unavailable"
    assert not any(item.get("status") == "documented_and_exploited" for item in result)


def test_onchain_observation_requires_explicit_surface_match(monkeypatch):
    from defi_recon.phase2 import verification

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"result": {"value": {"owner": "PROGRAM", "lamports": 10}}}

    monkeypatch.setattr(verification.requests, "post", lambda *args, **kwargs: Response())
    result = check_onchain_observation({
        "pools": [{"account": "POOL"}],
        "risk_surface": {"cache_window": "epoch", "price_sources": ["live", "cached"],
                          "onchain_observation": {
                              "accounts": ["POOL"],
                              "matched_risk_surface": ["cache_window:epoch", "price_sources:2"],
                          }},
    }, {"SOLANA_RPC_URL": "https://rpc.invalid"})
    assert result["status"] == "confirmed_onchain"


def test_verify_calls_incident_provider_and_records_log(monkeypatch):
    from defi_recon.phase2 import verification
    calls = {"count": 0}

    def provider(*args, **kwargs):
        calls["count"] += 1
        return []

    monkeypatch.setattr(verification, "search_incidents", provider)
    monkeypatch.setattr(verification, "incident_provider_log", lambda *args, **kwargs: [
        {"provider": "defillama", "status": "empty"}])
    record = {"protocol_id": "kamino", "risk_surface": {}, "pools": []}
    verify_finding(record, [], {"SOLANA_RPC_URL": "https://rpc.invalid"})
    assert calls["count"] == 1
    assert record["incident_providers"][0]["status"] == "empty"


def test_provider_ok_items_merge_into_documented_vulnerabilities():
    record = {
        "id": "protocol",
        "risk_surface": {"cache_window": "epoch"},
        "incident_providers": [{
            "provider": "google_news", "status": "ok", "count": 1,
            "items": [{"title": "stale price incident",
                       "reference": "https://news.accretion.org/incident",
                       "date": "2026-12", "verified_by": "primary"}],
        }],
    }
    docs = build_documented_vulnerabilities(record)
    assert len(docs) == 1
    assert docs[0]["reference"] == "https://news.accretion.org/incident"
    assert docs[0]["date"] == "2026-12"
    assert docs[0]["evidence_basis"] == "direct"


def test_verification_has_one_entry_per_documented_vulnerability():
    record = {"documented_vulnerabilities": [{
        "source": "audit", "reference": "https://audit.example.org/finding",
        "date": "2026-01", "title": "stale epoch price", "remediated": True,
    }], "risk_surface": {"cache_window": "epoch"}}
    result = verify_finding(record, [], {})
    assert sum(item.get("check") == "documented_vulnerability" for item in result) == 1
    assert sum(item.get("check") == "contradiction" for item in result) == 0


def test_fallback_provider_items_are_unverified_vulnerabilities():
    record = {"id": "protocol", "incident_providers": [{
        "provider": "google_news", "status": "ok", "count": 5,
        "items": [{"title": f"mention-{index}",
                    "reference": f"https://news.accretion.org/{index}",
                    "date": "2026-12", "verified_by": "fallback"}
                   for index in range(5)],
    }]}
    docs = build_documented_vulnerabilities(record)
    assert len(docs) == 5
    assert all(item["status"] == "unverified" for item in docs)
    assert all(item["verified_by"] == "fallback" for item in docs)
    assert all(item["evidence_basis"] == "inferred" for item in docs)
    assert all(item["reference"].startswith("https://news.accretion.org/") for item in docs)


def test_unverified_mentions_are_separate_from_verification():
    record = {"documented_vulnerabilities": [{
        "source": "audit", "reference": "https://audit.accretion.org/finding",
        "date": "2026-01", "title": "real finding",
    }] + [{
        "source": "report", "reference": f"https://news.accretion.org/{index}",
        "date": "2026-12", "title": f"mention-{index}", "verified_by": "fallback",
    } for index in range(5)]}
    result = verify_finding(record, [], {})
    assert len([item for item in result if item.get("check") == "documented_vulnerability"]) == 1
    assert len(record["unverified_mentions"]) == 5


def test_helius_unavailable_is_not_logged_as_ok(monkeypatch):
    from defi_recon.phase1 import source_intel
    monkeypatch.setattr(source_intel, "fetch_defillama_incidents", lambda *args: [])
    monkeypatch.setattr(source_intel, "fetch_rekt_incidents", lambda *args: [])
    monkeypatch.setattr(source_intel, "fetch_google_news_incidents", lambda *args: [{
        "title": "incident", "reference": "https://news.accretion.org/incident",
        "date": "2026-12", "verified_by": "fallback",
    }])
    monkeypatch.setattr(source_intel, "fetch_github_incidents", lambda *args: [])
    monkeypatch.setattr(source_intel, "verify_incident_on_chain", lambda *args: {
        "status": "unverified", "reason": "helius_data_unavailable",
    })
    config = {"phase1": {"incidents": {"providers": {
        "defillama": False, "rekt": False, "google_news": True,
        "github": False, "helius": True}}}}
    source_intel.search_incidents("helius-schema", config=config, env={})
    helius = next(item for item in source_intel.incident_provider_log(
        "helius-schema", config=config, env={}) if item["provider"] == "helius")
    assert helius["status"] == "unavailable"
    assert helius["count"] == 0


def test_onchain_observation_falls_back_to_rpc_pool(monkeypatch):
    from defi_recon.phase2 import verification
    calls = []

    class Response:
        def __init__(self, ok):
            self.ok = ok

        def raise_for_status(self):
            if not self.ok:
                raise RuntimeError("primary down")

        def json(self):
            return {"result": {"value": {"owner": "PROGRAM"}}}

    def post(url, **kwargs):
        calls.append(url)
        return Response(url.endswith("/backup"))

    monkeypatch.setattr(verification.requests, "post", post)
    result = check_onchain_observation({"pools": [{"account": "POOL"}]}, {
        "SOLANA_RPC_URL": "https://primary",
        "SOLANA_RPC_URL_1": "https://backup",
    })
    assert result["status"] == "inferred_from_case"
    assert calls == ["https://primary", "https://backup"]
    assert result["accounts"][0]["rpc"] == "https://backup"


def test_rpc_cascade_otter_pda_extracts_repo_without_github(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "derive_otter_verify_pda", lambda value: "PDA111")
    monkeypatch.setattr(source_intel, "_rpc", lambda *args: {
        "result": {"value": {"data": [base64.b64encode(
            b"https://github.com/acme/protocol 0123456789abcdef0123456789abcdef01234567"
        ).decode(), "base64"]}}
    })
    result = resolve_rpc_program_cascade(program_id, {"SOLANA_RPC_URL": "https://rpc"})
    assert result["resolution_source"] == "otter_verify_pda"
    assert result["repo_url"] == "https://github.com/acme/protocol"


def test_rpc_cascade_solscan_verified_and_idl_fallback(monkeypatch):
    from defi_recon.phase1 import source_intel
    program_id = "11111111111111111111111111111111"
    monkeypatch.setattr(source_intel, "derive_otter_verify_pda", lambda value: None)
    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (
        {"verified": True, "external_url": "https://github.com/acme/verified"}, {"status": "ok"}
    ))
    result = resolve_rpc_program_cascade(program_id, {
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}"
    })
    assert result["resolution_source"] == "solscan_verification"
    assert result["repo_url"].endswith("acme/verified")

    monkeypatch.setattr(source_intel, "_onchain_cascade_request", lambda *args: (None, {
        "status": "unavailable", "reason": "timeout"}))
    monkeypatch.setattr(source_intel, "_lookup_idl_by_program", lambda *args: {
        "resolution_source": "idl_catalog", "idl": {"program_id": program_id},
        "search_evidence": [{"source": "idl_catalog", "status": "ok"}],
    })
    result = resolve_rpc_program_cascade(program_id, {
        "SOLSCAN_VERIFICATION_URL": "https://solscan.test/{program_id}",
        "SOLANA_IDLS_URL": "https://idls.test/catalog.json",
    })
    assert result["resolution_source"] == "idl_catalog"


def test_rpc_recon_does_not_open_github_and_writes_manual_todo(tmp_path, monkeypatch):
    candidate_file = tmp_path / "candidates.jsonl"
    candidate_file.write_text(json.dumps({
        "id": "Program111111111111111111111111111111111",
        "source": "rpc_owner:Program111111111111111111111111111111111",
        "kind": "program", "resolution": "unresolved", "architecture": "unknown",
        "provenance": [{"program_id": "Program111111111111111111111111111111111"}],
        "discovery_source_mode": "rpc",
    }) + "\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "resolve_rpc_program_cascade", lambda *args: {
        "resolution_source": "none", "search_evidence": []})
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, env, cfg: record)
    monkeypatch.setattr(cli, "_persist_records", lambda env, collection, out, records: len(records))
    cli.cmd_recon(SimpleNamespace(input=str(candidate_file), manual_overrides=str(tmp_path / "none"),
                                  max_candidate=0, out="recon.jsonl"),
                  {"phase1": {"risk_queue": {"threshold": 60}, "scoring": {}}}, {})
    todo = list((tmp_path / "github_manual.todo.jsonl").read_text(encoding="utf-8").splitlines())
    assert len(todo) == 1
    assert json.loads(todo[0])["repo_url"] is None
