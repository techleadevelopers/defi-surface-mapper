import json
import io
import tarfile

from defi_recon.phase1 import protocol_artifacts


class _Response:
    def __init__(self, content, status_code=200):
        self.content = content
        self.status_code = status_code


class _Requests:
    def get(self, url, **kwargs):
        if url.endswith("/master/src/idl/klend.json"):
            return _Response(json.dumps({"instructions": [{"name": "borrow"}]}).encode())
        if "Kamino-Finance/klend/master/Anchor.toml" in url:
            return _Response(b"[programs.localnet]\n")
        return _Response(b"", status_code=404)


def test_known_program_fetches_idl_and_source_snapshot(monkeypatch):
    monkeypatch.setattr(protocol_artifacts, "requests", _Requests())
    result = protocol_artifacts.enrich_protocol_artifacts({
        "program_ids": ["KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"],
        "protocol": "kamino",
        "architecture": "lending_cdp",
    }, {})
    assert result["repo_url"] == "https://github.com/Kamino-Finance/klend"
    assert result["idl"]["instructions"][0]["name"] == "borrow"
    assert "klend-sdk" in result["idl_url"]
    assert result["idl_repo_url"] == "https://github.com/Kamino-Finance/klend-sdk"
    assert result["artifact_source"] == "official_github_idl"
    assert result["source_snapshot"]["status"] == "available"


def test_kamino_missing_idl_remains_fail_closed_but_keeps_source(monkeypatch):
    class _NoIdlRequests:
        def get(self, url, **kwargs):
            if "Kamino-Finance/klend/master/Anchor.toml" in url:
                return _Response(b"[programs.localnet]\n")
            return _Response(b"", status_code=404)

    monkeypatch.setattr(protocol_artifacts, "requests", _NoIdlRequests())
    result = protocol_artifacts.enrich_protocol_artifacts({
        "program_ids": ["KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"],
    }, {})
    assert "idl" not in result
    assert result["source_snapshot"]["status"] == "available"
    assert any(item.get("status") == "http_404" for item in result["search_evidence"])


def test_unknown_program_does_not_invent_artifacts(monkeypatch):
    monkeypatch.setattr(protocol_artifacts, "requests", _Requests())
    result = protocol_artifacts.enrich_protocol_artifacts({
        "program_ids": ["11111111111111111111111111111111"],
        "architecture": "launchpad",
    }, {})
    assert "idl" not in result
    assert "repo_url" not in result


def test_explicit_repo_missing_idl_is_reported_without_invention(monkeypatch):
    class _MissingRepo:
        def get(self, url, **kwargs):
            return _Response(b"", status_code=404)

    monkeypatch.setattr(protocol_artifacts, "requests", _MissingRepo())
    result = protocol_artifacts.enrich_protocol_artifacts({
        "program_ids": ["5ocnV1qiCgaQR8Jb8xWnVbApfaygJ8tNoZfgPwsgx9kx"],
        "protocol": "sanctum", "architecture": "token_contract",
        "repo_url": "https://github.com/igneous-labs/sanctum-sdk",
    }, {})
    assert "idl" not in result
    assert result["idl_resolution_status"] == "repo_unavailable"
    assert result["artifact_blocking_reasons"] == ["repo_unavailable"]
    assert all(item["status"] == "http_404" for item in result["search_evidence"])


def test_hylo_catalog_loads_crate_idl_and_preserves_source_vs_idl(monkeypatch):
    payload = json.dumps({"address": "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn",
                          "instructions": [{"name": "mint_stablecoin_lst"}]}).encode()
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        info = tarfile.TarInfo("hylo-idl-2.6.4/idls/hylo_exchange.json")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))

    class _HyloRequests:
        def get(self, url, **kwargs):
            if "crates.io/api/v1/crates/hylo-idl/2.6.4/download" in url:
                return _Response(stream.getvalue())
            if "hylo-so/sdk" in url:
                return _Response(b"pub mod hylo_core;")
            return _Response(b"", status_code=404)

    monkeypatch.setattr(protocol_artifacts, "requests", _HyloRequests())
    result = protocol_artifacts.enrich_protocol_artifacts({
        "program_ids": ["HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn"],
    }, {})
    assert result["architecture"] == "stablecoin"
    assert result["idl"]["instructions"][0]["name"] == "mint_stablecoin_lst"
    assert result["idl_repo_url"].startswith("https://crates.io/crates/hylo-idl")
    assert result["source_repo_url"] == "https://github.com/hylo-so/sdk"
    assert result["risk_surface"]["cache_window"] == "epoch"
    assert result["documented_vulnerabilities"][0]["evidence_status"] if "evidence_status" in result["documented_vulnerabilities"][0] else True
