import json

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
