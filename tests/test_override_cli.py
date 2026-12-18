import json
from types import SimpleNamespace

import pytest

from defi_recon import cli
from defi_recon.storage import load_jsonl


KEY = "11111111111111111111111111111111"
MINT = "22222222222222222222222222222222"


def add_args(path, **kwargs):
    values = dict(override_cmd="add", protocol=None, program_id=[], mint=[], pool=None,
                  architecture=None, repo=None, risk_surface=None, out=str(path), id=None,
                  json=True)
    values.update(kwargs)
    return SimpleNamespace(**values)


def test_override_add_json_contract_and_idempotent_merge(tmp_path, capsys):
    path = tmp_path / "manual_overrides.jsonl"
    first = cli.cmd_override(add_args(path, protocol="Kamino", program_id=[KEY]), {}, {})
    first_output = json.loads(capsys.readouterr().out)
    assert first_output == first
    assert first["resolution_source"] == "manual_override"
    assert first["evidence_basis"] == {"direct": [], "inferred": ["manual_override"]}
    assert first["evidence_origins"] == {"direct": [], "inferred": ["manual_override"]}
    assert first["program_ids"] == [KEY]
    assert {"precision_score", "precision_breakdown", "confidence", "gates_passed",
            "blocking_reasons", "risk_surface", "state", "queue", "scheduler_priority"} <= first.keys()

    second = cli.cmd_override(add_args(path, protocol="Kamino", program_id=[KEY],
                                        architecture="lending_cdp", risk_surface='{"oracle_account":"%s"}' % MINT), {}, {})
    json.loads(capsys.readouterr().out)
    rows = load_jsonl(str(path))
    assert len(rows) == 1
    assert rows[0]["id"] == first["id"]
    assert second["architecture"] == "lending_cdp"
    assert second["risk_surface"]["oracle_account"] == MINT


@pytest.mark.parametrize("field", ["program_id", "mint"])
def test_override_rejects_evm_and_invalid_base58_without_write(tmp_path, field):
    path = tmp_path / "manual_overrides.jsonl"
    kwargs = {field: ["0x0000000000000000000000000000000000000000"]}
    with pytest.raises(ValueError, match="Solana base58|EVM"):
        cli.cmd_override(add_args(path, **kwargs), {}, {})
    assert not path.exists()

    kwargs[field] = ["0OIl-not-base58"]
    with pytest.raises(ValueError, match="Solana base58"):
        cli.cmd_override(add_args(path, **kwargs), {}, {})
    assert not path.exists()


def test_override_pool_parser_adds_only_confirmed_pool_data(tmp_path, monkeypatch, capsys):
    pool = "33333333333333333333333333333333"
    owner = "44444444444444444444444444444444"
    base = "55555555555555555555555555555555"
    quote = "66666666666666666666666666666666"

    monkeypatch.setattr(cli, "resolve_pool_account", lambda *args: {
        "status": "resolved", "owner": owner, "mints": [base, quote], "vaults": []
    })
    path = tmp_path / "manual_overrides.jsonl"
    result = cli.cmd_override(add_args(path, pool=pool), {}, {})
    json.loads(capsys.readouterr().out)
    assert result["architecture"] == "amm"
    assert result["program_ids"] == [owner]
    assert result["mints"] == [base, quote]
    assert load_jsonl(str(path))[0]["pools"][0]["account"] == pool

    monkeypatch.setattr(cli, "resolve_pool_account", lambda *args: {"status": "unresolved"})
    with pytest.raises(ValueError, match="unable to resolve pool"):
        cli.cmd_override(add_args(tmp_path / "bad.jsonl", pool=pool), {}, {})


def test_override_deterministic_id_and_no_invented_architecture(tmp_path):
    first = cli.cmd_override(add_args(tmp_path / "a.jsonl", protocol="Example", program_id=[KEY]), {}, {})
    second = cli.cmd_override(add_args(tmp_path / "b.jsonl", protocol="Example", program_id=[KEY]), {}, {})
    assert first["id"] == second["id"]
    assert "architecture" not in load_jsonl(str(tmp_path / "a.jsonl"))[0]
    assert "risk_surface" not in load_jsonl(str(tmp_path / "a.jsonl"))[0]


def test_recon_preserves_override_provenance(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    overrides = tmp_path / "manual_overrides.jsonl"
    cli.cmd_override(add_args(overrides, protocol="Kamino", program_id=[KEY]), {}, {})
    candidates = tmp_path / "candidates.jsonl"
    candidates.write_text(json.dumps({"id": "candidate", "protocol": "kamino",
                                      "source": "incident", "resolution": "unresolved"}) + "\n",
                         encoding="utf-8")
    cli.cmd_recon(SimpleNamespace(input=str(candidates), manual_overrides=str(overrides),
                                  max_candidate=0, out=str(tmp_path / "recon.jsonl")), {}, {})
    record = load_jsonl(str(tmp_path / "recon.jsonl"))[0]
    assert record["evidence_basis"]["inferred"] == ["manual_override"]
    assert record["evidence_origins"]["inferred"] == ["manual_override"]
