import re
from pathlib import Path

import yaml

from defi_recon.cli import load_env
from defi_recon.phase1 import source_intel


ROOT = Path(__file__).resolve().parents[1]


def _env_example_names():
    names = set()
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^([A-Z][A-Z0-9_]*)=", line.strip())
        if match:
            names.add(match.group(1))
    return names


def test_env_example_names_are_supported_by_load_env():
    config = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    yaml_text = (ROOT / "config.yaml").read_text(encoding="utf-8")
    yaml_names = {name for name in _env_example_names() if name in yaml_text}
    assert _env_example_names() <= (set(load_env()) | yaml_names)


def test_solana_verify_settings_are_forwarded_to_runtime(monkeypatch):
    monkeypatch.setenv("SOLANA_VERIFY_BIN", "/tmp/solana-verify")
    monkeypatch.setenv("SOLANA_VERIFY_TIMEOUT", "120")
    env = load_env()
    assert env["SOLANA_VERIFY_BIN"] == "/tmp/solana-verify"
    assert env["SOLANA_VERIFY_TIMEOUT"] == "120"


def test_fallback_order_precedence_is_env_then_config_then_default():
    config = {"phase1": {"enrichment": {
        "fallback_order": ["idl_catalog", "metaplex"]
    }}}
    assert source_intel._fallback_order({}, config) == ["idl_catalog", "metaplex"]
    assert source_intel._fallback_order(
        {"ENRICHMENT_FALLBACK_ORDER": "metaplex,idl_catalog"}, config
    ) == ["metaplex", "idl_catalog"]
    assert source_intel._fallback_order({}) == list(source_intel._DEFAULT_FALLBACK_ORDER)


def test_unknown_fallback_source_fails_closed_before_requests():
    result = source_intel.resolve_rpc_program_cascade(
        "11111111111111111111111111111111",
        {"ENRICHMENT_FALLBACK_ORDER": "idl_catalog,unknown_source"},
    )
    assert result["resolution_reason"] == "invalid_fallback_order"
    assert result["search_evidence"] == [{
        "source": "enrichment_config",
        "status": "invalid_config",
        "unknown_sources": ["unknown_source"],
    }]


def test_configured_order_is_used_by_runtime_cascade(monkeypatch):
    calls = []

    def lookup(*args, **kwargs):
        calls.append("idl_catalog")
        return {"status": "empty"}

    monkeypatch.setattr(source_intel, "_lookup_idl_by_program", lookup)
    source_intel.resolve_rpc_program_cascade(
        "11111111111111111111111111111111",
        {},
        config={"phase1": {"enrichment": {
            "fallback_order": ["idl_catalog"]
        }}},
    )
    assert calls == ["idl_catalog"]
