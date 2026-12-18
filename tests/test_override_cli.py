import json
import os
import runpy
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


def research_args(**kwargs):
    values = dict(override_cmd="research", research_cmd="add", protocol="pumpfun",
                  architecture="launchpad", idl=None, source=None, invariant=None,
                  exploit=None, research_out=None, script_out=None, json=True)
    values.update(kwargs)
    return SimpleNamespace(**values)


def test_research_add_insufficient_is_fail_closed(tmp_path):
    result = cli.cmd_override(research_args(
        protocol="kamino", research_out=str(tmp_path / "kamino.json")), {}, {})
    assert result["status"] == "insufficient"
    assert "pesquisa insuficiente para kamino" in result["reason"]
    assert result["generated_script"] is None
    assert not (tmp_path / "scripts" / "kamino_lending_cdp.py").exists()


def test_research_add_complete_generates_operator_runner(tmp_path):
    idl = tmp_path / "program.json"
    source = tmp_path / "program.rs"
    idl.write_text("{}", encoding="utf-8")
    source.write_text("// researched source", encoding="utf-8")
    script = tmp_path / "scripts" / "pumpfun_launchpad.py"
    result = cli.cmd_override(research_args(
        idl=str(idl), source=str(source), invariant="cap <= limit",
        exploit="sequence bypasses cap", research_out=str(tmp_path / "research.json"),
        script_out=str(script)), {}, {})
    assert result["status"] == "complete"
    assert result["data_source"] == "operator_script"
    assert result["reference_only"] is False
    generated = script.read_text(encoding="utf-8")
    assert "execute_real_sequence" in generated
    assert "data_source" in generated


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


def test_override_architecture_and_program_ids_reach_recon_and_reference_script(tmp_path, monkeypatch):
    from defi_recon.phase2 import fork_sim

    monkeypatch.chdir(tmp_path)
    overrides = tmp_path / "manual_overrides.jsonl"
    cli.cmd_override(add_args(overrides, protocol="pumpfun", program_id=[KEY],
                               architecture="launchpad"), {}, {})
    stored = load_jsonl(str(overrides))[0]
    assert stored["program_ids"] == [KEY]

    candidates = tmp_path / "candidates.jsonl"
    candidates.write_text(json.dumps({"id": "pumpfun-case", "protocol": "pumpfun",
                                      "source": "incident", "resolution": "unresolved"}) + "\n",
                         encoding="utf-8")
    monkeypatch.setattr(cli, "attach_source_intel", lambda record, *args: record)
    cli.cmd_recon(SimpleNamespace(input=str(candidates), manual_overrides=str(overrides),
                                  max_candidate=0, out=str(tmp_path / "recon.jsonl"), json=True), {}, {})
    record = load_jsonl(str(tmp_path / "recon.jsonl"))[0]
    assert record["architecture"] == "launchpad"
    assert record["program_ids"] == [KEY]
    assert KEY in record["fork_accounts"]

    result_path = tmp_path / "simulation_result.json"

    class Process:
        returncode = 0
        def wait(self, timeout):
            return None
        def terminate(self):
            return None

    def execute(command, **kwargs):
        original = os.environ.copy()
        os.environ.clear()
        os.environ.update(kwargs["env"])
        try:
            try:
                runpy.run_path(command[1], run_name="__main__")
            except SystemExit as exc:
                assert exc.code in (None, 0)
        finally:
            os.environ.clear()
            os.environ.update(original)
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(fork_sim.shutil, "which", lambda _: "validator")
    monkeypatch.setattr(fork_sim.subprocess, "Popen", lambda *a, **k: Process())
    monkeypatch.setattr(fork_sim.subprocess, "run", execute)
    result = fork_sim.run_simulation({**record, "simulation_result_path": str(result_path)}, {},
                                     {"SOLANA_TEST_VALIDATOR_BIN": "validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "real_protocol_sequence_required"
    assert result.simulation_script and result.simulation_script.endswith("pumpfun_launchpad.py")
    assert result.simulation_script_sha256
    assert result.simulation_script_version == "1.0.0"


def test_recon_and_verify_deduplicate_repeated_candidate(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    source = tmp_path / "recon.jsonl"
    row = {"id": "same-candidate", "protocol": "synthetic", "queue": "verify",
           "architecture": "unknown", "programs": [], "mints": [], "pools": [],
           "risk_surface": {}, "fork_accounts": []}
    source.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n", encoding="utf-8")
    calls = []

    class Finding:
        state = "candidate"
        simulation = type("Simulation", (), {})()
        verification_gates = {"blocking_reasons": ["simulation_not_verified"]}
        economic_impact = {}
        def to_dict(self):
            return {"protocol_id": "same-candidate", "hypothesis": "n/a",
                    "state": self.state, "verification_gates": self.verification_gates,
                    "economic_impact": self.economic_impact}

    monkeypatch.setattr(cli, "_verify_case", lambda case, cfg, env, dry_run: (case, Finding()))
    monkeypatch.setattr(cli, "_persist_records",
                        lambda env, collection, out, records:
                        (calls.append((collection, out, len(records))), len(records))[1])
    args = SimpleNamespace(from_recon=str(source), manual_overrides=str(tmp_path / "none"),
                           max_candidate=0, case=None, out=None, dry_run=True, surfpool=False,
                           json=True)
    cli.cmd_verify(args, {}, {})
    cli.cmd_verify(args, {}, {})
    assert calls == [("findings", "findings_same-candidate.jsonl", 1),
                     ("findings", "findings_same-candidate.jsonl", 1)]


def test_verify_from_recon_ignores_research_queue(tmp_path, monkeypatch, capsys):
    source = tmp_path / "recon.jsonl"
    source.write_text(json.dumps({"id": "research-only", "protocol": "kamino",
                                  "queue": "research", "resolution": "resolved"}) + "\n",
                         encoding="utf-8")
    calls = []
    monkeypatch.setattr(cli, "_verify_case", lambda *args, **kwargs: calls.append(True))
    args = SimpleNamespace(from_recon=str(source), manual_overrides=str(tmp_path / "none"),
                           max_candidate=0, case=None, out=None, dry_run=True, surfpool=False,
                           json=True)
    cli.cmd_verify(args, {}, {})
    output = json.loads(capsys.readouterr().out)
    assert output == {"findings": [], "total": 0}
    assert calls == []


def test_fork_without_architecture_fails_closed_before_execution(monkeypatch):
    from defi_recon.phase2.fork_sim import run_simulation

    result = run_simulation({"protocol": "pumpfun", "fork_accounts": [KEY]}, {},
                            {"SOLANA_TEST_VALIDATOR_BIN": "missing-validator"}, False)
    assert result.status == "inconclusive"
    assert result.error == "operator_sequence_required"
    assert result.simulation_script is None
    assert result.validator_command == []


def test_verification_fallback_b_prefers_complete_research(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "research").mkdir()
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts" / "kamino_lending_cdp.py"
    script.write_text("# real operator runner\n", encoding="utf-8")
    (tmp_path / "research" / "kamino_lending_cdp.json").write_text(
        json.dumps({"status": "complete", "generated_script": str(script)}),
        encoding="utf-8",
    )
    selected = cli._select_verification_fallback(
        {"protocol": "kamino", "architecture": "lending_cdp",
         "data_source": "operator_script"}
    )
    assert selected["_fallback_used"] == "B"
    assert selected["data_source"] == "operator_script"
    assert selected["reference_only"] is False


def test_verification_fallback_insufficient_research_uses_a(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "research").mkdir()
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts" / "kamino_lending_cdp.py"
    script.write_text("# operator sequence\n", encoding="utf-8")
    (tmp_path / "research" / "kamino_lending_cdp.json").write_text(
        json.dumps({"status": "insufficient"}), encoding="utf-8"
    )
    selected = cli._select_verification_fallback(
        {"protocol": "kamino", "architecture": "lending_cdp",
         "data_source": "operator_script"}
    )
    assert selected["_fallback_used"] == "A"
    assert selected["_fallback_reason"] == "research_insufficient_fallback_operator_script"


def test_verification_fallback_a_without_research(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "pumpfun_launchpad.py").write_text(
        "# operator sequence\n", encoding="utf-8"
    )
    selected = cli._select_verification_fallback(
        {"protocol": "pumpfun", "architecture": "launchpad",
         "data_source": "operator_script"}
    )
    assert selected["_fallback_used"] == "A"


def test_verification_fallback_c_without_research_or_operator_script(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    selected = cli._select_verification_fallback(
        {"protocol": "marginfi", "architecture": "lending_cdp"}
    )
    assert selected["_fallback_used"] == "C"
    assert selected["_fallback_reason"] == "real_protocol_sequence_required"


def test_verification_fallback_c_finding_is_synthetic_candidate(tmp_path, monkeypatch):
    from defi_recon.models import SimulationResult

    monkeypatch.chdir(tmp_path)

    def unavailable(*_args, **_kwargs):
        return SimulationResult(fork="unavailable", status="unavailable",
                                error="simulation_unavailable")

    monkeypatch.setattr(cli, "run_simulation", unavailable)
    _, finding = cli._verify_case(
        {"id": "marginfi-c", "protocol": "marginfi", "architecture": "lending_cdp"},
        {"phase2": {"severity": {}}}, {}, False,
    )
    assert finding.state == "candidate"
    assert finding.fallback_used == "C"
    assert finding.verification_level == "synthetic_simulation"
    assert finding.verification_level_reason == "real_protocol_sequence_required"


def test_complete_research_path_can_reach_real_verification(tmp_path, monkeypatch):
    from defi_recon.models import SimulationResult

    monkeypatch.chdir(tmp_path)
    (tmp_path / "research").mkdir()
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts" / "pumpfun_launchpad.py"
    script.write_text("# generated operator runner\n", encoding="utf-8")
    (tmp_path / "research" / "pumpfun_launchpad.json").write_text(
        json.dumps({"status": "complete", "generated_script": str(script)}),
        encoding="utf-8",
    )

    def real_result(*_args, **_kwargs):
        return SimulationResult(
            fork="local", status="verified", reproduction=True,
            invariant_violated=True, caps_bypassed=True,
            data_source="operator_script", simulation_script=str(script),
            artificial_conditions=False, pnl_usd=20.0, fees_costs_usd=2.0,
            observed={"cap_exceeded": True, "invariant_violated": True},
            evidence=[{"account": "POOL", "slot": 2,
                       "before": {"cap": 1}, "after": {"cap": 2},
                       "diff": {"cap": {"before": 1, "after": 2}},
                       "criterion": "executor_state_diff"}],
            independent_validation={"passed": True},
            economic={"pnl_usd": 20.0, "fees_costs_usd": 2.0,
                      "slippage_usd": 1.0, "capital_usd": 5.0},
        )

    monkeypatch.setattr(cli, "run_simulation", real_result)
    _, finding = cli._verify_case(
        {"id": "pumpfun-b", "protocol": "pumpfun", "architecture": "launchpad",
         "fork_accounts": ["POOL"], "risk_surface": {"pool_reserves": ["POOL"]}},
        {"phase2": {"severity": {}}}, {}, False,
    )
    assert finding.fallback_used == "B"
    assert finding.verification_level == "real_verification"
    assert finding.verification_level_reason == "operator_research_complete"


def test_generated_research_runner_calls_implemented_sequence(tmp_path, monkeypatch):
    idl = tmp_path / "program.json"
    source = tmp_path / "program.rs"
    idl.write_text("{}", encoding="utf-8")
    source.write_text("// researched source", encoding="utf-8")
    script = tmp_path / "runner.py"
    result = cli.cmd_override(research_args(
        protocol="kamino", idl=str(idl), source=str(source),
        invariant="cap <= limit", exploit="sequence bypasses cap",
        research_out=str(tmp_path / "research.json"), script_out=str(script)), {}, {})
    assert result["status"] == "complete"

    output = tmp_path / "simulation_result.json"
    monkeypatch.setenv("DEFI_RECON_SIMULATION_RESULT_PATH", str(output))
    module = runpy.run_path(str(script), run_name="generated_runner_test")
    module["main"].__globals__["execute_real_sequence"] = lambda: {
        "status": "verified", "reproduction": True,
        "invariant_violated": True, "net_usd": 1,
    }
    assert module["main"]() == 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["status"] == "verified"
    assert written["data_source"] == "operator_script"


def test_unimplemented_generated_runner_is_demoted_to_c(tmp_path, monkeypatch):
    from defi_recon.models import SimulationResult

    monkeypatch.chdir(tmp_path)
    (tmp_path / "research").mkdir()
    (tmp_path / "scripts").mkdir()
    script = tmp_path / "scripts" / "kamino_lending_cdp.py"
    script.write_text("# generated fail-closed runner\n", encoding="utf-8")
    (tmp_path / "research" / "kamino_lending_cdp.json").write_text(
        json.dumps({"status": "complete", "generated_script": str(script)}),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        cli, "run_simulation",
        lambda *_args, **_kwargs: SimulationResult(
            fork="local", status="inconclusive",
            error="real_protocol_sequence_required",
            data_source="operator_script", simulation_script=str(script),
        ),
    )
    _, finding = cli._verify_case(
        {"id": "kamino-b-incomplete", "protocol": "kamino",
         "architecture": "lending_cdp"},
        {"phase2": {"severity": {}}}, {}, False,
    )
    assert finding.state == "candidate"
    assert finding.fallback_used == "C"
    assert finding.verification_level == "synthetic_simulation"
    assert finding.verification_level_reason == "real_protocol_sequence_required"
