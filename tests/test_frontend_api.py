import json

from defi_recon import frontend


def test_api_orchestrates_existing_cli_with_frontend_payload(monkeypatch):
    calls = []
    snapshots = {}

    def fake_run(args, cwd, timeout=180):
        calls.append((args, cwd, timeout))
        output = args[args.index("--out") + 1]
        if args[0] == "recon":
            input_path = args[args.index("--input") + 1]
            override_path = args[args.index("--manual-overrides") + 1]
            snapshots["input"] = json.loads(open(input_path, encoding="utf-8").readline())
            snapshots["override"] = json.loads(open(override_path, encoding="utf-8").readline())
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"id": "program", "queue": "verify"}) + "\n")
        else:
            with open(output, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"state": "candidate", "fallback_used": "C"}) + "\n")
        return {"ok": True, "returncode": 0, "stdout": "", "stderr": "", "command": args}

    monkeypatch.setattr(frontend, "_run_cli", fake_run)
    status, result = frontend.analyze({
        "program_id": "11111111111111111111111111111111",
        "protocol": "kamino",
        "architecture": "lending_cdp",
        "repo_url": "https://github.com/example/protocol",
        "source_url": "https://example.com/idl.json",
        "dry_run": False,
    })

    assert status == 200
    assert result["ok"] is True
    assert result["findings"][0]["fallback_used"] == "C"
    assert calls[0][0][0] == "recon"
    assert calls[1][0][:4] == ["verify", "--from-recon", calls[0][0][calls[0][0].index("--out") + 1], "--manual-overrides"]
    assert "--no-dry-run" in calls[1][0]

    assert snapshots["input"]["idl_url"] == "https://example.com/idl.json"
    override = snapshots["override"]
    assert override["program_ids"] == ["11111111111111111111111111111111"]
    assert override["architecture"] == "lending_cdp"


def test_api_requires_program_id():
    status, result = frontend.analyze({"protocol": "kamino"})
    assert status == 400
    assert result["error"] == "program_id_required"


def test_autonomous_frontend_builds_generic_runtime_command():
    args, error = frontend._autonomous_args({
        "program_id": "11111111111111111111111111111111",
        "architecture": "token_contract",
        "repo_url": "https://github.com/example/project",
        "protocol": "example",
        "dry_run": False,
        "step_delay_ms": 750,
        "verify_library_name": "example_program",
        "verify_manifest_path": "program/Cargo.toml",
    })
    assert error is None
    assert args[:7] == ["autonomous", "--program-id", "11111111111111111111111111111111",
                        "--architecture", "token_contract", "--repo-url",
                        "https://github.com/example/project"]
    assert "--no-dry-run" in args
    assert ["--step-delay-ms", "750"] == args[args.index("--step-delay-ms"):args.index("--step-delay-ms") + 2]
    assert ["--verify-library-name", "example_program"] == args[args.index("--verify-library-name"):args.index("--verify-library-name") + 2]
    assert "sanctum" not in " ".join(args)


def test_autonomous_frontend_requires_repository_and_architecture():
    args, error = frontend._autonomous_args({"program_id": "11111111111111111111111111111111"})
    assert args is None
    assert error["error"] == "architecture_required"
