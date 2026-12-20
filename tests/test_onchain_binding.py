import base64
import hashlib
import json
import os

import pytest

from defi_recon.phase1 import source_intel
from defi_recon.phase1 import onchain_binding
from defi_recon.phase1.idl_cache import load_cached_idl, store_cached_idl
from defi_recon.phase1.onchain_binding import (bind_idl_to_deployment,
                                               assess_evidence_provenance,
                                               parse_program_data,
                                               run_embedded_drift_verifier,
                                               run_idl_drift_verifier,
                                               run_solana_verify_from_repo)
from defi_recon.phase2.autonomous_sequence import build_sequence_plan


PROGRAM_ID = "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn"
PROGRAM_DATA = "11111111111111111111111111111111"


@pytest.fixture(autouse=True)
def functional_docker_for_existing_verifier_tests(monkeypatch):
    monkeypatch.setattr(onchain_binding, "_docker_is_functional",
                        lambda env: {"available": True, "reason": None, "checks": []})


def test_program_data_hash_is_elf_hash_and_keeps_authority(monkeypatch):
    authority = bytes(range(32))
    elf = b"\x7fELF" + b"local-fork-bytecode"
    raw_program_data = (3).to_bytes(4, "little") + (1234).to_bytes(8, "little") + b"\x01" + authority + elf
    program_raw = (2).to_bytes(4, "little") + bytes([7]) * 32
    responses = {
        PROGRAM_ID: {"result": {"context": {"slot": 99}, "value": {
            "owner": "BPFLoaderUpgradeab1e11111111111111111111111", "executable": True,
            "data": [base64.b64encode(program_raw).decode(), "base64"]}}},
        PROGRAM_DATA: {"result": {"context": {"slot": 99}, "value": {
            "owner": "BPFLoaderUpgradeab1e11111111111111111111111",
            "data": [base64.b64encode(raw_program_data).decode(), "base64"]}}},
    }

    def fake_rpc(_url, method, params):
        assert method == "getAccountInfo"
        address = params[0]
        return responses[PROGRAM_ID if address == PROGRAM_ID else PROGRAM_DATA]

    monkeypatch.setattr(source_intel, "_rpc", fake_rpc)
    deployment = source_intel.inspect_program_deployment("paid-rpc", PROGRAM_ID)
    assert deployment["program_data"] == source_intel._base58_encode(bytes([7]) * 32)
    assert deployment["bytecode_hash"] == hashlib.sha256(elf).hexdigest()
    assert deployment["bytecode_hash"] != hashlib.sha256(raw_program_data).hexdigest()
    assert deployment["deployed_slot"] == 1234
    assert deployment["upgrade_authority"] == source_intel._base58_encode(authority)


def test_idl_binding_is_fail_closed_without_reproducible_build_hash():
    idl = {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]}
    deployment = {"bytecode_hash": "a" * 64, "observed_slot": 10, "fork_slot": 10}
    binding = bind_idl_to_deployment(PROGRAM_ID, idl, deployment)
    assert binding["status"] == "unverified"
    assert "reproducible_build_hash_missing" in binding["reasons"]
    assert bind_idl_to_deployment(PROGRAM_ID, idl, deployment, "b" * 64)["status"] == "incompatible"


def test_evidence_provenance_does_not_equate_repository_presence_with_verification():
    result = assess_evidence_provenance(
        PROGRAM_ID,
        {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]},
        {"program_id": PROGRAM_ID, "bytecode_hash": "a" * 64,
         "program_account_owner": "BPFLoaderUpgradeab1e11111111111111111111111",
         "program_account_executable": True},
        {"status": "available", "repo_url": "https://github.com/example/repo"},
        {"status": "unverified", "reason": "reproducible_build_hash_missing"},
    )
    assert result["status"] == "unverified"
    assert "reproducible_build_hash_missing" in result["reasons"]
    assert "source_revision_missing" in result["reasons"]


def test_external_drift_verifier_can_prove_binding(monkeypatch):
    class Completed:
        returncode = 0
        stdout = '{"compatible": true, "instruction_count": 1}'

    monkeypatch.setattr("defi_recon.phase1.onchain_binding.subprocess.run",
                        lambda *args, **kwargs: Completed())
    idl = {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]}
    deployment = {"bytecode_hash": "a" * 64, "fork_slot": 42}
    drift = run_idl_drift_verifier(PROGRAM_ID, idl, deployment, {"IDL_VERIFY_BIN": "idl-verify"})
    binding = bind_idl_to_deployment(PROGRAM_ID, idl, deployment, drift_result=drift)
    assert drift["status"] == "ok"
    assert binding["status"] == "unverified"
    assert "reproducible_build_hash_missing" in binding["reasons"]


def test_missing_external_drift_verifier_uses_embedded_and_remains_unverified():
    result = run_idl_drift_verifier(PROGRAM_ID, {"instructions": [{"name": "mint"}]},
                                    {"bytecode_hash": "a" * 64}, {})
    assert result["verifier"] == "embedded"
    assert result["status"] == "unverified"


def test_solana_verify_missing_is_fail_closed(monkeypatch):
    monkeypatch.setattr("defi_recon.phase1.onchain_binding.shutil.which", lambda _: None)
    result = run_solana_verify_from_repo(PROGRAM_ID, "https://github.com/example/inf",
                                         {"bytecode_hash": "a" * 64}, {})
    assert result["status"] == "unavailable"
    assert result["reason"] == "verifier_unavailable"


def test_solana_verify_matching_hash_promotes_binding(monkeypatch):
    expected = "a" * 64
    class Completed:
        returncode = 0
        stdout = f"Executable hash: {expected}"
        stderr = ""
    monkeypatch.setattr("defi_recon.phase1.onchain_binding.subprocess.run",
                        lambda command, **kwargs: (assert_verify_library(command), Completed())[1])
    result = run_solana_verify_from_repo(PROGRAM_ID, "https://github.com/example/inf",
                                             {"bytecode_hash": expected},
                                             {"SOLANA_VERIFY_BIN": "solana-verify",
                                              "SOLANA_VERIFY_LIBRARY_NAME": "inf1_ctl_program"})
    assert result["status"] == "ok"
    assert result["compatible"] is True
    binding = bind_idl_to_deployment(PROGRAM_ID, {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]},
                                     {"bytecode_hash": expected}, drift_result=result)
    assert binding["status"] == "verified"


def assert_verify_library(command):
    assert command[-2:] == ["--library-name", "inf1_ctl_program"]


def test_solana_verify_hash_mismatch_remains_unverified(monkeypatch):
    class Completed:
        returncode = 0
        stdout = f"Executable hash: {'b' * 64}"
        stderr = ""
    monkeypatch.setattr("defi_recon.phase1.onchain_binding.subprocess.run",
                        lambda command, **kwargs: Completed())
    result = run_solana_verify_from_repo(PROGRAM_ID, "https://github.com/example/inf",
                                         {"bytecode_hash": "a" * 64}, {"SOLANA_VERIFY_BIN": "solana-verify"})
    assert result["reason"] == "hash_mismatch"
    binding = bind_idl_to_deployment(PROGRAM_ID, {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]},
                                     {"bytecode_hash": "a" * 64}, drift_result=result)
    assert binding["status"] == "unverified"
    assert "hash_mismatch" in binding["reasons"]


def test_solana_verify_build_failure_is_fail_closed(monkeypatch):
    class Completed:
        returncode = 1
        stdout = "cargo build failed"
        stderr = "error: failed to compile"
    monkeypatch.setattr("defi_recon.phase1.onchain_binding.subprocess.run",
                        lambda command, **kwargs: Completed())
    result = run_solana_verify_from_repo(PROGRAM_ID, "https://github.com/example/inf",
                                         {"bytecode_hash": "a" * 64}, {"SOLANA_VERIFY_BIN": "solana-verify"})
    assert result["status"] == "failed"
    assert result["reason"] == "build_failed"


def test_build_tool_missing_is_preserved_in_idl_compatibility():
    result = bind_idl_to_deployment(
        PROGRAM_ID, {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]},
        {"bytecode_hash": "a" * 64},
        drift_result={"status": "unavailable", "reason": "build_tool_missing",
                      "verifier": "local-build"})
    assert result["reason"] == "build_tool_missing"
    assert "reproducible_build_hash_missing" not in result["reasons"]


def test_docker_unavailable_skips_solana_verify_and_uses_local_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(onchain_binding, "_docker_is_functional",
                        lambda env: {"available": False, "reason": "docker_unavailable", "checks": []})
    monkeypatch.setattr(onchain_binding, "_local_reproducible_build",
                        lambda *args: calls.append(args) or {
                            "status": "incompatible", "compatible": False,
                            "verifier": "local-build", "reason": "hash_mismatch",
                            "docker": args[-1]})
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("solana-verify must not run"))
    result = run_solana_verify_from_repo(PROGRAM_ID, "https://github.com/example/inf",
                                         {"bytecode_hash": "a" * 64}, {})
    assert result["reason"] == "hash_mismatch"
    assert calls[0][-1]["reason"] == "docker_unavailable"


def test_docker_unavailable_ignores_explicit_verifier_and_uses_local_fallback(monkeypatch):
    calls = []
    monkeypatch.setattr(onchain_binding, "_docker_is_functional",
                        lambda env: {"available": False, "reason": "docker_unavailable", "checks": []})
    monkeypatch.setattr(onchain_binding, "_local_reproducible_build",
                        lambda *args: calls.append(args) or {
                            "status": "unavailable", "compatible": None,
                            "verifier": "local-build", "reason": "build_tool_missing",
                            "docker": args[-1]})
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("solana-verify must not run without Docker"))
    result = run_solana_verify_from_repo(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"SOLANA_VERIFY_BIN": "/usr/local/bin/solana-verify"})
    assert result["reason"] == "build_tool_missing"
    assert calls


def test_verify_from_repo_passes_base_image_and_reports_verified(monkeypatch):
    class Completed:
        returncode = 0
        stdout = f"Executable hash: {'a' * 64}"
        stderr = ""

    seen = []
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda command, **kwargs: seen.append(command) or Completed())
    result = run_solana_verify_from_repo(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"SOLANA_VERIFY_BIN": "solana-verify",
         "SOLANA_VERIFY_LIBRARY_NAME": "inf1_ctl_program",
         "SOLANA_VERIFY_BASE_IMAGE": "solanafoundation/solana-verifiable-build:3.1.5"})
    assert result["reason"] == "verified"
    assert "--base-image" in seen[0]
    assert seen[0][-1] == "solanafoundation/solana-verifiable-build:3.1.5"


def test_missing_base_image_is_distinguished(monkeypatch):
    class Completed:
        returncode = 1
        stdout = ""
        stderr = "Failed to determine Solana version"

    monkeypatch.setattr(onchain_binding.subprocess, "run", lambda *args, **kwargs: Completed())
    result = run_solana_verify_from_repo(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"SOLANA_VERIFY_BIN": "solana-verify"})
    assert result["reason"] == "base_image_missing"


def test_image_configured_without_docker_is_reported_and_local_build_is_used(monkeypatch):
    monkeypatch.setattr(onchain_binding, "_docker_is_functional",
                        lambda env: {"available": False, "reason": "docker_unavailable", "checks": []})
    monkeypatch.setattr(onchain_binding, "_local_reproducible_build",
                        lambda *args: {"status": "incompatible", "compatible": False,
                                       "verifier": "local-build", "reason": "hash_mismatch"})
    result = run_solana_verify_from_repo(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"SOLANA_VERIFY_IMAGE": "registry.example/inf:verified"})
    assert result["reason"] == "hash_mismatch"
    assert result["image_reason"] == "image_unavailable"


def test_missing_solana_config_is_diagnostic(tmp_path):
    result = onchain_binding._solana_config_status({"SOLANA_CONFIG_PATH": str(tmp_path / "missing.yml")})
    assert result["reason"] == "solana_config_missing"


def test_local_build_hash_mismatch_is_fail_closed(monkeypatch, tmp_path):
    root = tmp_path / "checkout"
    deploy = root / "target" / "deploy"
    (root / "controller" / "program").mkdir(parents=True)
    deploy.mkdir(parents=True)
    (root / "controller" / "program" / "Cargo.toml").write_text("[package]\nname='x'\n")
    (deploy / "inf1_ctl_program.so").write_bytes(b"local-build")
    monkeypatch.setattr(onchain_binding.tempfile, "mkdtemp", lambda **kwargs: str(tmp_path / "work"))
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: {"git": "git", "cargo": "cargo",
                                      "cargo-build-sbf": "cargo-build-sbf"}.get(name))
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)

    class Completed:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(command, **kwargs):
        if command[1:3] == ["clone", "--depth"]:
            destination = command[-1]
            os.makedirs(os.path.join(destination, "controller", "program"), exist_ok=True)
            os.makedirs(os.path.join(destination, "target", "deploy"), exist_ok=True)
            with open(os.path.join(destination, "controller", "program", "Cargo.toml"), "w") as handle:
                handle.write("[package]\nname='x'\n")
            with open(os.path.join(destination, "target", "deploy", "inf1_ctl_program.so"), "wb") as handle:
                handle.write(b"local-build")
        return Completed()

    monkeypatch.setattr(onchain_binding.subprocess, "run", fake_run)
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
            {"SOLANA_VERIFY_LIBRARY_NAME": "inf1_ctl_program",
             "SOLANA_VERIFY_MANIFEST_PATH": "controller/program/Cargo.toml"},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "hash_mismatch"
    assert result["verifier"] == "local-build"


def test_local_build_missing_cargo_is_fail_closed(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: "cargo-build-sbf" if name == "cargo-build-sbf" else None)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("build must not run without cargo"))
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_tool_missing"


def test_local_build_missing_cargo_build_sbf_is_fail_closed(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: "cargo" if name == "cargo" else None)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("build must not run without cargo-build-sbf"))
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_tool_missing"


def test_explicit_tool_path_is_not_replaced_by_path_fallback(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which", lambda name: "PATH-" + name)
    resolved, evidence = onchain_binding._executable_diagnostic(
        "cargo-build-sbf", "/configured/cargo-build-sbf")
    assert resolved == "/configured/cargo-build-sbf"
    assert evidence["resolution"] == "configured"
    assert evidence["exists"] is False
    assert evidence["executable"] is False


def test_local_build_records_toolchain_paths(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: {"cargo": "/bin/cargo",
                                      "cargo-build-sbf": "/bin/cargo-build-sbf",
                                      "git": "/bin/git"}.get(name))
    monkeypatch.setattr(onchain_binding.os.path, "isfile", lambda path: True)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            PermissionError("clone unavailable")))
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_tool_missing"
    assert result["toolchain"]["executables"]["cargo"]["resolved"] == "/bin/cargo"
    assert result["toolchain"]["executables"]["cargo_build_sbf"]["executable"] is True


def test_local_build_non_executable_cargo_build_sbf_is_fail_closed(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: name if name in {"cargo", "cargo-build-sbf"} else None)
    monkeypatch.setattr(onchain_binding.os, "access",
                        lambda path, mode: False)
    monkeypatch.setattr(onchain_binding.subprocess, "run",
                        lambda *args, **kwargs: pytest.fail("build must not run without execute permission"))
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "permission_error"


def test_local_build_permission_error_is_fail_closed(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: name if name in {"cargo", "cargo-build-sbf"} else None)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    calls = 0

    def fake_run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            destination = args[0][-1]
            os.makedirs(os.path.join(destination, "controller", "program"), exist_ok=True)
            with open(os.path.join(destination, "controller", "program", "Cargo.toml"), "w") as handle:
                handle.write("[package]\nname='x'\n")
            return type("Completed", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        raise PermissionError("cargo wrapper cannot execute")

    monkeypatch.setattr(onchain_binding.subprocess, "run", fake_run)
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "permission_error"
    assert result["phase"] == "cargo_build_sbf"


def test_local_build_permission_in_child_log_is_build_failed(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which",
                        lambda name: name if name in {"cargo", "cargo-build-sbf", "git"} else None)
    monkeypatch.setattr(onchain_binding.os.path, "isfile", lambda path: True)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    calls = 0

    def fake_run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            destination = args[0][-1]
            os.makedirs(os.path.join(destination, "controller", "program"), exist_ok=True)
            with open(os.path.join(destination, "controller", "program", "Cargo.toml"), "w") as handle:
                handle.write("[package]\nname='x'\n")
            return type("Completed", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        assert kwargs["env"]["CARGO_HOME"] == "/home/app/.cargo"
        assert kwargs["env"]["RUSTUP_HOME"] == "/home/app/.rustup"
        assert kwargs["env"]["SOLANA_PLATFORM_TOOLS_DIR"] == "/home/app/.cache/solana"
        assert kwargs["env"]["HOME"] == "/home/app"
        assert kwargs["env"]["XDG_CACHE_HOME"] == "/home/app/.cache"
        assert kwargs["env"]["SOLANA_ROOT"] == "/opt/solana"
        assert kwargs["env"]["CARGO_BUILD_SBF_BIN"] == "cargo-build-sbf"
        return type("Completed", (), {"returncode": 1, "stdout": "", "stderr": "permission denied in dependency"})()

    monkeypatch.setattr(onchain_binding.subprocess, "run", fake_run)
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64}, {},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_failed"


def test_build_process_preserves_adversarial_home_and_runtime_cache_paths():
    process_env = onchain_binding._build_process_env(
        {"PATH": "/opt/rust/cargo/bin:/opt/solana/active_release/bin",
         "HOME": "/root", "XDG_CACHE_HOME": "/root/.cache",
         "SOLANA_ROOT": "/opt/solana"},
        "/opt/rust/cargo/bin/cargo",
        "/opt/solana/active_release/bin/cargo-build-sbf")
    assert process_env["HOME"] == "/root"
    assert process_env["XDG_CACHE_HOME"] == "/root/.cache"
    assert process_env["SOLANA_ROOT"] == "/opt/solana"
    assert "/opt/rust/cargo/bin" in process_env["PATH"]
    assert "/opt/solana/active_release/bin" in process_env["PATH"]


def test_platform_tools_cargo_is_preferred_over_rustup_proxy(tmp_path):
    bundle = tmp_path / "v1.52" / "platform-tools" / "rust" / "bin"
    bundle.mkdir(parents=True)
    cargo = bundle / "cargo"
    cargo.write_text("cargo")
    cargo.chmod(0o755)
    env = {"PATH": "/opt/rust/cargo/bin", "SOLANA_PLATFORM_TOOLS_DIR": str(tmp_path)}
    assert onchain_binding._platform_tools_rust_bin(env) == str(bundle)
    process_env = onchain_binding._build_process_env(
        env, "/opt/rust/cargo/bin/cargo", "/opt/solana/active_release/bin/cargo-build-sbf")
    assert str(bundle) in process_env["PATH"].split(os.pathsep)
    assert process_env["CARGO"] == str(bundle / "cargo")
    assert process_env["RUSTC"] == str(bundle / "rustc")


def test_local_build_tool_outside_path_is_explicit(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which", lambda name, path=None: None)
    monkeypatch.setattr(onchain_binding.os.path, "isfile",
                        lambda path: path == "/opt/solana/active_release/bin/cargo-build-sbf")
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"PATH": "/opt/rust/cargo/bin"},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "tool_missing_no_path"
    assert result["tool"] == "cargo_build_sbf"


def test_configured_missing_absolute_sbf_is_build_tool_missing_not_permission(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which", lambda name, path=None: {
        "cargo": "/opt/rust/cargo/bin/cargo", "git": "/usr/bin/git"}.get(name))
    monkeypatch.setattr(onchain_binding.os.path, "isfile", lambda path: False)
    monkeypatch.setattr(onchain_binding.os, "access",
                        lambda path, mode: path == "/opt/rust/cargo/bin/cargo")
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"CARGO_BUILD_SBF_BIN": "/opt/solana/active_release/bin/cargo-build-sbf"},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_tool_missing"
    assert result["tool"] == "cargo_build_sbf"
    assert "uid" in result["toolchain"] and "euid" in result["toolchain"]
    assert result["toolchain"]["executables"]["cargo_build_sbf"]["exists"] is False


def test_started_sbf_process_failure_is_build_failed_even_if_output_mentions_missing_file(monkeypatch):
    monkeypatch.setattr(onchain_binding.shutil, "which", lambda name, path=None: name)
    monkeypatch.setattr(onchain_binding.os.path, "isfile", lambda path: True)
    monkeypatch.setattr(onchain_binding.os, "access", lambda path, mode: True)
    calls = 0

    def fake_run(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            destination = args[0][-1]
            os.makedirs(os.path.join(destination, "controller", "program"), exist_ok=True)
            with open(os.path.join(destination, "controller", "program", "Cargo.toml"), "w") as handle:
                handle.write("[package]\nname='x'\n")
            return type("Completed", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        return type("Completed", (), {"returncode": 1, "stdout": "", "stderr": "No such file or directory"})()

    monkeypatch.setattr(onchain_binding.subprocess, "run", fake_run)
    result = onchain_binding._local_reproducible_build(
        PROGRAM_ID, "https://github.com/example/inf", {"bytecode_hash": "a" * 64},
        {"SOLANA_VERIFY_MANIFEST_PATH": "controller/program/Cargo.toml"},
        {"available": False, "reason": "docker_unavailable", "checks": []})
    assert result["reason"] == "build_failed"
    assert result["status"] == "failed"


def test_embedded_verifier_promotes_reproducible_build(monkeypatch):
    idl = {"address": PROGRAM_ID, "instructions": [{"name": "mint", "args": []}]}
    deployment = {"bytecode_hash": "a" * 64, "source_bytecode_hash": "a" * 64, "fork_slot": 42}
    result = run_embedded_drift_verifier(PROGRAM_ID, idl, deployment)
    assert result["status"] == "ok"
    assert result["compatible"] is True
    binding = bind_idl_to_deployment(PROGRAM_ID, idl, deployment, drift_result=result)
    assert binding["status"] == "verified"


def test_embedded_verifier_rejects_bad_idl_address():
    result = run_embedded_drift_verifier(
        PROGRAM_ID, {"address": "11111111111111111111111111111111",
                     "instructions": [{"name": "mint"}]},
        {"bytecode_hash": "a" * 64, "source_bytecode_hash": "a" * 64})
    assert result["status"] == "incompatible"
    assert "idl_program_address_mismatch" in result["reasons"]


def test_embedded_verifier_missing_hash_is_unavailable():
    result = run_embedded_drift_verifier(PROGRAM_ID,
                                         {"instructions": [{"name": "mint"}]}, {})
    assert result["status"] == "unavailable"


def test_planner_does_not_turn_unverified_idl_into_sequence():
    case = {"protocol": "hylo", "architecture": "stablecoin",
            "idl": {"instructions": [{"name": "mint_stablecoin_lst"}]},
            "idl_compatibility": {"status": "unverified"}}
    plan = build_sequence_plan(case)
    assert plan.status == "insufficient"
    assert plan.reason == "idl_bytecode_compatibility_unverified"


def test_incompatible_idl_binding_blocks_planner():
    case = {"protocol": "hylo", "architecture": "stablecoin",
            "idl": {"address": PROGRAM_ID, "instructions": [{"name": "mint_stablecoin_exo"}]},
            "idl_compatibility": {"status": "incompatible", "reasons": ["reproducible_build_hash_mismatch"]}}
    plan = build_sequence_plan(case)
    assert plan.status == "insufficient"
    assert plan.reason == "idl_bytecode_compatibility_unverified"


def test_idl_cache_is_versioned_by_program_and_slot(tmp_path):
    env = {"IDL_CACHE_DIR": str(tmp_path), "IDL_CACHE_TTL": "86400"}
    idl = {"address": PROGRAM_ID, "instructions": [{"name": "mint"}]}
    stored = store_cached_idl(PROGRAM_ID, 77, idl, env)
    assert stored and stored["slot"] == 77
    loaded, evidence = load_cached_idl(PROGRAM_ID, 77, env)
    assert loaded == idl
    assert evidence["status"] == "hit"
    miss, _ = load_cached_idl(PROGRAM_ID, 78, env)
    assert miss is None
