"""Conservative binding between a fetched IDL and a deployed Solana program.

An IDL describes an interface; it is not a proof of the deployed ELF.  These
helpers expose the strongest evidence available from ordinary JSON-RPC and
leave semantic compatibility as ``unverified`` unless a reproducible build or
an external drift verifier supplies the missing proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


PROGRAM_TAG = 2
PROGRAM_DATA_TAG = 3
PROGRAM_DATA_HEADER = 45  # tag(4) + deployment slot(8) + Option<Pubkey>(33)
UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
LEGACY_LOADER = "BPFLoader2111111111111111111111111111111111"


def canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_program_data_address(raw: bytes) -> str | None:
    if len(raw) < 36 or raw[:4] != PROGRAM_TAG.to_bytes(4, "little"):
        return None
    from .source_intel import _base58_encode  # local import avoids module cycle at import time
    return _base58_encode(raw[4:36])


def parse_program_data(raw: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {"valid": False, "deployed_slot": None,
                              "upgrade_authority": None, "bytecode_hash": None,
                              "program_data_hash": None}
    if len(raw) < PROGRAM_DATA_HEADER or raw[:4] != PROGRAM_DATA_TAG.to_bytes(4, "little"):
        return result
    result["valid"] = True
    result["deployed_slot"] = int.from_bytes(raw[4:12], "little")
    if raw[12] == 1:
        from .source_intel import _base58_encode
        result["upgrade_authority"] = _base58_encode(raw[13:45])
    elf = raw[PROGRAM_DATA_HEADER:]
    result["bytecode_hash"] = hashlib.sha256(elf).hexdigest() if elf else None
    result["program_data_hash"] = hashlib.sha256(raw).hexdigest()
    result["elf_size"] = len(elf)
    return result


def bind_idl_to_deployment(program_id: str, idl: dict[str, Any] | None,
                           deployment: dict[str, Any] | None,
                           source_bytecode_hash: str | None = None,
                           drift_result: dict[str, Any] | None = None) -> dict[str, Any]:
    idl_hash = canonical_hash(idl) if isinstance(idl, dict) else None
    address = idl.get("address") if isinstance(idl, dict) else None
    reasons: list[str] = []
    if not isinstance(idl, dict) or not isinstance(idl.get("instructions"), list) or not idl["instructions"]:
        reasons.append("idl_missing_or_empty")
    if address and address != program_id:
        reasons.append("idl_program_address_mismatch")
    bytecode_hash = (deployment or {}).get("bytecode_hash")
    if not bytecode_hash:
        reasons.append("deployed_elf_hash_missing")
    if source_bytecode_hash and bytecode_hash and source_bytecode_hash != bytecode_hash:
        reasons.append("reproducible_build_hash_mismatch")
    if any(reason.endswith("mismatch") for reason in reasons):
        status = "incompatible"
    elif reasons:
        status = "unverified"
    elif source_bytecode_hash:
        status = "verified"
    else:
        status = "unverified"
        reasons.append("reproducible_build_hash_missing")
    if isinstance(drift_result, dict):
        drift_reason = drift_result.get("reason")
        if drift_reason in {"verifier_unavailable", "build_tool_missing", "build_failed",
                            "build_hash_missing", "base_image_missing", "image_unavailable",
                            "solana_config_missing"}:
            reasons = [reason for reason in reasons if reason != "reproducible_build_hash_missing"]
            reasons.append(drift_reason)
        trusted_source_hash = (drift_result.get("source_bytecode_hash") or source_bytecode_hash or
                               (deployment or {}).get("source_bytecode_hash"))
        if drift_result.get("compatible") is True and bytecode_hash and _sha256(trusted_source_hash) and not any(
                reason.endswith("mismatch") for reason in reasons):
            status = "verified"
            reasons = [reason for reason in reasons if reason != "reproducible_build_hash_missing"]
        elif drift_reason == "hash_mismatch":
            status = "unverified"
            reasons = [reason for reason in reasons if reason != "reproducible_build_hash_missing"]
            reasons.append("hash_mismatch")
        elif drift_reason in {"base_image_missing", "image_unavailable", "solana_config_missing"}:
            status = "unverified"
            reasons = [reason for reason in reasons if reason != "reproducible_build_hash_missing"]
            reasons.append(drift_reason)
        elif drift_result.get("status") in {"incompatible", "failed"}:
            status = "incompatible"
            reasons.append("external_drift_verifier_rejected")
    return {"status": status, "program_id": program_id, "idl_hash": idl_hash,
            "bytecode_hash": bytecode_hash, "fork_slot": (deployment or {}).get("fork_slot"),
            "observed_slot": (deployment or {}).get("observed_slot"),
            "deployed_slot": (deployment or {}).get("deployed_slot"),
            "source_bytecode_hash": (drift_result or {}).get("source_bytecode_hash")
            if isinstance(drift_result, dict) else source_bytecode_hash,
            "reasons": list(dict.fromkeys(reasons)),
            "reason": (list(dict.fromkeys(reasons)) or [None])[0],
            "verifier": drift_result or "rpc_programdata"}


def assess_evidence_provenance(program_id: str, idl: dict[str, Any] | None,
                               deployment: dict[str, Any] | None,
                               source: dict[str, Any] | None,
                               compatibility: dict[str, Any] | None) -> dict[str, Any]:
    """Assess correspondence without treating repository availability as proof."""
    deployment = deployment or {}
    source = source or {}
    compatibility = compatibility or {}
    owner = deployment.get("program_account_owner")
    loader_ok = owner in {UPGRADEABLE_LOADER, LEGACY_LOADER}
    checks = {
        "program_id_match": deployment.get("program_id") in (None, program_id),
        "program_account_owner": bool(owner),
        "executable": deployment.get("program_account_executable") is True,
        "loader": loader_ok,
        "deployed_bytecode_hash": _sha256(deployment.get("bytecode_hash")),
        "reproducible_build": compatibility.get("status") == "verified" and
            bool(compatibility.get("source_bytecode_hash")),
        "idl_program_address": isinstance(idl, dict) and
            (not idl.get("address") or idl.get("address") == program_id),
        "idl_nonempty": isinstance(idl, dict) and bool(idl.get("instructions")),
        "source_repository_available": source.get("status") == "available",
        "source_revision": bool(source.get("commit_hash") or source.get("revision")),
        "account_ownership_decoding": "not_assessed",
    }
    reasons: list[str] = []
    if not checks["program_id_match"]: reasons.append("program_id_mismatch")
    if not checks["program_account_owner"]: reasons.append("program_account_owner_missing")
    if not checks["executable"]: reasons.append("program_not_executable")
    if not checks["loader"]: reasons.append("unexpected_loader")
    if not checks["deployed_bytecode_hash"]: reasons.append("deployed_elf_hash_missing")
    if not checks["reproducible_build"]: reasons.append("reproducible_build_hash_missing")
    if not checks["idl_program_address"]: reasons.append("idl_program_address_mismatch")
    if not checks["idl_nonempty"]: reasons.append("idl_missing_or_empty")
    if not checks["source_repository_available"]: reasons.append("source_repository_unavailable")
    if not checks["source_revision"]: reasons.append("source_revision_missing")
    reasons.append("account_ownership_decoding_not_assessed")
    return {
        "status": "verified" if not reasons else "unverified",
        "program_id": program_id,
        "checks": checks,
        "reasons": list(dict.fromkeys(reasons)),
        "source_repository": source.get("repo_url") or source.get("url"),
        "source_revision": source.get("commit_hash") or source.get("revision"),
        "idl_provenance": source.get("idl_provenance") or "unverified",
    }


def _sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        char in "0123456789abcdefABCDEF" for char in value
    )


def _embedded_idl_checks(program_id: str, idl: dict[str, Any] | None) -> tuple[bool, list[str], dict[str, Any]]:
    """Validate the IDL facts that can be checked without a native tool.

    An ELF does not normally contain Anchor instruction names or IDL type
    definitions.  This function therefore never claims semantic compatibility
    from an ELF hash alone; it only validates the IDL's internal consistency.
    """
    reasons: list[str] = []
    details: dict[str, Any] = {"instruction_count": 0, "account_count": 0}
    if not isinstance(idl, dict):
        return False, ["idl_missing_or_empty"], details
    if idl.get("address") and idl.get("address") != program_id:
        reasons.append("idl_program_address_mismatch")
    instructions = idl.get("instructions")
    if not isinstance(instructions, list) or not instructions:
        reasons.append("idl_missing_or_empty")
        instructions = []
    names: list[str] = []
    for item in instructions:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip():
            reasons.append("idl_instruction_invalid")
            continue
        names.append(item["name"].strip())
        for key in ("args", "accounts"):
            if key in item and not isinstance(item[key], list):
                reasons.append(f"idl_{key}_invalid")
    if len(names) != len(set(names)):
        reasons.append("idl_instruction_duplicate")
    details["instruction_count"] = len(instructions)
    details["instruction_names_hash"] = hashlib.sha256(
        json.dumps(names, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest() if names else None
    accounts = idl.get("accounts")
    if isinstance(accounts, list):
        details["account_count"] = len(accounts)
    return not reasons, list(dict.fromkeys(reasons)), details


def run_embedded_drift_verifier(program_id: str, idl: dict[str, Any] | None,
                                deployment: dict[str, Any] | None,
                                source_bytecode_hash: str | None = None) -> dict[str, Any]:
    """Conservative Python fallback for IDL/deployment binding.

    The on-chain ELF hash proves the bytes observed at the slot, not that an
    arbitrary IDL describes those bytes.  The embedded verifier can promote
    only when a trusted reproducible-build hash is supplied and matches the
    observed ELF.  Otherwise it returns ``unverified`` and the planner stays C.
    """
    deployment = deployment or {}
    bytecode_hash = deployment.get("bytecode_hash")
    if not isinstance(idl, dict) or not _sha256(bytecode_hash):
        return {"status": "unavailable", "verifier": "embedded",
                "reason": "idl_or_elf_hash_missing", "compatible": None}
    valid, reasons, details = _embedded_idl_checks(program_id, idl)
    if not valid:
        return {"status": "incompatible", "verifier": "embedded",
                "compatible": False, "reasons": reasons, **details}
    trusted_hash = source_bytecode_hash or deployment.get("source_bytecode_hash")
    if not _sha256(trusted_hash):
        return {"status": "unverified", "verifier": "embedded",
                "compatible": None,
                "reason": "reproducible_build_hash_missing", **details}
    if trusted_hash.lower() != bytecode_hash.lower():
        return {"status": "incompatible", "verifier": "embedded",
                "compatible": False, "reason": "reproducible_build_hash_mismatch",
                **details}
    return {"status": "ok", "verifier": "embedded", "compatible": True,
            "source": "python_embedded_reproducible_build", **details}


def run_idl_drift_verifier(program_id: str, idl: dict[str, Any] | None,
                           deployment: dict[str, Any] | None,
                           env: dict[str, str],
                           source_bytecode_hash: str | None = None) -> dict[str, Any]:
    """Run the configured verifier, or the embedded Python verifier by default.

    No external tool is guessed or downloaded.  When configured, the external
    verifier must emit JSON containing ``compatible: true`` to affect the
    binding.  Without one, the embedded verifier applies the same fail-closed
    policy and requires a trusted reproducible-build hash.
    """
    binary = env.get("IDL_VERIFY_BIN") or env.get("IDL_DRIFT_BIN")
    if not binary:
        return run_embedded_drift_verifier(program_id, idl, deployment, source_bytecode_hash)
    if not isinstance(idl, dict) or not (deployment or {}).get("bytecode_hash"):
        return {"status": "unavailable", "reason": "idl_or_elf_hash_missing", "binary": binary}
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as handle:
            json.dump(idl, handle, sort_keys=True)
            temp_path = handle.name
        command = [binary, "--program-id", program_id, "--idl", temp_path,
                   "--bytecode-hash", str(deployment["bytecode_hash"])]
        if deployment.get("fork_slot") is not None:
            command.extend(["--slot", str(deployment["fork_slot"])])
        completed = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        payload = json.loads(completed.stdout) if completed.stdout.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
        return {**payload, "status": "ok" if completed.returncode == 0 and payload.get("compatible") is True else "incompatible",
                "binary": binary, "returncode": completed.returncode}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"status": "failed", "reason": type(exc).__name__, "binary": binary}
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


_SHA256_RE = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")


def _extract_solana_verify_hash(output: str) -> str | None:
    """Extract the executable hash from solana-verify output without trusting labels."""
    for line in output.splitlines():
        if re.search(r"(?:executable|program|build|binary).*hash", line, re.IGNORECASE):
            match = _SHA256_RE.search(line)
            if match:
                return match.group(0).lower()
    matches = _SHA256_RE.findall(output)
    return matches[-1].lower() if len(matches) == 1 else None


def _docker_is_functional(env: dict[str, str]) -> dict[str, Any]:
    """Check the exact container capability required by solana-verify.

    Docker being installed is not sufficient in restricted notebooks: the
    daemon may be unreachable or container creation may fail with ``unshare``.
    The result is diagnostic only and never changes the fail-closed policy.
    """
    if (env.get("SOLANA_VERIFY_DISABLE") or "").strip() == "1":
        return {"available": False, "reason": "verifier_disabled", "checks": []}
    docker = env.get("DOCKER_BIN") or shutil.which("docker")
    if not docker:
        return {"available": False, "reason": "docker_unavailable", "checks": [],
                "error": "docker_not_found"}
    try:
        timeout = float(env.get("DOCKER_CHECK_TIMEOUT_S") or 15)
    except (TypeError, ValueError):
        timeout = 15.0
    checks = []
    for name, command in (
        ("docker_info", [str(docker), "info"]),
        ("hello_world", [str(docker), "run", "--rm", "hello-world"]),
    ):
        try:
            completed = subprocess.run(command, capture_output=True, text=True,
                                       timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"available": False, "reason": "docker_unavailable", "checks": checks,
                    "error": type(exc).__name__}
        output = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
        check = {"name": name, "returncode": completed.returncode,
                 "output_tail": output[-500:]}
        checks.append(check)
        if completed.returncode != 0:
            return {"available": False, "reason": "docker_unavailable", "checks": checks,
                    "error": "command_failed"}
    return {"available": True, "reason": None, "checks": checks}


def _solana_config_status(env: dict[str, str]) -> dict[str, Any]:
    """Report the Solana CLI config without making network or key assumptions."""
    configured = (env.get("SOLANA_CONFIG_PATH") or env.get("SOLANA_CONFIG") or "").strip()
    path = Path(configured).expanduser() if configured else Path.home() / ".config" / "solana" / "cli" / "config.yml"
    if path.is_file():
        return {"status": "present", "path": str(path)}
    return {"status": "missing", "reason": "solana_config_missing", "path": str(path)}


def _verification_output(result: subprocess.CompletedProcess[str] | Any) -> str:
    return "\n".join(part for part in (getattr(result, "stdout", ""),
                                          getattr(result, "stderr", "")) if part)


def _verify_from_image(program_id: str, image: str, executable: str,
                       binary: str | None, env: dict[str, str],
                       docker_result: dict[str, Any],
                       solana_config: dict[str, Any]) -> dict[str, Any]:
    """Verify an already-built image when Docker is actually available."""
    if not docker_result.get("available"):
        return {"status": "unavailable", "compatible": None,
                "verifier": "solana-verify", "reason": "image_unavailable",
                "image": image, "docker": docker_result,
                "solana_config": solana_config}
    if not binary:
        return {"status": "unavailable", "compatible": None,
                "verifier": "solana-verify", "reason": "image_unavailable",
                "image": image, "error": "verifier_unavailable",
                "docker": docker_result, "solana_config": solana_config}
    command = [str(binary), "verify-from-image", "-e", executable,
               "-i", image, "-p", str(program_id)]
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=int(env.get("SOLANA_VERIFY_TIMEOUT", "900")),
                                   check=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {"status": "unavailable", "compatible": None,
                "verifier": "solana-verify", "reason": "image_unavailable",
                "image": image, "error": type(exc).__name__, "command": command,
                "docker": docker_result, "solana_config": solana_config}
    output = _verification_output(completed)
    built_hash = _extract_solana_verify_hash(output)
    common = {"verifier": "solana-verify", "image": image,
              "command": command, "returncode": completed.returncode,
              "docker": docker_result, "solana_config": solana_config}
    if completed.returncode != 0:
        return {"status": "unavailable", "compatible": None,
                "reason": "image_unavailable", "output_tail": output[-1000:], **common}
    if not built_hash:
        return {"status": "failed", "compatible": None,
                "reason": "build_hash_missing", "output_tail": output[-1000:], **common}
    return {"status": "ok", "compatible": True, "reason": "verified",
            "source_bytecode_hash": built_hash, **common}


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _local_reproducible_build(program_id: str, repo_url: str,
                              deployment: dict[str, Any] | None,
                              env: dict[str, str],
                              docker_result: dict[str, Any]) -> dict[str, Any]:
    """Build a specifically configured local SBF target after Docker fallback."""
    onchain_hash = (deployment or {}).get("bytecode_hash")
    manifest_rel = (env.get("SOLANA_VERIFY_MANIFEST_PATH") or
                    "controller/program/Cargo.toml").strip()
    cargo = env.get("CARGO_BIN") or shutil.which("cargo")
    cargo_build_sbf = env.get("CARGO_BUILD_SBF_BIN") or shutil.which("cargo-build-sbf")
    if (not cargo or not cargo_build_sbf or
            not os.access(cargo_build_sbf, os.X_OK)):
        return {"status": "unavailable", "compatible": None, "verifier": "local-build",
                "reason": "build_tool_missing", "docker": docker_result}
    temp_root = tempfile.mkdtemp(prefix="solana-local-build-")
    repo_dir = os.path.join(temp_root, "repo")
    clone_command = [shutil.which("git") or "git", "clone", "--depth", "1", repo_url, repo_dir]
    try:
        try:
            cloned = subprocess.run(clone_command, capture_output=True, text=True,
                                    timeout=float(env.get("SOLANA_VERIFY_TIMEOUT") or 900), check=False)
        except (PermissionError, FileNotFoundError) as exc:
            return {"status": "unavailable", "compatible": None, "verifier": "local-build",
                    "reason": "build_tool_missing", "phase": "clone",
                    "error": type(exc).__name__, "docker": docker_result}
        clone_output = "\n".join(part for part in (cloned.stdout, cloned.stderr) if part)
        if cloned.returncode != 0:
            return {"status": "failed", "compatible": None, "verifier": "local-build",
                    "reason": "build_failed", "phase": "clone", "output_tail": clone_output[-1000:],
                    "docker": docker_result}
        manifest = os.path.join(repo_dir, manifest_rel.replace("/", os.sep))
        if not os.path.isfile(manifest):
            return {"status": "failed", "compatible": None, "verifier": "local-build",
                    "reason": "build_failed", "phase": "manifest", "manifest_path": manifest_rel,
                    "docker": docker_result}
        command = [str(cargo_build_sbf), "--manifest-path", manifest]
        try:
            built = subprocess.run(command, cwd=repo_dir, capture_output=True, text=True,
                                   timeout=float(env.get("SOLANA_VERIFY_TIMEOUT") or 900), check=False)
        except (PermissionError, FileNotFoundError) as exc:
            return {"status": "unavailable", "compatible": None, "verifier": "local-build",
                    "reason": "build_tool_missing", "phase": "cargo_build_sbf",
                    "error": type(exc).__name__, "docker": docker_result}
        output = "\n".join(part for part in (built.stdout, built.stderr) if part)
        if built.returncode != 0:
            reason = "build_tool_missing" if "no such command" in output.lower() else "build_failed"
            return {"status": "unavailable" if reason == "build_tool_missing" else "failed",
                    "compatible": None, "verifier": "local-build", "reason": reason,
                    "phase": "cargo_build_sbf", "returncode": built.returncode,
                    "output_tail": output[-1000:], "docker": docker_result}
        deploy_dir = os.path.join(repo_dir, "target", "deploy")
        artifacts = []
        if os.path.isdir(deploy_dir):
            for root, _, names in os.walk(deploy_dir):
                artifacts.extend(os.path.join(root, name) for name in names if name.endswith(".so"))
        library_name = (env.get("SOLANA_VERIFY_LIBRARY_NAME") or "").strip()
        if library_name:
            names = {library_name, library_name.replace("-", "_")}
            artifacts = [p for p in artifacts if os.path.splitext(os.path.basename(p))[0] in names]
        if len(artifacts) != 1:
            return {"status": "failed", "compatible": None, "verifier": "local-build",
                    "reason": "build_failed", "phase": "artifact", "artifact_count": len(artifacts),
                    "docker": docker_result}
        built_hash = _sha256_file(artifacts[0])
        if not isinstance(onchain_hash, str) or not _sha256(onchain_hash):
            return {"status": "unavailable", "compatible": None, "verifier": "local-build",
                    "reason": "deployed_elf_hash_missing", "source_bytecode_hash": built_hash,
                    "docker": docker_result}
        if built_hash.lower() != onchain_hash.lower():
            return {"status": "incompatible", "compatible": False, "verifier": "local-build",
                    "reason": "hash_mismatch", "source_bytecode_hash": built_hash,
                    "bytecode_hash": onchain_hash, "docker": docker_result}
        return {"status": "ok", "compatible": True, "verifier": "local-build",
                "source_bytecode_hash": built_hash, "bytecode_hash": onchain_hash,
                "artifact": os.path.relpath(artifacts[0], repo_dir), "reason": "verified",
                "docker": docker_result}
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def run_solana_verify_from_repo(program_id: str, repo_url: str | None,
                                deployment: dict[str, Any] | None,
                                env: dict[str, str] | None = None) -> dict[str, Any]:
    """Run solana-verify's reproducible-build verifier for a public repository."""
    env = env or {}
    docker_result = _docker_is_functional(env)
    solana_config = _solana_config_status(env)
    if not repo_url:
        return {"status": "unavailable", "compatible": None,
                "verifier": "solana-verify", "reason": "source_repo_missing",
                "solana_config": solana_config}
    onchain_hash = (deployment or {}).get("bytecode_hash")
    configured_binary = (env.get("SOLANA_VERIFY_BIN") or "").strip()
    binary = configured_binary or shutil.which("solana-verify")
    image = (env.get("SOLANA_VERIFY_IMAGE") or "").strip()
    library_name = (env.get("SOLANA_VERIFY_LIBRARY_NAME") or "").strip()
    executable = (env.get("SOLANA_VERIFY_IMAGE_EXECUTABLE") or "").strip()
    if not executable:
        executable = f"target/deploy/{library_name}.so" if library_name else "target/deploy/program.so"

    if image and docker_result.get("available"):
        image_result = _verify_from_image(program_id, image, executable, binary,
                                          env, docker_result, solana_config)
        if image_result.get("reason") == "verified":
            if isinstance(onchain_hash, str) and _sha256(onchain_hash):
                if image_result["source_bytecode_hash"].lower() == onchain_hash.lower():
                    image_result["bytecode_hash"] = onchain_hash
                    return image_result
                image_result.update(status="incompatible", compatible=False,
                                    reason="hash_mismatch", bytecode_hash=onchain_hash)
                return image_result
            image_result.update(status="unavailable", compatible=None,
                                reason="deployed_elf_hash_missing")
        elif image_result.get("reason") != "image_unavailable":
            return image_result

    diagnostics = {**docker_result, "solana_config": solana_config}
    # ``verify-from-repo`` is a Docker-backed operation.  A binary may exist
    # in PATH on Fly while the Docker daemon does not, but invoking it there
    # only produces a misleading working-directory/base-image failure.  Use
    # the deterministic local SBF build in that environment, even when an
    # explicit verifier path was configured.  The only exception is an
    # explicit operator disable, which must remain fail-closed.
    if (not docker_result["available"] and
            docker_result.get("reason") != "verifier_disabled"):
        local = _local_reproducible_build(program_id, str(repo_url), deployment, env, diagnostics)
        local.setdefault("solana_config", solana_config)
        if image:
            local["image"] = image
            local["image_reason"] = "image_unavailable"
        return local
    if not binary:
        return {"status": "unavailable", "compatible": None,
                "verifier": "solana-verify", "reason": "verifier_unavailable",
                "docker": docker_result, "solana_config": solana_config}
    command = [str(binary), "verify-from-repo", str(repo_url), "--program-id", str(program_id)]
    if library_name:
        # A workspace may contain several Solana programs.  Never select one
        # heuristically: an operator-supplied library name is the only safe
        # way to bind the reproducible build to the requested program.
        command.extend(["--library-name", library_name])
    base_image = (env.get("SOLANA_VERIFY_BASE_IMAGE") or
                  (deployment or {}).get("solana_verify_base_image") or
                  (deployment or {}).get("base_image") or "").strip()
    if base_image:
        command.extend(["--base-image", base_image])
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=int(env.get("SOLANA_VERIFY_TIMEOUT", "900")),
                                   check=False)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        reason = "verifier_unavailable" if isinstance(exc, FileNotFoundError) else "build_failed"
        return {"status": "failed", "compatible": None, "verifier": "solana-verify",
                "reason": reason, "error": type(exc).__name__, "command": command,
                "docker": docker_result, "solana_config": solana_config}
    output = _verification_output(completed)
    built_hash = _extract_solana_verify_hash(output)
    if completed.returncode != 0:
        reason = "base_image_missing" if "failed to determine solana version" in output.lower() else "build_failed"
        return {"status": "failed", "compatible": None, "verifier": "solana-verify",
                "reason": reason, "returncode": completed.returncode,
                "output_tail": output[-1000:], "command": command,
                "docker": docker_result, "solana_config": solana_config}
    if not built_hash:
        return {"status": "failed", "compatible": None, "verifier": "solana-verify",
                "reason": "build_hash_missing", "returncode": completed.returncode,
                "output_tail": output[-1000:], "command": command,
                "docker": docker_result, "solana_config": solana_config}
    if not isinstance(onchain_hash, str) or not _sha256(onchain_hash):
        return {"status": "unavailable", "compatible": None, "verifier": "solana-verify",
                "reason": "deployed_elf_hash_missing", "source_bytecode_hash": built_hash,
                "command": command, "docker": docker_result, "solana_config": solana_config}
    if built_hash.lower() != onchain_hash.lower():
        return {"status": "incompatible", "compatible": False, "verifier": "solana-verify",
                "reason": "hash_mismatch", "source_bytecode_hash": built_hash,
                "bytecode_hash": onchain_hash, "returncode": completed.returncode,
                "command": command, "docker": docker_result, "solana_config": solana_config}
    return {"status": "ok", "compatible": True, "verifier": "solana-verify",
            "source_bytecode_hash": built_hash, "bytecode_hash": onchain_hash,
            "returncode": completed.returncode, "command": command,
            "reason": "verified", "docker": docker_result,
            "solana_config": solana_config}
