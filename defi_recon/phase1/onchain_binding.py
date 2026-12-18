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
import subprocess
import tempfile
from typing import Any


PROGRAM_TAG = 2
PROGRAM_DATA_TAG = 3
PROGRAM_DATA_HEADER = 45  # tag(4) + deployment slot(8) + Option<Pubkey>(33)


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
        if drift_result.get("compatible") is True and bytecode_hash and not any(
                reason.endswith("mismatch") for reason in reasons):
            status = "verified"
            reasons = [reason for reason in reasons if reason != "reproducible_build_hash_missing"]
        elif drift_result.get("status") in {"incompatible", "failed"}:
            status = "incompatible"
            reasons.append("external_drift_verifier_rejected")
    return {"status": status, "program_id": program_id, "idl_hash": idl_hash,
            "bytecode_hash": bytecode_hash, "fork_slot": (deployment or {}).get("fork_slot"),
            "observed_slot": (deployment or {}).get("observed_slot"),
            "deployed_slot": (deployment or {}).get("deployed_slot"),
            "reasons": list(dict.fromkeys(reasons)), "verifier": drift_result or "rpc_programdata"}


def run_idl_drift_verifier(program_id: str, idl: dict[str, Any] | None,
                           deployment: dict[str, Any] | None,
                           env: dict[str, str]) -> dict[str, Any]:
    """Run an explicitly configured local idl-drift/idl-verify tool.

    No tool is guessed or downloaded.  The verifier must emit JSON containing
    ``compatible: true`` to affect the binding; all other outcomes are
    preserved as unverified evidence.
    """
    binary = env.get("IDL_VERIFY_BIN") or env.get("IDL_DRIFT_BIN")
    if not binary:
        return {"status": "unavailable", "reason": "drift_verifier_not_configured"}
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
