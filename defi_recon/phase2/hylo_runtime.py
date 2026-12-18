"""Runtime wiring for the Hylo local-fork adapter.

This module intentionally does not guess protocol layouts or liquidity.  It
only turns explicitly supplied IDL/layouts and local operator commands into
callbacks consumed by :class:`HyloForkExecutor`.  Mainnet RPCs may be used as
the read-only clone source by the validator, never as an execution endpoint.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from typing import Any, Callable
from urllib.parse import urlparse


def _local(url: str) -> bool:
    try:
        return (urlparse(str(url)).hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
    except ValueError:
        return False


def _read_primitive(type_name: str, raw: bytes, offset: int) -> tuple[Any, int]:
    widths = {"u8": (1, False), "u16": (2, False), "u32": (4, False),
              "u64": (8, False), "u128": (16, False), "i8": (1, True),
              "i16": (2, True), "i32": (4, True), "i64": (8, True),
              "i128": (16, True), "bool": (1, False)}
    if type_name in widths:
        width, signed = widths[type_name]
        if offset + width > len(raw):
            raise ValueError("account_data_truncated")
        value = int.from_bytes(raw[offset:offset + width], "little", signed=signed)
        if type_name == "bool" and value not in (0, 1):
            raise ValueError("account_bool_invalid")
        return (bool(value) if type_name == "bool" else value), offset + width
    if type_name == "pubkey":
        if offset + 32 > len(raw):
            raise ValueError("account_data_truncated")
        # Keep decoder output unambiguous and independent of a Solana SDK.
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        number = int.from_bytes(raw[offset:offset + 32], "big")
        out = ""
        while number:
            number, rem = divmod(number, 58)
            out = alphabet[rem] + out
        prefix = "1" * (32 - len(raw[offset:offset + 32].lstrip(b"\0")))
        return prefix + (out or ("1" if prefix else "")), offset + 32
    raise ValueError("account_type_unsupported")


def _decode_fields(raw: bytes, fields: list[dict[str, Any]], offset: int = 8) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    for field in fields:
        name = field.get("name")
        type_spec = field.get("type")
        if not isinstance(name, str) or not isinstance(type_spec, str):
            raise ValueError("account_layout_invalid")
        value, offset = _read_primitive(type_spec, raw, offset)
        result[name] = value
    return result, offset


def make_idl_decoder(idl: dict[str, Any]) -> Callable[[str, bytes, dict[str, Any]], dict[str, Any]] | None:
    """Build a conservative Anchor account decoder from explicit struct fields."""
    type_fields: dict[str, list[dict[str, Any]]] = {}
    for item in idl.get("types", []) if isinstance(idl, dict) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            spec = item.get("type")
            if isinstance(spec, dict) and isinstance(spec.get("fields"), list):
                type_fields[item["name"]] = spec["fields"]
    definitions: dict[str, list[dict[str, Any]]] = {}
    for item in idl.get("accounts", []) if isinstance(idl, dict) else []:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        type_spec = item.get("type")
        fields = type_spec.get("fields") if isinstance(type_spec, dict) else None
        if isinstance(type_spec, str):
            fields = type_fields.get(type_spec)
        if isinstance(fields, list) and all(isinstance(field, dict) for field in fields):
            definitions[item["name"]] = fields
            definitions[item["name"].lower()] = fields
    if not definitions:
        return None

    def decode(role: str, raw: bytes, layout: dict[str, Any]) -> dict[str, Any]:
        fields = layout.get("fields") if isinstance(layout, dict) else None
        if not isinstance(fields, list):
            fields = definitions.get(role) or definitions.get(str(role).lower()) or definitions.get(str(role).split(".")[-1].lower())
        if not isinstance(fields, list):
            raise ValueError("decoder_layout_missing")
        values, offset = _decode_fields(raw, fields)
        return {"role": role, "fields": values, "bytes_consumed": offset,
                "data_length": len(raw), "decoder": "anchor_idl_struct_v1"}
    return decode


def _local_command(env: dict[str, str], name: str, *, extra: list[str] | None = None) -> bool:
    command = str(env.get(name) or "").strip()
    if not command:
        return False
    args = shlex.split(command, posix=os.name != "nt") + list(extra or [])
    try:
        result = subprocess.run(args, check=False, timeout=120,
                                env={**os.environ, **{k: str(v) for k, v in env.items()
                                                       if k.startswith(("HYLO_", "FORK_"))}},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError, ValueError):
        return False


def attach_hylo_runtime(case: dict[str, Any], env: dict[str, str], rpc_url: str) -> dict[str, Any]:
    """Attach only explicitly supportable Hylo runtime resources to a case."""
    if str(case.get("protocol") or "").lower() != "hylo":
        return case
    if not _local(rpc_url):
        return {**case, "_hylo_runtime_error": "non_local_execution_endpoint"}
    result = dict(case)
    idl = result.get("idl") if isinstance(result.get("idl"), dict) else {}
    if not callable(result.get("hylo_decoder")):
        decoder = make_idl_decoder(idl)
        if decoder:
            result["hylo_decoder"] = decoder
    accounts = result.get("hylo_accounts") if isinstance(result.get("hylo_accounts"), dict) else {}
    accounts_json = env.get("HYLO_ACCOUNTS_JSON") or env.get("FORK_ACCOUNTS_JSON")
    if not accounts and accounts_json:
        try:
            parsed = json.loads(accounts_json)
            accounts = parsed if isinstance(parsed, dict) else {}
        except (TypeError, ValueError):
            accounts = {}
    if accounts:
        result["accounts"] = {**(result.get("accounts") or {}), **accounts}
        result["fork_accounts"] = list(dict.fromkeys(
            [*result.get("fork_accounts", []),
             *[item.get("address") for item in accounts.values()
               if isinstance(item, dict) and isinstance(item.get("address"), str)]]))
    # Legitimate liquidity and reset are operator-supplied local actions. The
    # runtime never fabricates token balances or uses a remote RPC mutation.
    if not callable(result.get("liquidity_provider")):
        liquidity_command = "HYLO_LIQUIDITY_COMMAND" if env.get("HYLO_LIQUIDITY_COMMAND") \
            else "FORK_LIQUIDITY_COMMAND"
        result["liquidity_provider"] = lambda keypair, url, liquidity: (
            _local(url) and _local_command(env, liquidity_command))
    if not callable(result.get("fork_reset")):
        reset_command = "HYLO_FORK_RESET_COMMAND" if env.get("HYLO_FORK_RESET_COMMAND") \
            else "FORK_RESET_COMMAND"
        result["fork_reset"] = lambda url, index, manifest: (
            _local(url) and _local_command(env, reset_command,
                                           extra=[str(index)]))
    return result


def runtime_preflight(case: dict[str, Any], env: dict[str, str], rpc_url: str) -> list[str]:
    """Return missing prerequisites without pretending they are available."""
    missing: list[str] = []
    if not _local(rpc_url):
        missing.append("local_rpc_required")
    if not isinstance(case.get("idl"), dict) or not case["idl"].get("accounts"):
        missing.append("hylo_idl_account_layout_missing")
    binding = case.get("idl_compatibility")
    if not isinstance(binding, dict) or binding.get("status") not in {"compatible", "verified"}:
        missing.append("idl_bytecode_compatibility_unverified")
    has_env_accounts = False
    accounts_json = env.get("HYLO_ACCOUNTS_JSON") or env.get("FORK_ACCOUNTS_JSON")
    if accounts_json:
        try:
            has_env_accounts = isinstance(json.loads(accounts_json), dict)
        except (TypeError, ValueError):
            has_env_accounts = False
    can_discover_from_idl = (isinstance(case.get("idl"), dict) and
                             bool(case["idl"].get("accounts")) and _local(rpc_url))
    if not case.get("hylo_accounts") and not case.get("accounts") and not has_env_accounts \
            and not can_discover_from_idl:
        missing.append("hylo_accounts_missing")
    if not (env.get("HYLO_LIQUIDITY_COMMAND") or env.get("FORK_LIQUIDITY_COMMAND")) \
            and not callable(case.get("liquidity_provider")):
        missing.append("legitimate_liquidity_provider_missing")
    if not (env.get("HYLO_FORK_RESET_COMMAND") or env.get("FORK_RESET_COMMAND")) \
            and not callable(case.get("fork_reset")):
        missing.append("fork_reset_command_missing")
    return missing
