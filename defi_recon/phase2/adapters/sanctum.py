"""Strict Sanctum IDL adapter for local-fork preparation.

This module is deliberately limited to facts present in the supplied Anchor
IDL and in RPC responses.  It does not guess Sanctum pool names, PDA seeds,
token accounts, liquidity, or an attack sequence.  A caller must provide
concrete account addresses and the account owner must be confirmed by RPC
before an instruction can be materialised.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable

from ..autonomous_sequence import register_adapter
from ..hylo import (_anchor_discriminator, _b58decode, _b58encode,
                    _find_program_address, _instruction_discriminator,
                    _encode_anchor_value)


SANCTUM_PROGRAM_ID = "5ocnV1qiCgaQR8Jb8xWnVbApfaygJ8tNoZfgPwsgx9kx"


def _idl_type_size(type_spec: Any) -> int | None:
    widths = {"bool": 1, "u8": 1, "i8": 1, "u16": 2, "i16": 2,
              "u32": 4, "i32": 4, "u64": 8, "i64": 8, "u128": 16,
              "i128": 16, "publicKey": 32, "pubkey": 32}
    if type_spec in widths:
        return widths[type_spec]
    if isinstance(type_spec, dict) and isinstance(type_spec.get("array"), list):
        item, count = type_spec["array"]
        item_size = _idl_type_size(item)
        return item_size * count if item_size is not None and isinstance(count, int) else None
    return None


def _read_idl_value(type_spec: Any, raw: bytes, offset: int) -> tuple[Any, int]:
    size = _idl_type_size(type_spec)
    if size is None or offset + size > len(raw):
        raise ValueError("decoder_missing_or_truncated_type")
    if type_spec in {"publicKey", "pubkey"}:
        return _b58encode(raw[offset:offset + 32]), offset + 32
    if isinstance(type_spec, dict) and isinstance(type_spec.get("array"), list):
        item_type, count = type_spec["array"]
        values = []
        for _ in range(count):
            value, offset = _read_idl_value(item_type, raw, offset)
            values.append(value)
        return values, offset
    if type_spec == "bool":
        value = raw[offset]
    else:
        signed = isinstance(type_spec, str) and type_spec.startswith("i")
        value = int.from_bytes(raw[offset:offset + size], "little", signed=signed)
    return value, offset + size


def _account_definitions(idl: dict[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for item in idl.get("accounts", []) if isinstance(idl.get("accounts"), list) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            result[item["name"]] = item
    return result


class SanctumAccountDecoder:
    """Decode only account layouts explicitly present in the Sanctum IDL."""

    def __init__(self, idl: dict[str, Any], *, program_id: str = SANCTUM_PROGRAM_ID):
        self.idl = idl if isinstance(idl, dict) else {}
        self.program_id = program_id
        self.definitions = _account_definitions(self.idl)

    def decode(self, account_name: str, raw: bytes, *, owner: str | None = None,
               expected_owner: str | None = None) -> dict[str, Any]:
        definition = self.definitions.get(account_name)
        if not definition:
            raise ValueError("decoder_missing")
        if expected_owner is not None and owner != expected_owner:
            raise ValueError("account_owner_mismatch")
        if len(raw) < 8 or raw[:8] != _anchor_discriminator(account_name):
            raise ValueError("account_discriminator_mismatch")
        fields = definition.get("type", {}).get("fields") if isinstance(definition.get("type"), dict) else None
        if not isinstance(fields, list):
            raise ValueError("decoder_missing")
        offset = 8
        decoded: dict[str, Any] = {}
        layout: list[dict[str, Any]] = []
        try:
            for field_def in fields:
                if not isinstance(field_def, dict) or not isinstance(field_def.get("name"), str):
                    raise ValueError("decoder_missing")
                type_spec = field_def.get("type")
                value, offset = _read_idl_value(type_spec, raw, offset)
                decoded[field_def["name"]] = value
                layout.append({"name": field_def["name"], "type": type_spec})
        except (TypeError, ValueError) as exc:
            if str(exc) == "decoder_missing":
                raise
            raise ValueError("decoder_missing_or_truncated_account") from exc
        return {"account_type": account_name, "decoded": decoded,
                "layout": layout, "bytes_consumed": offset, "owner": owner}

    def decode_by_discriminator(self, raw: bytes, *, owner: str | None = None) -> dict[str, Any]:
        for name in self.definitions:
            if len(raw) >= 8 and raw[:8] == _anchor_discriminator(name):
                return self.decode(name, raw, owner=owner, expected_owner=self.program_id)
        raise ValueError("account_discriminator_unknown")


def resolve_idl_pda(account: dict[str, Any], program_id: str, args: dict[str, Any]) -> dict[str, Any]:
    """Derive a PDA only when the IDL explicitly supplies supported seeds."""
    pda = account.get("pda") if isinstance(account, dict) else None
    seeds = pda.get("seeds") if isinstance(pda, dict) else None
    if not isinstance(seeds, list):
        return {"status": "blocked", "address": None, "reason": "pda_seeds_missing"}
    encoded: list[bytes] = []
    for seed in seeds:
        if not isinstance(seed, dict):
            return {"status": "blocked", "address": None, "reason": "pda_seed_invalid"}
        kind = seed.get("kind")
        if kind == "const" and isinstance(seed.get("value"), list) and all(
                isinstance(v, int) and 0 <= v <= 255 for v in seed["value"]):
            encoded.append(bytes(seed["value"]))
        elif kind == "arg" and isinstance(args.get(seed.get("path")), str):
            try:
                value = _b58decode(args[seed["path"]])
            except ValueError:
                return {"status": "blocked", "address": None, "reason": "pda_arg_invalid"}
            if len(value) != 32:
                return {"status": "blocked", "address": None, "reason": "pda_arg_invalid"}
            encoded.append(value)
        else:
            return {"status": "blocked", "address": None, "reason": "pda_seed_unsupported"}
    try:
        address = _find_program_address(encoded, program_id)
    except (TypeError, ValueError):
        return {"status": "blocked", "address": None, "reason": "pda_derivation_failed"}
    return {"status": "derived", "address": address, "reason": None}


@dataclass
class SanctumResolution:
    status: str = "candidate"
    accounts: dict[str, dict[str, Any]] = field(default_factory=dict)
    discovered: dict[str, list[str]] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    blocking: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "accounts": self.accounts,
                "discovered": self.discovered, "missing": self.missing,
                "blocking": self.blocking}


class SanctumStateResolver:
    """Resolve explicit addresses or discover decodable program accounts."""

    def __init__(self, idl: dict[str, Any], *, program_id: str = SANCTUM_PROGRAM_ID,
                 rpc_call: Callable[..., Any] | None = None):
        self.program_id = program_id
        self.rpc_call = rpc_call
        self.decoder = SanctumAccountDecoder(idl, program_id=program_id)

    def _info(self, address: str) -> dict[str, Any] | None:
        if not callable(self.rpc_call):
            return None
        result = self.rpc_call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
        return result if isinstance(result, dict) else None

    def _discover(self, result: SanctumResolution) -> None:
        """Discover only program-owned accounts matching an IDL discriminator."""
        if not callable(self.rpc_call):
            result.blocking.append("fork_rpc_missing")
            return
        rows = self.rpc_call("getProgramAccounts", [self.program_id, {"encoding": "base64", "commitment": "confirmed"}])
        if not isinstance(rows, list):
            result.blocking.append("account_discovery_unavailable")
            return
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("pubkey"), str):
                continue
            info = row.get("account") if isinstance(row.get("account"), dict) else {}
            owner = info.get("owner")
            if owner != self.program_id:
                continue
            raw = _decode_base64_account(info)
            if raw is None:
                continue
            try:
                decoded = self.decoder.decode_by_discriminator(raw, owner=owner)
            except ValueError:
                continue
            kind = decoded["account_type"]
            result.discovered.setdefault(kind, []).append(row["pubkey"])
            # Discovery is evidence, not an implicit role binding.  Do not
            # silently choose the first pool or controller for execution.
        if not result.discovered:
            result.blocking.append("account_unresolved")

    def resolve(self, bindings: dict[str, Any] | None = None,
                *, required: list[str] | None = None) -> SanctumResolution:
        result = SanctumResolution()
        if not callable(self.rpc_call):
            result.blocking.append("fork_rpc_missing")
            return result
        bindings = bindings if isinstance(bindings, dict) else {}
        if not bindings:
            self._discover(result)
        for role, value in bindings.items():
            address = value.get("address") if isinstance(value, dict) else value
            account_type = value.get("account_type") if isinstance(value, dict) else None
            if not isinstance(address, str):
                result.missing.append(str(role))
                result.blocking.append("account_unresolved")
                continue
            info = self._info(address)
            if not info:
                result.missing.append(str(role)); result.blocking.append("account_unresolved"); continue
            owner = info.get("owner")
            if not isinstance(owner, str) or owner != self.program_id:
                result.missing.append(str(role)); result.blocking.append("account_owner_mismatch"); continue
            raw = _decode_base64_account(info)
            if raw is None:
                result.missing.append(str(role)); result.blocking.append("decoder_missing"); continue
            try:
                decoded = self.decoder.decode(account_type, raw, owner=owner) if account_type else self.decoder.decode_by_discriminator(raw, owner=owner)
            except ValueError as exc:
                result.missing.append(str(role)); result.blocking.append(str(exc)); continue
            result.accounts[str(role)] = {"address": address, "owner": owner, "decoded": decoded}
        for role in required or []:
            if role not in result.accounts:
                result.missing.append(role)
                if "account_unresolved" not in result.blocking:
                    result.blocking.append("account_unresolved")
        if not bindings and result.discovered and not result.accounts:
            result.blocking.append("account_role_unselected")
        result.status = "ready" if not result.missing and result.accounts else "candidate"
        return result


def _decode_base64_account(info: dict[str, Any]) -> bytes | None:
    data = info.get("data")
    if not isinstance(data, list) or not data or not isinstance(data[0], str):
        return None
    try:
        return base64.b64decode(data[0], validate=True)
    except (ValueError, TypeError):
        return None


def build_sanctum_anchor_instructions(idl: dict[str, Any], sequence: list[dict[str, Any]],
                                      account_bindings: dict[str, str], *,
                                      program_id: str = SANCTUM_PROGRAM_ID) -> list[dict[str, Any]]:
    """Materialise only exact IDL instructions with concrete validated inputs.

    This function does not validate account existence; callers must pass the
    bindings returned by :class:`SanctumStateResolver` and perform that check
    before signing.
    """
    definitions = {item.get("name"): item for item in idl.get("instructions", [])
                   if isinstance(item, dict) and isinstance(item.get("name"), str)}
    output: list[dict[str, Any]] = []
    for step in sequence:
        if not isinstance(step, dict) or not isinstance(step.get("instruction"), str):
            raise ValueError("instruction_invalid")
        name = step["instruction"]
        definition = definitions.get(name)
        if not definition:
            raise ValueError("instruction_not_in_idl")
        args = step.get("args") if isinstance(step.get("args"), dict) else {}
        expected_args = definition.get("args", []) if isinstance(definition.get("args"), list) else []
        if set(args) != {a.get("name") for a in expected_args if isinstance(a, dict)}:
            raise ValueError("typed_args_mismatch")
        data = _instruction_discriminator(name)
        try:
            for arg in expected_args:
                data += _encode_anchor_value(arg.get("type"), args[arg["name"]])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("typed_args_invalid") from exc
        accounts: list[dict[str, Any]] = []
        for account in _flatten_accounts(definition.get("accounts")):
            role = account.get("name")
            address = account.get("address") or (account_bindings.get(role) if isinstance(role, str) else None)
            if not isinstance(address, str):
                raise ValueError("account_unresolved")
            try:
                if len(_b58decode(address)) != 32:
                    raise ValueError
            except (TypeError, ValueError):
                raise ValueError("account_invalid")
            accounts.append({"name": role, "address": address,
                             "isSigner": bool(account.get("isSigner")),
                             "isMut": bool(account.get("isMut"))})
        output.append({"program_id": program_id, "instruction": name,
                       "data": data, "accounts": accounts})
    return output


def _flatten_accounts(value: Any) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        result.append(item)
        result.extend(_flatten_accounts(item.get("accounts")))
    return result


def _sanctum_adapter(*, case: dict[str, Any], plan: dict[str, Any], **context: Any) -> dict[str, Any]:
    """Prepare and, only with an injected local executor, run Sanctum steps."""
    idl = case.get("idl") if isinstance(case.get("idl"), dict) else {}
    resolver = SanctumStateResolver(idl, program_id=case.get("program_id", SANCTUM_PROGRAM_ID),
                                    rpc_call=context.get("rpc_call"))
    resolved = resolver.resolve(case.get("account_bindings"), required=case.get("required_accounts"))
    if resolved.status != "ready":
        return {"status": "blocked", "reason": "sanctum_state_unresolved", "resolution": resolved.to_dict()}
    sequence = case.get("operator_sequence")
    if not isinstance(sequence, list) or not sequence:
        return {"status": "blocked", "reason": "operator_sequence_required",
                "resolution": resolved.to_dict()}
    bindings = {role: item.get("address") for role, item in resolved.accounts.items()
                if isinstance(item, dict) and isinstance(item.get("address"), str)}
    try:
        instructions = build_sanctum_anchor_instructions(idl, sequence, bindings,
                                                         program_id=resolver.program_id)
    except ValueError as exc:
        return {"status": "blocked", "reason": str(exc), "resolution": resolved.to_dict()}
    executor = context.get("local_executor")
    if not callable(executor):
        return {"status": "blocked", "reason": "local_executor_missing",
                "resolution": resolved.to_dict(), "instructions": instructions}
    execution = executor(instructions=instructions, rpc_url=context.get("rpc_url"),
                         fork_accounts=context.get("fork_accounts") or [])
    if not isinstance(execution, dict):
        return {"status": "blocked", "reason": "local_executor_invalid_result",
                "resolution": resolved.to_dict(), "instructions": instructions}
    return {**execution, "resolution": resolved.to_dict(),
            "instructions": instructions, "execution_target": "localhost"}


register_adapter("sanctum", _sanctum_adapter)

__all__ = ["SANCTUM_PROGRAM_ID", "SanctumAccountDecoder", "SanctumStateResolver",
           "SanctumResolution", "resolve_idl_pda", "build_sanctum_anchor_instructions"]
