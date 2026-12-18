"""Fail-closed Kamino state resolution and local-fork execution.

This module deliberately separates protocol state discovery from exploit research.
The resolver may derive/read state, but it never chooses a sequence.  The executor
accepts a researched sequence and only operates through an explicitly local RPC.
External Solana SDKs are optional; callers can inject the account decoder and
transaction adapter used by their deployment.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse


KAMINO_PROGRAM_ID = "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"
TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"


def _default_keypair() -> Any:
    """Use the Solana SDK when installed; absence is deliberately fail-closed."""
    try:
        from solders.keypair import Keypair
        return Keypair()
    except (ImportError, RuntimeError):
        return None


def _rpc(url: str, method: str, params: list[Any], timeout: float = 5.0) -> Any:
    request = urllib.request.Request(url, data=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode())
        return result.get("result") if isinstance(result, dict) and "error" not in result else None
    except (OSError, ValueError, urllib.error.URLError):
        return None


def _b58decode(value: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        if char not in alphabet:
            raise ValueError("invalid base58")
        number = number * 58 + alphabet.index(char)
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * (len(value) - len(value.lstrip("1"))) + raw


def _b58encode(raw: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    prefix = len(raw) - len(raw.lstrip(b"\0"))
    number = int.from_bytes(raw, "big")
    out = ""
    while number:
        number, remainder = divmod(number, 58)
        out = alphabet[remainder] + out
    return "1" * prefix + (out or ("1" if not prefix else ""))


def _is_ed25519_point(raw: bytes) -> bool:
    """Small pure-Python compressed Edwards point check for PDA derivation."""
    if len(raw) != 32:
        return False
    p = 2**255 - 19
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= p:
        return False
    d = (-121665 * pow(121666, p - 2, p)) % p
    xx = ((y * y - 1) * pow(d * y * y + 1, p - 2, p)) % p
    x = pow(xx, (p + 3) // 8, p)
    if (x * x - xx) % p:
        x = (x * pow(2, (p - 1) // 4, p)) % p
    return (x * x - xx) % p == 0


def _find_program_address(seeds: list[bytes], program_id: str) -> str:
    program = _b58decode(program_id)
    if len(program) != 32 or any(len(seed) > 32 for seed in seeds):
        raise ValueError("invalid PDA inputs")
    for bump in range(255, -1, -1):
        digest = hashlib.sha256(b"".join(seeds) + bytes([bump]) + program + b"ProgramDerivedAddress").digest()
        if not _is_ed25519_point(digest):
            return _b58encode(digest)
    raise ValueError("no PDA bump")


def get_associated_token_address(owner: str, mint: str) -> str:
    return _find_program_address([_b58decode(owner), _b58decode(TOKEN_PROGRAM_ID), _b58decode(mint)],
                                 ASSOCIATED_TOKEN_PROGRAM_ID)


@dataclass
class KaminoResolution:
    status: str = "candidate"
    fallback_used: str = "C"
    verification_level: str = "synthetic_simulation"
    reason: str = "real_protocol_sequence_required"
    state: dict[str, Any] = field(default_factory=dict)
    accounts: dict[str, dict[str, Any]] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)

    @property
    def resolved(self) -> bool:
        return self.status == "resolved"


class KaminoStateResolver:
    """Resolve only on-chain state; no exploit sequence is inferred."""

    def __init__(self, rpc_url: str, *, program_id: str = KAMINO_PROGRAM_ID,
                 rpc_call: Callable[..., Any] | None = None,
                 decoder: Callable[[str, bytes, dict[str, Any]], dict[str, Any]] | None = None):
        self.rpc_url = rpc_url
        self.program_id = program_id
        self.rpc_call = rpc_call or (lambda method, params: _rpc(rpc_url, method, params))
        self.decoder = decoder

    def _account(self, address: str, kind: str, layout: dict[str, Any], expected_owner: str | None = None) -> tuple[dict[str, Any] | None, str | None]:
        info = self.rpc_call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
        value = info.get("value") if isinstance(info, dict) else None
        if not isinstance(value, dict):
            return None, "missing"
        if value.get("owner") != (expected_owner or self.program_id) and (kind in {"market", "reserve", "obligation", "oracle"} or expected_owner):
            return None, "owner_mismatch"
        encoded = value.get("data")
        if not isinstance(encoded, list) or not encoded or not isinstance(encoded[0], str):
            return None, "undecodable"
        try:
            raw = base64.b64decode(encoded[0], validate=True)
        except (ValueError, TypeError):
            return None, "undecodable"
        try:
            decoded = self.decoder(kind, raw, layout) if self.decoder else {"data_sha256": hashlib.sha256(raw).hexdigest()}
        except Exception:
            return None, "undecodable"
        if not isinstance(decoded, dict):
            return None, "undecodable"
        return {"address": address, "owner": value.get("owner"), "decoded": decoded}, None

    def resolve(self, spec: dict[str, Any]) -> KaminoResolution:
        catalog = spec.get("catalog") if isinstance(spec.get("catalog"), dict) else {}
        market = spec.get("lending_market") or catalog.get("lending_market")
        reserve = spec.get("reserve") or catalog.get("reserve")
        oracle = spec.get("oracle") or catalog.get("oracle")
        obligation = spec.get("obligation")
        owner = spec.get("owner")
        if not all(isinstance(x, str) and x for x in (market, reserve, owner)):
            return KaminoResolution(missing=["lending_market", "reserve", "owner"])
        layouts = spec.get("layouts") if isinstance(spec.get("layouts"), dict) else {}
        found: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        oracle_owner = spec.get("oracle_owner") if isinstance(spec.get("oracle_owner"), str) else None
        for kind, address in (("market", market), ("reserve", reserve), ("oracle", oracle)):
            if not address and kind == "oracle":
                continue
            if not address:
                missing.append(kind)
                continue
            item, error = self._account(address, kind, layouts.get(kind, {}), oracle_owner if kind == "oracle" else None)
            if item is None:
                missing.append(f"{kind}:{error}")
            else:
                found[kind] = item
        reserve_decoded = found.get("reserve", {}).get("decoded", {})
        oracle = oracle or reserve_decoded.get("oracle") or reserve_decoded.get("oracle_config")
        if "oracle" not in found and isinstance(oracle, str):
            item, error = self._account(oracle, "oracle", layouts.get("oracle", {}), oracle_owner)
            if item is None:
                missing.append(f"oracle:{error}")
            else:
                found["oracle"] = item
        if not obligation:
            try:
                obligation = _find_program_address([b"obligation", _b58decode(market), _b58decode(owner)], self.program_id)
            except (ValueError, TypeError):
                missing.append("obligation:derivation")
        if obligation:
            item, error = self._account(obligation, "obligation", layouts.get("obligation", {}))
            if item is None:
                missing.append(f"obligation:{error}")
            else:
                found["obligation"] = item
        mint = spec.get("collateral_mint") or reserve_decoded.get("collateral_mint")
        if not isinstance(mint, str):
            missing.append("collateral_mint")
        else:
            try:
                ata = get_associated_token_address(owner, mint)
                ata_item, error = self._account(ata, "ata", {}, TOKEN_PROGRAM_ID)
                if ata_item is None:
                    missing.append(f"ata:{error}")
                else:
                    found["collateral_ata"] = ata_item
            except (ValueError, TypeError):
                missing.append("collateral_ata:derivation")
        if missing:
            return KaminoResolution(accounts=found, missing=missing)
        return KaminoResolution(status="resolved", fallback_used=None, verification_level="state_resolved",
                                 reason=None, state={"market": market, "reserve": reserve,
                                                     "oracle": oracle, "obligation": obligation,
                                                     "collateral_mint": mint}, accounts=found)


@dataclass
class KaminoExecution:
    status: str = "candidate"
    fallback_used: str = "C"
    verification_level: str = "synthetic_simulation"
    error: str = "real_protocol_sequence_required"
    observed_state: dict[str, Any] = field(default_factory=dict)
    simulation_evidence: list[dict[str, Any]] = field(default_factory=list)
    independent_validation: dict[str, Any] = field(default_factory=dict)
    economic_assessment: dict[str, Any] = field(default_factory=dict)
    artificial_conditions: bool = True


class KaminoForkExecutor:
    """Run an operator-researched sequence against a local validator only."""

    def __init__(self, rpc_url: str, *, rpc_call: Callable[..., Any] | None = None,
                 keypair_factory: Callable[[], Any] | None = None,
                 instruction_builder: Callable[..., list[Any]] | None = None,
                 signer: Callable[..., Any] | None = None,
                 airdrop: Callable[..., Any] | None = None,
                 liquidity_provider: Callable[..., bool] | None = None,
                 sender: Callable[..., Any] | None = None,
                 independent_validator: Callable[..., dict[str, Any]] | None = None,
                 economic_calculator: Callable[..., dict[str, Any]] | None = None):
        self.rpc_url = rpc_url
        self.rpc_call = rpc_call or (lambda method, params: _rpc(rpc_url, method, params))
        self.keypair_factory = keypair_factory or _default_keypair
        self.instruction_builder, self.signer = instruction_builder, signer
        self.airdrop, self.liquidity_provider, self.sender = airdrop, liquidity_provider, sender
        self.independent_validator, self.economic_calculator = independent_validator, economic_calculator

    def _snapshot(self, addresses: list[str]) -> dict[str, Any]:
        slot = self.rpc_call("getSlot", [{"commitment": "confirmed"}])
        if not isinstance(slot, int) or not addresses:
            return {}
        accounts: dict[str, Any] = {}
        for address in addresses:
            info = self.rpc_call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
            value = info.get("value") if isinstance(info, dict) else None
            if not isinstance(value, dict):
                return {}
            accounts[address] = {"owner": value.get("owner"), "executable": bool(value.get("executable")),
                                 "data": value.get("data")}
        return {"slot": slot, "accounts": accounts, "provenance": {"source": "executor_fork_rpc"}}

    def execute(self, case: dict[str, Any], resolution: KaminoResolution) -> KaminoExecution:
        if not resolution.resolved or not self.rpc_url or (urlparse(self.rpc_url).hostname or "").lower() not in {"localhost", "127.0.0.1", "::1"}:
            return KaminoExecution(error="state_resolution_required")
        if not (self.keypair_factory and self.instruction_builder and self.signer and self.sender):
            return KaminoExecution(error="idl_accounts_or_keypair_missing")
        try:
            keypair = self.keypair_factory()
            if keypair is None or not self.airdrop or not self.airdrop(keypair, self.rpc_url):
                return KaminoExecution(error="local_airdrop_failed")
            if not self.liquidity_provider or not self.liquidity_provider(keypair, self.rpc_url, case.get("liquidity", {})):
                return KaminoExecution(error="legitimate_local_liquidity_missing")
            addresses = [item.get("address") for item in resolution.accounts.values()
                         if isinstance(item, dict) and isinstance(item.get("address"), str)]
            before = self._snapshot(list(dict.fromkeys(addresses)))
            if not before:
                return KaminoExecution(error="observed_state_missing")
            instructions = self.instruction_builder(case=case, state=resolution.state, keypair=keypair)
            if not isinstance(instructions, list) or not instructions:
                return KaminoExecution(error="idl_or_sequence_missing")
            signed = self.signer(instructions, keypair)
            sent = self.sender(signed, self.rpc_url)
            if sent is False or sent is None:
                return KaminoExecution(error="local_transaction_failed")
            after = self._snapshot(list(dict.fromkeys(addresses)))
            if not after:
                return KaminoExecution(error="observed_state_missing")
            evidence = [{"before": before, "after": after, "criterion": "executor_fork_rpc"}]
            independent = (self.independent_validator(before, after, resolution.state)
                           if self.independent_validator else {})
            economic = (self.economic_calculator(before, after, resolution.state)
                        if self.economic_calculator else {})
            if not isinstance(independent, dict) or independent.get("passed") is not True:
                return KaminoExecution(error="independent_validation_missing", observed_state=after,
                                       simulation_evidence=evidence, independent_validation=independent or {})
            if not isinstance(economic, dict) or not isinstance(economic.get("net_usd"), (int, float)) or economic["net_usd"] <= 0:
                return KaminoExecution(error="economic_assessment_non_positive", observed_state=after,
                                       simulation_evidence=evidence, independent_validation=independent,
                                       economic_assessment=economic or {})
            return KaminoExecution(status="verified", fallback_used="B", verification_level="real_verification",
                                   error=None, observed_state=after, simulation_evidence=evidence,
                                   independent_validation=independent, economic_assessment=economic,
                                   artificial_conditions=False)
        except Exception:
            return KaminoExecution(error="local_sequence_failed")
