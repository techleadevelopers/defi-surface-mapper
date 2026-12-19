"""Fail-closed Hylo state resolver and local-fork executor.

The resolver discovers candidate accounts from Anchor discriminators and
derives only PDAs whose seeds are supplied by the IDL/spec.  It never guesses
which pool, oracle, mint, or account should be attacked.  The executor accepts
an explicit P3 sequence and injected local-fork primitives; without those
inputs it returns C.
"""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from .kamino import (ASSOCIATED_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID,
                     _b58decode, _b58encode, _find_program_address,
                     get_associated_token_address)
from .autonomous_sequence import register_adapter
from .p3_generator import (generate_executable_p3, generate_executable_p3_batch,
                            parse_executable_p3, _concrete_pubkey)


HYLO_PROGRAM_ID = "HYEXCHtHkBagdStcJCp3xbbb9B7sdMdWXFNj6mdsG4hn"
UPGRADEABLE_LOADER_PROGRAM_ID = "BPFLoaderUpgradeab1e11111111111111111111111"


def _rpc(url: str, method: str, params: list[Any], timeout: float = 5.0) -> Any:
    if not url:
        return None
    request = urllib.request.Request(url, data=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode())
        return payload.get("result") if isinstance(payload, dict) and "error" not in payload else None
    except (OSError, ValueError, urllib.error.URLError):
        return None


def _anchor_discriminator(name: str) -> bytes:
    return hashlib.sha256(f"account:{name}".encode()).digest()[:8]


def _instruction_discriminator(name: str) -> bytes:
    return hashlib.sha256(f"global:{name}".encode()).digest()[:8]


def _decode_account_data(value: dict[str, Any]) -> bytes | None:
    data = value.get("data") if isinstance(value, dict) else None
    if not isinstance(data, list) or not data or not isinstance(data[0], str):
        return None
    try:
        return base64.b64decode(data[0], validate=True)
    except (ValueError, TypeError):
        return None


def _seed_bytes(seed: Any, args: dict[str, Any]) -> bytes:
    if not isinstance(seed, dict):
        raise ValueError("invalid_pda_seed")
    kind = seed.get("kind")
    if kind == "const":
        value = seed.get("value")
        if isinstance(value, list) and all(isinstance(item, int) and 0 <= item <= 255 for item in value):
            return bytes(value)
        raise ValueError("invalid_const_seed")
    if kind == "arg":
        value = args.get(seed.get("path"))
        if isinstance(value, str):
            raw = _b58decode(value)
            if len(raw) == 32:
                return raw
        raise ValueError("missing_arg_seed")
    raise ValueError("unsupported_pda_seed")


def derive_idl_pda(account: dict[str, Any], program_id: str, args: dict[str, Any]) -> str | None:
    pda = account.get("pda") if isinstance(account, dict) else None
    seeds = pda.get("seeds") if isinstance(pda, dict) else None
    if not isinstance(seeds, list):
        return None
    try:
        return _find_program_address([_seed_bytes(seed, args) for seed in seeds], program_id)
    except (ValueError, TypeError):
        return None


def _encode_anchor_value(type_spec: Any, value: Any) -> bytes:
    """Encode only unambiguous primitive Anchor IDL values; reject the rest."""
    if type_spec == "bool":
        if not isinstance(value, bool):
            raise ValueError("bool_arg_required")
        return b"\x01" if value else b"\x00"
    widths = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "u128": 16,
              "i8": 1, "i16": 2, "i32": 4, "i64": 8, "i128": 16}
    if type_spec in widths:
        if not isinstance(value, int) or value < 0 and str(type_spec).startswith("u"):
            raise ValueError("integer_arg_required")
        return int(value).to_bytes(widths[type_spec], "little", signed=str(type_spec).startswith("i"))
    if type_spec == "pubkey":
        raw = _b58decode(value) if isinstance(value, str) else bytes(value)
        if len(raw) != 32:
            raise ValueError("pubkey_arg_required")
        return raw
    if isinstance(type_spec, dict) and "array" in type_spec:
        item_type, length = type_spec["array"]
        if not isinstance(value, list) or len(value) != length:
            raise ValueError("array_arg_required")
        return b"".join(_encode_anchor_value(item_type, item) for item in value)
    if isinstance(type_spec, dict) and "vec" in type_spec:
        if not isinstance(value, list):
            raise ValueError("vec_arg_required")
        return len(value).to_bytes(4, "little") + b"".join(
            _encode_anchor_value(type_spec["vec"], item) for item in value)
    if type_spec == "string":
        if not isinstance(value, str):
            raise ValueError("string_arg_required")
        raw = value.encode()
        return len(raw).to_bytes(4, "little") + raw
    if type_spec == "bytes":
        raw = bytes(value)
        return len(raw).to_bytes(4, "little") + raw
    raise ValueError("unsupported_anchor_arg_type")


def build_hylo_anchor_instructions(idl: dict[str, Any], sequence: list[dict[str, Any]],
                                   account_bindings: dict[str, str]) -> list[dict[str, Any]]:
    """Build auditable instruction payloads from explicit P3 steps.

    Complex defined/enums/option types are rejected until a protocol-specific
    serializer is supplied; silently JSON-encoding them would fabricate an
    Anchor instruction.
    """
    instructions = {item.get("name"): item for item in idl.get("instructions", [])
                    if isinstance(item, dict) and item.get("name")}
    output = []
    for step in sequence:
        name = step.get("instruction")
        definition = instructions.get(name)
        if not definition:
            raise ValueError("instruction_not_in_idl")
        args = step.get("args") or {}
        encoded = _instruction_discriminator(name)
        for arg in definition.get("args", []):
            if arg.get("name") not in args:
                raise ValueError("researched_arg_missing")
            encoded += _encode_anchor_value(arg.get("type"), args[arg["name"]])
        accounts = []
        for account in step.get("accounts") or []:
            role = account.get("name") if isinstance(account, dict) else account
            address = ((account.get("address") if isinstance(account, dict) else None)
                       or (account_bindings.get(role) if isinstance(role, str) else None))
            if not _concrete_pubkey(address):
                raise ValueError("researched_account_missing")
            accounts.append({"name": role, "address": address,
                             "isSigner": bool(account.get("isSigner")) if isinstance(account, dict) else False,
                             "isMut": bool(account.get("isMut")) if isinstance(account, dict) else False})
        output.append({"program_id": idl.get("address"), "instruction": name,
                       "data": encoded, "accounts": accounts})
    return output


def validate_executable_p3(case: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Accept only a fully materialized P3 manifest.

    A narrative incident or a list containing only instruction names is not
    executable research.  JSON manifests must carry an exact ordered
    ``sequence`` and matching ``instructions`` entries with concrete args and
    account addresses/PDA material, plus an injected decoder marker.  The
    decoder itself remains code supplied by the protocol adapter; this
    function only prevents a descriptive claim from reaching the signer.
    """
    manifest = case.get("p3_research")
    if manifest is None:
        manifest = case.get("p3_executable")
    if manifest is None:
        legacy = case.get("p3_sequence")
        return (legacy, None) if isinstance(legacy, list) and legacy else (None, "p3_sequence_missing")
    if not isinstance(manifest, dict):
        return None, "p3_research_invalid"
    instructions = manifest.get("instructions")
    sequence = manifest.get("sequence")
    if not isinstance(instructions, list) or not instructions:
        return None, "p3_research_descriptive"
    if not isinstance(sequence, list) or not sequence:
        return None, "p3_research_descriptive"
    by_name: dict[str, dict[str, Any]] = {}
    for item in instructions:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            return None, "p3_instruction_invalid"
        if not isinstance(item.get("args"), dict) or not isinstance(item.get("accounts"), list):
            return None, "p3_instruction_not_materialized"
        if not item["accounts"] or any(
            not isinstance(account, dict) or not isinstance(account.get("name"), str)
            or not (isinstance(account.get("address"), str) or isinstance(account.get("pda"), dict))
            for account in item["accounts"]
        ):
            return None, "p3_accounts_not_concrete"
        by_name[item["name"]] = item
    result: list[dict[str, Any]] = []
    for step in sequence:
        name = step.get("instruction") if isinstance(step, dict) else step
        if not isinstance(name, str) or name not in by_name:
            return None, "p3_sequence_instruction_missing"
        materialized = dict(by_name[name])
        # The ordered sequence may override args/accounts only when it keeps
        # them concrete; this makes the exact replay auditable.
        if isinstance(step, dict):
            materialized.update({key: step[key] for key in ("args", "accounts") if key in step})
        if not isinstance(materialized.get("args"), dict) or not isinstance(materialized.get("accounts"), list):
            return None, "p3_instruction_not_materialized"
        if any(not isinstance(account, dict) or
               not _concrete_pubkey(account.get("address"))
               for account in materialized["accounts"]):
            return None, "p3_account_not_concrete"
        result.append({"instruction": name, "args": materialized["args"],
                       "accounts": materialized["accounts"]})
    if not callable(case.get("hylo_decoder")):
        return None, "p3_decoder_missing"
    if not isinstance(case.get("liquidity"), dict):
        return None, "p3_liquidity_missing"
    return result, None


@dataclass
class HyloResolution:
    status: str = "candidate"
    fallback_used: str = "C"
    verification_level: str = "synthetic_simulation"
    reason: str = "real_protocol_sequence_required"
    state: dict[str, Any] = field(default_factory=dict)
    accounts: dict[str, dict[str, Any]] = field(default_factory=dict)
    discovered: dict[str, list[str]] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)

    @property
    def resolved(self) -> bool:
        return self.status == "resolved"


class HyloStateResolver:
    def __init__(self, rpc_url: str, *, program_id: str = HYLO_PROGRAM_ID,
                 rpc_call: Callable[..., Any] | None = None,
                 decoder: Callable[[str, bytes, dict[str, Any]], dict[str, Any]] | None = None):
        self.rpc_url = rpc_url
        self.program_id = program_id
        self.rpc_call = rpc_call or (lambda method, params: _rpc(rpc_url, method, params))
        self.decoder = decoder

    def discover(self, idl: dict[str, Any]) -> dict[str, list[str]]:
        """Map Anchor account discriminators to candidate addresses.

        Discovery is intentionally non-authoritative: several pools/accounts
        can share a type, so resolve() still requires explicit role bindings.
        """
        accounts = {item.get("name"): _anchor_discriminator(item["name"])
                    for item in (idl.get("accounts") or [])
                    if isinstance(item, dict) and item.get("name")}
        result = {name: [] for name in accounts}
        rows = self.rpc_call("getProgramAccounts", [self.program_id, {"encoding": "base64"}])
        for row in rows or []:
            address = row.get("pubkey") if isinstance(row, dict) else None
            raw = _decode_account_data(row.get("account", {})) if isinstance(row, dict) else None
            if not address or not raw:
                continue
            for name, discriminator in accounts.items():
                if raw[:8] == discriminator:
                    result[name].append(address)
        return result

    def _account(self, address: str, role: str, layout: dict[str, Any], expected_owner: str | None) -> tuple[dict[str, Any] | None, str | None]:
        info = self.rpc_call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
        value = info.get("value") if isinstance(info, dict) else None
        if not isinstance(value, dict):
            return None, "missing"
        if expected_owner and value.get("owner") != expected_owner:
            return None, "owner_mismatch"
        raw = _decode_account_data(value)
        if raw is None or len(raw) < 8:
            return None, "undecodable"
        if not self.decoder:
            return None, "decoder_missing"
        try:
            decoded = self.decoder(role, raw, layout)
        except Exception:
            return None, "undecodable"
        if not isinstance(decoded, dict):
            return None, "undecodable"
        return {"address": address, "owner": value.get("owner"),
                "decoded": decoded, "data_sha256": hashlib.sha256(raw).hexdigest()}, None

    def resolve(self, spec: dict[str, Any]) -> HyloResolution:
        idl = spec.get("idl") if isinstance(spec.get("idl"), dict) else {}
        if not isinstance(idl.get("instructions"), list) or not idl["instructions"]:
            return HyloResolution(missing=["idl"])
        discovered = self.discover(idl) if spec.get("discover", True) else {}
        supplied = spec.get("accounts") if isinstance(spec.get("accounts"), dict) else {}
        layouts = spec.get("layouts") if isinstance(spec.get("layouts"), dict) else {}
        roles = spec.get("required_accounts") or (
            "hylo", "exo_pair", "earn_pool", "oracle", "lst_mint", "stablecoin_mint",
            "levercoin_mint", "collateral_mint", "collateral_vault", "fee_vault", "stablecoin_pool",
        )
        found: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for role in roles:
            item = supplied.get(role)
            discovered_candidates = []
            for key, candidates in discovered.items():
                if str(key).lower() == str(role).lower() and isinstance(candidates, list):
                    discovered_candidates = candidates
                    break
            # Automatic discovery is safe only when the discriminator yielded
            # exactly one candidate. Multiple pools are never guessed.
            if not isinstance(item, (dict, str)) and len(discovered_candidates) == 1:
                item = {"address": discovered_candidates[0]}
            if isinstance(item, str):
                item = {"address": item}
            if not isinstance(item, dict):
                template = (spec.get("pda_accounts") or {}).get(role, {}) if isinstance(spec.get("pda_accounts"), dict) else {}
                if isinstance(template, dict):
                    address = derive_idl_pda(template.get("account", template), self.program_id,
                                             template.get("args", {}))
                    if address:
                        item = {"address": address, "owner": template.get("owner")}
                if not isinstance(item, dict):
                    missing.append(f"{role}:address_missing")
                    continue
            address = item.get("address")
            if not address:
                missing.append(f"{role}:address_missing")
                continue
            owner = item.get("owner") or (TOKEN_PROGRAM_ID if role.endswith("_mint") or role.endswith("_vault") else self.program_id)
            decoded, error = self._account(address, role, layouts.get(role, {}), owner)
            if decoded is None:
                missing.append(f"{role}:{error}")
            else:
                found[role] = decoded
        if missing:
            return HyloResolution(accounts=found, discovered=discovered, missing=missing)
        return HyloResolution(status="resolved", fallback_used=None, verification_level="state_resolved",
                              reason=None, state={"roles": sorted(found), "program_id": self.program_id,
                                                 "account_bindings": {role: item["address"] for role, item in found.items()}},
                              accounts=found, discovered=discovered)


@dataclass
class HyloExecution:
    status: str = "candidate"
    fallback_used: str = "C"
    verification_level: str = "synthetic_simulation"
    error: str = "real_protocol_sequence_required"
    observed_state: dict[str, Any] = field(default_factory=dict)
    simulation_evidence: list[dict[str, Any]] = field(default_factory=list)
    independent_validation: dict[str, Any] = field(default_factory=dict)
    economic_assessment: dict[str, Any] = field(default_factory=dict)
    artificial_conditions: bool = True
    p3_executable: dict[str, Any] = field(default_factory=dict)
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    p3_executables: list[dict[str, Any]] = field(default_factory=list)
    ai_generation: dict[str, Any] = field(default_factory=dict)
    hylo_runtime: dict[str, Any] = field(default_factory=dict)


class HyloForkExecutor:
    def __init__(self, rpc_url: str, *, rpc_call: Callable[..., Any] | None = None,
                 keypair_factory: Callable[[], Any] | None = None,
                 instruction_builder: Callable[..., list[Any]] | None = None,
                 signer: Callable[..., Any] | None = None,
                 airdrop: Callable[..., Any] | None = None,
                 liquidity_provider: Callable[..., bool] | None = None,
                 sender: Callable[..., Any] | None = None,
                 fork_reset: Callable[..., bool] | None = None,
                 independent_validator: Callable[..., dict[str, Any]] | None = None,
                 economic_calculator: Callable[..., dict[str, Any]] | None = None):
        self.rpc_url = rpc_url
        self.rpc_call = rpc_call or (lambda method, params: _rpc(rpc_url, method, params))
        self.keypair_factory = keypair_factory
        self.instruction_builder = instruction_builder
        self.signer, self.airdrop = signer, airdrop
        self.liquidity_provider, self.sender = liquidity_provider, sender
        self.fork_reset = fork_reset
        self.independent_validator = independent_validator
        self.economic_calculator = economic_calculator

    def _snapshot(self, addresses: list[str]) -> dict[str, Any]:
        slot = self.rpc_call("getSlot", [{"commitment": "confirmed"}])
        if not isinstance(slot, int) or not addresses:
            return {}
        accounts = {}
        for address in addresses:
            info = self.rpc_call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
            value = info.get("value") if isinstance(info, dict) else None
            if not isinstance(value, dict):
                return {}
            accounts[address] = {"owner": value.get("owner"), "data": value.get("data"),
                                 "lamports": value.get("lamports"), "executable": bool(value.get("executable"))}
        return {"slot": slot, "accounts": accounts, "provenance": {"source": "executor_fork_rpc"}}

    def execute(self, case: dict[str, Any], resolution: HyloResolution) -> HyloExecution:
        if not resolution.resolved or not self.rpc_url or (urlparse(self.rpc_url).hostname or "").lower() not in {"localhost", "127.0.0.1", "::1"}:
            return HyloExecution(error="state_resolution_required")
        idl = case.get("idl") if isinstance(case.get("idl"), dict) else {}
        if not idl and isinstance(case.get("hylo_state"), dict):
            idl = case["hylo_state"].get("idl") if isinstance(case["hylo_state"].get("idl"), dict) else {}
        # A supplied/generated manifest is revalidated at the trust boundary.
        # Parser validation is mandatory whenever an IDL is available; the
        # executor must never trust a pre-labelled `p3_executable` field.
        manifest = case.get("p3_research") if case.get("p3_research") is not None else case.get("p3_executable")
        if isinstance(manifest, dict) and idl:
            _, parser_error = parse_executable_p3(manifest, idl, {
                role: item.get("address") for role, item in resolution.accounts.items()
                if isinstance(item, dict) and isinstance(item.get("address"), str)
            })
            if parser_error:
                return HyloExecution(error=parser_error)
        sequence, p3_error = validate_executable_p3(case)
        if p3_error:
            return HyloExecution(error=p3_error)
        if not all((self.keypair_factory, self.instruction_builder, self.signer, self.airdrop, self.liquidity_provider, self.sender)):
            return HyloExecution(error="idl_accounts_keypair_or_liquidity_missing")
        try:
            keypair = self.keypair_factory()
            if keypair is None or not self.airdrop(keypair, self.rpc_url):
                return HyloExecution(error="local_airdrop_failed")
            if not self.liquidity_provider(keypair, self.rpc_url, case.get("liquidity", {})):
                return HyloExecution(error="legitimate_local_liquidity_missing")
            addresses = [item["address"] for item in resolution.accounts.values()]
            before = self._snapshot(addresses)
            if not before:
                return HyloExecution(error="observed_state_missing")
            instructions = self.instruction_builder(case=case, sequence=sequence,
                                                    state=resolution.state, keypair=keypair)
            if not isinstance(instructions, list) or not instructions:
                return HyloExecution(error="idl_or_sequence_missing")
            sent = self.sender(self.signer(instructions, keypair), self.rpc_url)
            if sent is False or sent is None:
                return HyloExecution(error="local_transaction_failed")
            after = self._snapshot(addresses)
            if not after:
                return HyloExecution(error="observed_state_missing")
            evidence = [{"before": before, "after": after, "sequence": sequence,
                         "source": "executor_fork_rpc"}]
            independent = self.independent_validator(before, after, resolution.state) if self.independent_validator else {}
            economic = self.economic_calculator(before, after, resolution.state) if self.economic_calculator else {}
            if not isinstance(independent, dict) or independent.get("passed") is not True:
                return HyloExecution(error="independent_validation_missing", observed_state=after,
                                     simulation_evidence=evidence, independent_validation=independent or {})
            if (not isinstance(economic, dict) or
                    not isinstance(economic.get("net_usd"), (int, float)) or
                    economic["net_usd"] <= 0 or
                    economic.get("artificial_conditions") is True):
                return HyloExecution(error="economic_assessment_non_positive", observed_state=after,
                                     simulation_evidence=evidence, independent_validation=independent,
                                     economic_assessment=economic or {})
            return HyloExecution(status="verified", fallback_used="B", verification_level="real_verification",
                                 error=None, observed_state=after, simulation_evidence=evidence,
                                 independent_validation=independent, economic_assessment=economic,
                                 artificial_conditions=False)
        except Exception:
            return HyloExecution(error="local_sequence_failed")

    def execute_many(self, case: dict[str, Any], resolution: HyloResolution,
                     manifests: list[dict[str, Any]]) -> HyloExecution:
        """Execute independent candidates, requiring a clean fork per candidate."""
        if not isinstance(manifests, list) or not manifests:
            return HyloExecution(error="p3_batch_missing")
        if len(manifests) > 1 and not callable(self.fork_reset):
            results = [{"status": "candidate", "fallback_used": "C",
                        "verification_level": "synthetic_simulation",
                        "error": "fork_reset_missing", "p3_executable": manifest}
                       for manifest in manifests]
            return HyloExecution(error="fork_reset_missing", exploit_results=results,
                                 p3_executables=manifests, p3_executable=manifests[0])
        results: list[dict[str, Any]] = []
        for index, manifest in enumerate(manifests):
            if index and callable(self.fork_reset):
                try:
                    if not self.fork_reset(self.rpc_url, index, manifest):
                        results.append({"status": "candidate", "fallback_used": "C",
                                        "verification_level": "synthetic_simulation",
                                        "error": "fork_reset_failed", "p3_executable": manifest})
                        continue
                except Exception:
                    results.append({"status": "candidate", "fallback_used": "C",
                                    "verification_level": "synthetic_simulation",
                                    "error": "fork_reset_failed", "p3_executable": manifest})
                    continue
            item = self.execute({**case, "p3_research": manifest,
                                 "p3_executable": manifest}, resolution)
            results.append(item.__dict__)
        verified = [item for item in results if item.get("status") == "verified"]
        total_net = sum(item.get("economic_assessment", {}).get("net_usd", 0)
                        for item in verified if isinstance(item.get("economic_assessment"), dict)
                        and isinstance(item.get("economic_assessment", {}).get("net_usd"), (int, float)))
        first = next((item for item in verified), results[0])
        return HyloExecution(
            status="verified" if verified else "candidate", fallback_used="B" if verified else "C",
            verification_level="real_verification" if verified else "synthetic_simulation",
            error=None if verified else "no_exploit_independently_verified",
            observed_state=first.get("observed_state", {}),
            simulation_evidence=first.get("simulation_evidence", []),
            independent_validation=first.get("independent_validation", {}),
            economic_assessment={"net_usd": total_net, "validated_count": len(verified),
                                 "candidate_count": len(results)},
            artificial_conditions=not bool(verified), exploit_results=results,
            p3_executables=manifests, p3_executable=first.get("p3_executable", manifests[0]))


def _hylo_adapter(*, case: dict[str, Any], plan: dict[str, Any], rpc_url: str | None = None,
                  env: dict[str, str] | None = None, **_: Any) -> dict[str, Any]:
    deterministic_fork = (
        case.get("_ai_enabled") is False and
        case.get("_deterministic_fork_enabled") is True and
        bool(case.get("p3_executables"))
    )
    if case.get("_ai_enabled") is False and not deterministic_fork:
        reason = str(case.get("ai_disabled_reason") or "ai_disabled")
        return {"status": "candidate", "fallback_used": "C",
                "verification_level": "synthetic_simulation",
                "verification_level_reason": "real_protocol_sequence_required",
                "error": reason, "ai_generation": {"status": "disabled",
                "enabled": False, "error": reason, "reason": reason, "count": 0},
                "p3_executables": [], "exploit_results": [],
                "hylo_runtime": {"mode": "AI_DISABLED", "fork_execution": False}}
    analysis_only = bool(case.get("_analysis_only") or
                         case.get("autonomous_mode") == "ANALYSIS_READY")
    preflight_blocking = list(case.get("hylo_runtime_preflight") or [])
    if analysis_only:
        # Analysis is allowed to run without a local validator.  Its output is
        # research/candidate data only; no account is mutated and no result can
        # become B from this branch.
        spec = case.get("hylo_state") if isinstance(case.get("hylo_state"), dict) else case
        idl = spec.get("idl") if isinstance(spec.get("idl"), dict) else case.get("idl") or {}
        raw_accounts = {}
        for source in (case.get("accounts"), case.get("hylo_accounts"),
                       spec.get("accounts") if isinstance(spec, dict) else None):
            if not isinstance(source, dict):
                continue
            for role, item in source.items():
                address = item.get("address") if isinstance(item, dict) else item
                if _concrete_pubkey(address):
                    raw_accounts[str(role)] = address
        generated = generate_executable_p3_batch(
            descriptive=case.get("p3_research") if isinstance(case.get("p3_research"), dict) else {},
            idl=idl, risk_surface=case.get("risk_surface") or {},
            contract_analysis=case.get("contract_analysis") or {},
            accounts=raw_accounts, env=env or {})
        ai = {"status": generated.get("status"), "source": generated.get("provider") or "ai_fallback",
              "mode": "ANALYSIS_READY", "error": generated.get("error"),
              "count": len(generated.get("exploits") or []),
              **{key: generated[key] for key in ("provider", "provider_attempts")
                 if key in generated}}
        return {"status": "candidate", "fallback_used": "C",
                "verification_level": "synthetic_simulation",
                "verification_level_reason": "analysis_only_execution_blocked",
                "error": "analysis_only_execution_blocked",
                "blocking": list(dict.fromkeys([*preflight_blocking,
                                                   "execution_prerequisites_missing"])),
                "ai_generation": ai, "p3_executables": generated.get("exploits") or [],
                "exploit_results": [{"status": "candidate", "fallback_used": "C",
                                     "error": "not_executed_analysis_only",
                                     "p3_executable": item}
                                    for item in generated.get("exploits") or []],
                "hylo_runtime": {"mode": "ANALYSIS_READY", "fork_execution": False}}
    if not rpc_url:
        return {"status": "inconclusive", "error": "local_rpc_missing"}
    if case.get("_hylo_runtime_error"):
        return {"status": "inconclusive", "error": case["_hylo_runtime_error"],
                "ai_generation": {"status": "not_called", "reason": case["_hylo_runtime_error"]}}
    if case.get("hylo_runtime_preflight"):
        return {"status": "inconclusive", "error": "hylo_runtime_prerequisites_missing",
                "blocking": list(case["hylo_runtime_preflight"]),
                "ai_generation": {"status": "not_called", "reason": "runtime_prerequisites_missing"},
                "hylo_runtime": {"blocking": list(case["hylo_runtime_preflight"])} }
    spec = case.get("hylo_state") if isinstance(case.get("hylo_state"), dict) else case
    idl_binding = case.get("idl_compatibility")
    if not isinstance(idl_binding, dict):
        idl_binding = spec.get("idl_compatibility") if isinstance(spec, dict) else None
    if isinstance(spec.get("idl"), dict) and (
            not isinstance(idl_binding, dict) or
            idl_binding.get("status") not in {"compatible", "verified"}):
        return {"status": "inconclusive", "error": "idl_bytecode_compatibility_unverified"}
    resolver = HyloStateResolver(rpc_url, decoder=case.get("hylo_decoder"))
    resolution = resolver.resolve(spec)
    if not resolution.resolved:
        return {"status": "inconclusive", "error": "real_protocol_sequence_required",
                "resolution": resolution.__dict__}
    executables = case.get("p3_executables")
    executable = case.get("p3_executable")
    generated_provider = None
    if not isinstance(executables, list) and not isinstance(executable, dict):
        # The model may propose a sequence, but it cannot bypass the resolver,
        # the parser, or the local executor. Missing API configuration is C.
        generated = generate_executable_p3_batch(
            descriptive=case.get("p3_research") if isinstance(case.get("p3_research"), dict) else {},
            idl=spec.get("idl") or case.get("idl") or {},
            risk_surface=case.get("risk_surface") or {},
            contract_analysis=case.get("contract_analysis") or {},
            accounts={role: item.get("address") for role, item in resolution.accounts.items()
                      if isinstance(item, dict) and item.get("address")},
            env=env or {},
        )
        if generated.get("status") != "ready":
            return {"status": "inconclusive", "error": generated.get("error") or "p3_generation_failed",
                    "p3_generator": generated,
                    "ai_generation": {"status": generated.get("status"), "error": generated.get("error"),
                                      "provider": generated.get("provider"),
                    "provider_attempts": generated.get("provider_attempts", [])}}
        executables = generated["exploits"]
        generated_provider = generated.get("provider")
    if not isinstance(executables, list):
        executables = [executable]
    builder = case.get("instruction_builder")
    if not builder:
        def builder(**kwargs):
            return build_hylo_anchor_instructions(
                spec.get("idl") or case.get("idl") or {}, kwargs["sequence"],
                kwargs["state"].get("account_bindings", {}))
    executor = HyloForkExecutor(rpc_url,
                                keypair_factory=case.get("keypair_factory"),
                                instruction_builder=builder,
                                signer=case.get("signer"), airdrop=case.get("airdrop"),
                                liquidity_provider=case.get("liquidity_provider"), sender=case.get("sender"),
                                fork_reset=case.get("fork_reset"),
                                independent_validator=case.get("independent_validator"),
                                economic_calculator=case.get("economic_calculator"))
    result = executor.execute_many(case, resolution, executables)
    result.ai_generation = {"status": "ready", "count": len(executables),
                           "source": ("deterministic" if deterministic_fork else
                                      generated_provider or "ai_fallback"),
                           "provider": generated_provider} \
        if not isinstance(case.get("p3_executable"), dict) and not isinstance(case.get("p3_executables"), list) \
        else {"status": "supplied", "count": len(executables), "source": "case"}
    result.hylo_runtime = {"rpc": "local", "accounts": len(resolution.accounts),
                           "fork_isolated": len(executables) <= 1 or callable(case.get("fork_reset"))}
    return result.__dict__


register_adapter("hylo", _hylo_adapter)


__all__ = ["HYLO_PROGRAM_ID", "HyloStateResolver", "HyloForkExecutor",
           "HyloResolution", "HyloExecution", "derive_idl_pda",
           "build_hylo_anchor_instructions"]
