"""Deterministic IDL-to-sequence planning for local-fork execution.

This module only selects instructions that are present in the supplied IDL.
It never invents accounts, arguments, PDA seeds, or transaction order.  A
protocol adapter is required to turn a plan into signed local-fork
instructions; absent an adapter the caller must remain fail-closed (C).
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable


_STAGES = {
    "launchpad": {
        "create": ("create", "create_v2", "initialize", "initialize_curve"),
        "buy": ("buy", "buy_exact_in", "buy_exact_out"),
        "migrate": ("migrate", "graduate", "migration"),
        "sell": ("sell", "sell_exact_in", "sell_exact_out"),
    },
    "lending_cdp": {
        "deposit": ("deposit", "deposit_reserve_liquidity", "supply"),
        "borrow": ("borrow", "borrow_obligation_liquidity"),
        "repay": ("repay", "repay_obligation_liquidity"),
        "withdraw": ("withdraw", "withdraw_obligation_collateral", "redeem"),
    },
    "amm": {
        "add": ("add_liquidity", "add_liquidity_v2", "increase_liquidity",
                "increase_liquidity_v2", "open_position", "initialize_pool", "deposit"),
        "swap": ("swap", "swap_base_in", "swap_base_out", "exact_input"),
        "remove": ("remove_liquidity", "decrease_liquidity", "decrease_liquidity_v2",
                   "close_position", "withdraw", "burn_lp"),
    },
    "stablecoin": {
        "mint_burn": ("mint_stablecoin_lst", "mint_stablecoin_exo", "mint_stablecoin_usdc",
                       "mint_levercoin_lst", "mint_levercoin_exo", "redeem_stablecoin_lst",
                       "redeem_stablecoin_exo", "redeem_levercoin_lst", "redeem_levercoin_exo",
                       "burn", "redeem"),
        "authority_admin": ("initialize_protocol", "initialize_mints", "propose_address_update",
                            "accept_address_update", "accept_address_proposal", "update_authority"),
        "freeze_pause": ("pause_protocol", "pause_exo_pair", "pause_lst_pair", "pause_usdc_pair",
                          "freeze", "blacklist", "unpause_protocol"),
        "fees_taxes": ("update_levercoin_fees", "update_exo_levercoin_fees", "update_lst_swap_fee",
                        "update_usdc_mint_fee", "update_usdc_redeem_fee", "withdraw_fees"),
        "upgrades": ("upgrade", "propose_upgrade", "accept_upgrade"),
        "oracle_price": ("update_lst_prices", "price_update", "update_prices", "set_price"),
        "collateral": ("register_exo", "register_lst", "convert_lst_pair", "convert_exo_pair",
                       "swap_lst_to_lst", "swap_lst_usdc", "swap_exo_usdc"),
        "flash_liquidity": ("flash_loan", "borrow", "repay", "harvest_borrow_rate"),
    },
}

_OPTIONAL_STAGES = {"stablecoin": {
    "authority_admin", "freeze_pause", "fees_taxes", "upgrades", "oracle_price",
    "collateral", "flash_liquidity",
}}


@dataclass(frozen=True)
class IDLInstruction:
    name: str
    normalized_name: str
    accounts: list[dict[str, Any]] = field(default_factory=list)
    args: list[dict[str, Any]] = field(default_factory=list)
    pda_seeds: list[Any] = field(default_factory=list)
    index: int = 0


@dataclass(frozen=True)
class SequencePlan:
    status: str
    architecture: str
    protocol: str | None
    source: str | None
    steps: list[dict[str, Any]] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _instruction_accounts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    result: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        entry = {"name": item.get("name"), "isMut": bool(item.get("isMut", item.get("writable", False))),
                 "isSigner": bool(item.get("isSigner", item.get("signer", False)))}
        if isinstance(item.get("address"), str):
            entry["address"] = item["address"]
        pda = item.get("pda")
        if isinstance(pda, dict):
            entry["pda"] = pda
        result.append(entry)
        result.extend(_instruction_accounts(item.get("accounts")))
    return result


def extract_idl(case: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    direct = case.get("idl")
    if isinstance(direct, dict):
        return direct, "case.idl"
    for evidence in case.get("search_evidence", []) or []:
        if not isinstance(evidence, dict):
            continue
        for key in ("idl", "payload", "data"):
            value = evidence.get(key)
            if isinstance(value, dict) and ("instructions" in value or "accounts" in value):
                return value, f"search_evidence[{key}]"
    source = case.get("source_intelligence")
    if isinstance(source, dict) and isinstance(source.get("idl"), dict):
        return source["idl"], "source_intelligence.idl"
    return None, None


def parse_idl(idl: dict[str, Any] | None) -> list[IDLInstruction]:
    if not isinstance(idl, dict):
        return []
    raw = idl.get("instructions")
    if not isinstance(raw, list):
        raw = (idl.get("program") or {}).get("instructions") if isinstance(idl.get("program"), dict) else []
    result: list[IDLInstruction] = []
    for index, item in enumerate(raw if isinstance(raw, list) else []):
        if not isinstance(item, dict) or not item.get("name"):
            continue
        result.append(IDLInstruction(
            name=str(item["name"]), normalized_name=_norm(item["name"]),
            accounts=_instruction_accounts(item.get("accounts")),
            args=[arg for arg in item.get("args", []) if isinstance(arg, dict)] if isinstance(item.get("args"), list) else [],
            pda_seeds=[account.get("pda", {}).get("seeds") for account in _instruction_accounts(item.get("accounts"))
                       if isinstance(account.get("pda"), dict)],
            index=index,
        ))
    return result


def _find_instruction(instructions: list[IDLInstruction], aliases: tuple[str, ...]) -> IDLInstruction | None:
    for alias in aliases:
        target = _norm(alias)
        exact = next((item for item in instructions if item.normalized_name == target), None)
        if exact:
            return exact
    for item in instructions:
        if any(_norm(alias) in item.normalized_name for alias in aliases):
            return item
    return None


def build_sequence_plan(case: dict[str, Any], hypothesis: Any = None,
                        *, allow_unverified_binding: bool = False) -> SequencePlan:
    architecture = _norm(case.get("architecture"))
    stages = _STAGES.get(architecture)
    if architecture in {"token", "token_contract", "meme"}:
        stages = _STAGES["stablecoin"]
        architecture_for_optional = "stablecoin"
    else:
        architecture_for_optional = architecture
    idl, source = extract_idl(case)
    if not stages:
        return SequencePlan("insufficient", architecture, case.get("protocol"), source,
                            reason="unsupported_architecture")
    if not idl:
        return SequencePlan("insufficient", architecture, case.get("protocol"), None,
                            missing=["idl"], reason="real_protocol_sequence_required")
    instructions = parse_idl(idl)
    if not instructions:
        return SequencePlan("insufficient", architecture, case.get("protocol"), source,
                            missing=["instructions"], reason="real_protocol_sequence_required")
    binding = case.get("idl_compatibility")
    if (not allow_unverified_binding and isinstance(binding, dict) and
            binding.get("status") not in {"compatible", "verified"}):
        return SequencePlan("insufficient", architecture, case.get("protocol"), source,
                            missing=["idl_compatibility"],
                            reason="idl_bytecode_compatibility_unverified")
    steps: list[dict[str, Any]] = []
    missing: list[str] = []
    for stage, aliases in stages.items():
        instruction = _find_instruction(instructions, aliases)
        if instruction is None:
            missing.append(stage)
            continue
        steps.append({"stage": stage, "instruction": instruction.name,
                      "index": instruction.index, "accounts": instruction.accounts,
                      "args": instruction.args, "pda_seeds": instruction.pda_seeds,
                      "source": source})
    required_missing = [stage for stage in missing if stage not in _OPTIONAL_STAGES.get(architecture_for_optional, set())]
    if required_missing:
        return SequencePlan("insufficient", architecture, case.get("protocol"), source,
                            steps=steps, missing=required_missing,
                            reason="real_protocol_sequence_required")
    return SequencePlan("ready", architecture, case.get("protocol"), source,
                        steps=steps, missing=missing)


_ADAPTERS: dict[str, Callable[..., dict[str, Any]]] = {}


def register_adapter(protocol: str, adapter: Callable[..., dict[str, Any]]) -> None:
    _ADAPTERS[_norm(protocol)] = adapter


def adapter_for(protocol: Any) -> Callable[..., dict[str, Any]] | None:
    return _ADAPTERS.get(_norm(protocol))


def execute_plan(case: dict[str, Any], plan: SequencePlan, **context: Any) -> dict[str, Any] | None:
    if plan.status != "ready" and not case.get("_analysis_only"):
        return None
    adapter = adapter_for(case.get("protocol"))
    if adapter is None:
        return None
    result = adapter(case=case, plan=plan.to_dict(), **context)
    return result if isinstance(result, dict) else None
