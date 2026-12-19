"""Turn untrusted hypotheses into strictly validated test plans.

The engine is a planner, not an executor.  It never selects an instruction,
argument, account, PDA, or amount from prose.  A hypothesis is kept in the
inventory when it cannot be materialised and receives an explicit reason.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .hylo import _b58decode, _encode_anchor_value


@dataclass
class HypothesisPlan:
    hypothesis_id: str
    status: str
    instructions: list[dict[str, Any]] = field(default_factory=list)
    invariant: str | None = None
    refutation_criterion: str | None = None
    expected_cost: dict[str, Any] = field(default_factory=dict)
    candidate_instruction_names: list[str] = field(default_factory=list)
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "status": self.status,
            "instructions": self.instructions,
            "invariant": self.invariant,
            "refutation_criterion": self.refutation_criterion,
            "expected_cost": self.expected_cost,
            "candidate_instruction_names": self.candidate_instruction_names,
            "reason": self.reason,
        }


def _value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _instruction_map(idl: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in idl.get("instructions", [])
            if isinstance(item, dict) and isinstance(item.get("name"), str)}


def _flatten_accounts(value: Any) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        output.append(item)
        output.extend(_flatten_accounts(item.get("accounts")))
    return output


def _concrete_pubkey(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return len(_b58decode(value)) == 32
    except (TypeError, ValueError):
        return False


def _account_address(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        address = value.get("address")
        return address if isinstance(address, str) else None
    return None


def _account_confirmed(role: str, address: str, resolved: dict[str, Any] | None,
                      program_id: str | None) -> tuple[bool, str | None]:
    if not isinstance(resolved, dict):
        return False, "account_existence_unverified"
    item = resolved.get(role)
    if not isinstance(item, dict):
        return False, "account_existence_unverified"
    decoded = item.get("decoded") if isinstance(item.get("decoded"), dict) else None
    known = item.get("address", address)
    if known != address:
        return False, "account_binding_mismatch"
    if item.get("exists") is False:
        return False, "account_unresolved"
    if item.get("owner") is not None and program_id and item.get("owner") != program_id:
        return False, "account_owner_mismatch"
    # A resolver result with decoded state is concrete evidence.  For generic
    # callers, exists=True is also accepted, but an address alone is not.
    if decoded is not None or item.get("exists") is True:
        return True, None
    return False, "account_existence_unverified"


def _instruction_args(definition: dict[str, Any], supplied: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(supplied, dict):
        return None, "args_missing"
    expected = [arg for arg in definition.get("args", []) if isinstance(arg, dict)]
    names = {arg.get("name") for arg in expected}
    if set(supplied) != names:
        return None, "args_schema_mismatch"
    try:
        # Encoding is validation only.  The bytes are produced again by the
        # protocol adapter immediately before a local-fork transaction.
        for arg in expected:
            _encode_anchor_value(arg.get("type"), supplied[arg["name"]])
    except (KeyError, TypeError, ValueError):
        return None, "args_type_invalid"
    return dict(supplied), None


def materialize_hypotheses(hypotheses: list[Any], idl: dict[str, Any],
                           accounts: dict[str, Any] | None = None, *,
                           resolved_accounts: dict[str, Any] | None = None,
                           program_id: str | None = None) -> list[dict[str, Any]]:
    """Map every hypothesis to an executable plan or an explicit C reason.

    Accepted materialized hypothesis shape::

        {"id": "h1", "instruction_names": ["swapExactIn"],
         "args": {"swapExactIn": {"amount": 1}},
         "accounts": {"swapExactIn": {"pool": "..."}},
         "invariant": "...", "refutation_criterion": "...",
         "expected_cost": {"fees_usd": 1}}

    A hypothesis lacking these fields remains present as
    ``hypothesis_not_executable``; no fields are inferred from its title.
    """
    instruction_map = _instruction_map(idl if isinstance(idl, dict) else {})
    bindings = accounts if isinstance(accounts, dict) else {}
    resolved = resolved_accounts if isinstance(resolved_accounts, dict) else None
    output: list[dict[str, Any]] = []
    for index, hypothesis in enumerate(hypotheses or []):
        identifier = str(_value(hypothesis, "id") or f"hypothesis_{index + 1}")
        plan = HypothesisPlan(
            hypothesis_id=identifier, status="hypothesis_not_executable",
            invariant=_value(hypothesis, "invariant") or _value(hypothesis, "expected_observation"),
            refutation_criterion=_value(hypothesis, "refutation_criterion"),
            expected_cost=_value(hypothesis, "expected_cost") if isinstance(_value(hypothesis, "expected_cost"), dict) else {},
        )
        names = _value(hypothesis, "instruction_names")
        plan.candidate_instruction_names = list(names) if isinstance(names, list) else []
        if not isinstance(names, list) or not names or not all(isinstance(name, str) for name in names):
            plan.reason = "instructions_missing"
            output.append(plan.to_dict()); continue
        args_by_instruction = _value(hypothesis, "args")
        accounts_by_instruction = _value(hypothesis, "accounts")
        materialized: list[dict[str, Any]] = []
        failure: str | None = None
        for name in names:
            definition = instruction_map.get(name)
            if not definition:
                failure = "instruction_not_in_idl"; break
            supplied_args = args_by_instruction.get(name) if isinstance(args_by_instruction, dict) else None
            args, failure = _instruction_args(definition, supplied_args)
            if failure:
                break
            supplied_accounts = accounts_by_instruction.get(name) if isinstance(accounts_by_instruction, dict) else None
            if not isinstance(supplied_accounts, dict):
                failure = "accounts_missing"; break
            account_items: list[dict[str, Any]] = []
            for account in _flatten_accounts(definition.get("accounts")):
                role = account.get("name")
                if not isinstance(role, str):
                    failure = "account_schema_invalid"; break
                address = _account_address(supplied_accounts.get(role)) or _account_address(bindings.get(role))
                if not _concrete_pubkey(address):
                    failure = "account_unresolved"; break
                confirmed, reason = _account_confirmed(role, address, resolved, program_id)
                if not confirmed:
                    failure = reason; break
                account_items.append({"name": role, "address": address,
                                      "isSigner": bool(account.get("isSigner")),
                                      "isMut": bool(account.get("isMut"))})
            if failure:
                break
            materialized.append({"instruction": name, "args": args, "accounts": account_items})
        if not failure:
            plan.status = "ready"
            plan.instructions = materialized
            plan.reason = None
        else:
            plan.reason = failure
        output.append(plan.to_dict())
    return output


def build_hypothesis_inventory(hypotheses: list[Any], idl: dict[str, Any],
                               accounts: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
    """Return report-friendly aggregate metadata without dropping hypotheses."""
    plans = materialize_hypotheses(hypotheses, idl, accounts, **kwargs)
    ready = sum(item["status"] == "ready" for item in plans)
    return {"status": "ready" if ready else "candidate", "count": len(plans),
            "executable_count": ready, "not_executable_count": len(plans) - ready,
            "plans": plans}


def executable_p3_from_inventory(inventory: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Convert only ready deterministic plans into validated P3-shaped data.

    No instruction, argument, account, or amount is inferred here. Plans that
    are descriptive or incomplete remain candidates and cannot reach a fork.
    """
    if not isinstance(inventory, dict):
        return []
    output: list[dict[str, Any]] = []
    for plan in inventory.get("plans") or []:
        if not isinstance(plan, dict) or plan.get("status") != "ready":
            continue
        steps = plan.get("instructions")
        if not isinstance(steps, list) or not steps:
            continue
        instructions: list[dict[str, Any]] = []
        sequence: list[dict[str, Any]] = []
        for step in steps:
            if not isinstance(step, dict):
                break
            name, args, accounts = step.get("instruction"), step.get("args"), step.get("accounts")
            if not isinstance(name, str) or not isinstance(args, dict) or not isinstance(accounts, list):
                break
            instructions.append({"name": name, "args": args, "accounts": accounts})
            sequence.append({"instruction": name, "args": args, "accounts": accounts})
        else:
            identifier = str(plan.get("hypothesis_id") or f"deterministic_{len(output) + 1}")
            output.append({
                "id": identifier, "exploit_id": identifier,
                "exploit_name": "Deterministic local-fork validation",
                "instructions": instructions, "sequence": sequence,
                "invariant": plan.get("invariant"),
                "refutation_criterion": plan.get("refutation_criterion"),
                "expected_cost": plan.get("expected_cost") or {},
                "validation": {"status": "deterministic_plan", "source": "hypothesis_inventory"},
            })
    return output


__all__ = ["HypothesisPlan", "materialize_hypotheses", "build_hypothesis_inventory",
           "executable_p3_from_inventory"]
