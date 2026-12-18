"""Fail-closed OpenRouter generator/parser for executable P3 manifests.

The model is an untrusted proposal generator.  This module never signs,
sends, or treats model output as evidence; the local-fork adapter must parse,
build, execute, and independently validate the proposal.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable

from .kamino import _b58decode


def _concrete_pubkey(value: Any) -> bool:
    if not isinstance(value, str) or value.startswith(("<", "TODO", "PLACEHOLDER")):
        return False
    try:
        return len(_b58decode(value)) == 32
    except (TypeError, ValueError):
        return False


def _arg_type_valid(type_spec: Any, value: Any) -> bool:
    if type_spec == "bool":
        return isinstance(value, bool)
    if type_spec in {"u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128"}:
        return isinstance(value, int) and not isinstance(value, bool) and (not str(type_spec).startswith("u") or value >= 0)
    if type_spec == "pubkey":
        return _concrete_pubkey(value)
    if type_spec == "string":
        return isinstance(value, str)
    if type_spec == "bytes":
        return isinstance(value, (str, list, bytes))
    if isinstance(type_spec, dict) and "array" in type_spec:
        return isinstance(value, list) and len(value) == type_spec["array"][1]
    if isinstance(type_spec, dict) and "vec" in type_spec:
        return isinstance(value, list)
    return False


def _json_object(text: str) -> dict[str, Any] | None:
    value = str(text or "").strip()
    value = re.sub(r"^```(?:json)?\s*|\s*```$", "", value, flags=re.IGNORECASE | re.DOTALL).strip()
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        start, end = value.find("{"), value.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            parsed = json.loads(value[start:end + 1])
        except (TypeError, ValueError):
            return None
    return parsed if isinstance(parsed, dict) else None


def parse_executable_p3(payload: Any, idl: dict[str, Any], accounts: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Validate model JSON against the supplied IDL and concrete accounts."""
    parsed = _json_object(payload) if isinstance(payload, str) else payload
    if not isinstance(parsed, dict):
        return None, "p3_model_json_invalid"
    instructions = parsed.get("instructions")
    sequence = parsed.get("sequence")
    if not isinstance(instructions, list) or not instructions or not isinstance(sequence, list) or not sequence:
        return None, "p3_model_output_descriptive_or_incomplete"
    idl_names = {item.get("name") for item in (idl.get("instructions") or [])
                 if isinstance(item, dict) and item.get("name")}
    by_name: dict[str, dict[str, Any]] = {}
    idl_by_name = {item.get("name"): item for item in (idl.get("instructions") or [])
                   if isinstance(item, dict) and isinstance(item.get("name"), str)}

    def idl_account_names(items: Any) -> set[str]:
        names: set[str] = set()
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.add(item["name"])
                names.update(idl_account_names(item.get("accounts")))
        return names

    for item in instructions:
        if not isinstance(item, dict) or item.get("name") not in idl_names:
            return None, "p3_instruction_not_in_idl"
        if not isinstance(item.get("args"), dict) or not isinstance(item.get("accounts"), list) or not item["accounts"]:
            return None, "p3_instruction_not_materialized"
        definition = idl_by_name.get(item["name"])
        expected_args = definition.get("args") if isinstance(definition, dict) else []
        if not isinstance(expected_args, list):
            return None, "p3_args_invalid"
        for arg in expected_args:
            if not isinstance(arg, dict) or arg.get("name") not in item["args"]:
                return None, "p3_arg_missing"
            if not _arg_type_valid(arg.get("type"), item["args"][arg["name"]]):
                return None, "p3_arg_type_invalid"
        if set(item["args"]) != {arg.get("name") for arg in expected_args if isinstance(arg, dict)}:
            return None, "p3_arg_set_invalid"
        expected_accounts = idl_account_names(definition.get("accounts")) if isinstance(definition, dict) else set()
        supplied_accounts: list[dict[str, Any]] = []
        for account in item["accounts"]:
            if not isinstance(account, dict) or not isinstance(account.get("name"), str):
                return None, "p3_accounts_invalid"
            address = account.get("address") or accounts.get(account["name"])
            if not _concrete_pubkey(address):
                return None, "p3_account_not_concrete"
            supplied_accounts.append({**account, "address": address})
        if expected_accounts and not expected_accounts.issubset({item["name"] for item in supplied_accounts}):
            return None, "p3_account_set_incomplete"
        item = {**item, "accounts": supplied_accounts}
        by_name[item["name"]] = item
    normalized = []
    for step in sequence:
        name = step.get("instruction") if isinstance(step, dict) else step
        if not isinstance(name, str) or name not in by_name:
            return None, "p3_sequence_instruction_missing"
        normalized.append(by_name[name])
    result = dict(parsed)
    result["instructions"] = normalized
    result["sequence"] = [{"instruction": item["name"], "args": item["args"],
                            "accounts": item["accounts"]} for item in normalized]
    result["validation"] = {"status": "parser_validated", "source": "openrouter_untrusted_output"}
    return result, None


def parse_executable_p3_batch(payload: Any, idl: dict[str, Any],
                               accounts: dict[str, Any], *, max_exploits: int = 16
                               ) -> tuple[dict[str, Any] | None, str | None]:
    """Parse a bounded set of independent executable proposals.

    The batch wrapper is only an envelope. Every exploit is passed through the
    exact single-P3 parser, so one malformed/descriptive item cannot reach the
    executor and duplicate IDs cannot overwrite one another.
    """
    parsed = _json_object(payload) if isinstance(payload, str) else payload
    if not isinstance(parsed, dict) or not isinstance(parsed.get("exploits"), list):
        return None, "p3_batch_json_invalid"
    items = parsed["exploits"]
    if not items or len(items) > max_exploits:
        return None, "p3_batch_size_invalid"
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            return None, "p3_batch_item_invalid"
        exploit_id = str(item.get("id") or item.get("name") or f"exploit_{index + 1}").strip()
        if not exploit_id or exploit_id in seen:
            return None, "p3_batch_duplicate_id"
        seen.add(exploit_id)
        manifest = item.get("p3") if isinstance(item.get("p3"), dict) else item
        p3, error = parse_executable_p3(manifest, idl, accounts)
        if error or not p3:
            return None, f"p3_batch_item_{index + 1}:{error or 'invalid'}"
        p3["exploit_id"] = exploit_id
        p3["exploit_name"] = item.get("name") or exploit_id
        output.append(p3)
    return {"exploits": output, "validation": {
        "status": "batch_parser_validated", "count": len(output),
        "source": "openrouter_untrusted_output"}}, None


def generate_executable_p3(*, descriptive: dict[str, Any], idl: dict[str, Any],
                           risk_surface: dict[str, Any], accounts: dict[str, Any],
                           env: dict[str, str], http_post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Ask OpenRouter for a proposal, then strictly parse it; never execute it."""
    api_key = str(env.get("OPENROUTER_API_KEY") or "").strip()
    if not api_key or api_key.startswith("sk-or-v1-<"):
        return {"status": "unavailable", "error": "openrouter_api_key_missing"}
    base = str(env.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1").rstrip("/")
    try:
        temperature = float(env.get("OPENROUTER_TEMPERATURE") or 0.2)
        max_tokens = int(env.get("OPENROUTER_MAX_TOKENS") or 4096)
    except (TypeError, ValueError):
        return {"status": "invalid", "error": "openrouter_configuration_invalid"}
    body = {
        "model": env.get("OPENROUTER_MODEL") or "deepseek/deepseek-r1:free",
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": [{"role": "system", "content": (
            "Return JSON only. You are an untrusted proposal generator for a LOCAL Solana fork. "
            "Do not invent accounts, args, instructions, balances, or evidence. If the supplied "
            "IDL/accounts are insufficient, return {\"error\":\"insufficient_material\"}."
        )}, {"role": "user", "content": json.dumps({
            "task": "materialize the supplied P3 research into an executable local-fork sequence",
            "research": descriptive, "idl": idl, "risk_surface": risk_surface,
            "accounts": accounts,
            "required_schema": {"instructions": [{"name": "IDL name", "args": {}, "accounts": [{"name": "role", "address": "base58"}]}],
                                "sequence": [{"instruction": "IDL name"}],
                                "expected_outcome": {}, "preconditions": [], "refutation_criterion": ""},
        }, ensure_ascii=False)}],
    }
    if http_post:
        try:
            response = http_post(base + "/chat/completions", api_key, body, env)
        except Exception:
            return {"status": "unavailable", "error": "openrouter_request_failed"}
    else:
        request = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(),
                                         headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
                                                  **({"HTTP-Referer": env["OPENROUTER_HTTP_REFERER"]} if env.get("OPENROUTER_HTTP_REFERER") else {}),
                                                  **({"X-OpenRouter-Title": env["OPENROUTER_TITLE"]} if env.get("OPENROUTER_TITLE") else {})}, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=float(env.get("OPENROUTER_TIMEOUT_S") or 60)) as response:
                response = json.loads(response.read().decode())
        except (OSError, ValueError, urllib.error.URLError):
            return {"status": "unavailable", "error": "openrouter_request_failed"}
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return {"status": "invalid", "error": "openrouter_response_invalid"}
    p3, error = parse_executable_p3(content, idl, accounts)
    return {"status": "ready", "p3": p3} if p3 else {"status": "invalid", "error": error}


def generate_executable_p3_batch(*, descriptive: dict[str, Any], idl: dict[str, Any],
                                 risk_surface: dict[str, Any],
                                 contract_analysis: dict[str, Any],
                                 accounts: dict[str, Any], env: dict[str, str],
                                 http_post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Ask OpenRouter for bounded exploit candidates; never executes them."""
    api_key = str(env.get("OPENROUTER_API_KEY") or "").strip()
    if not api_key or api_key.startswith("sk-or-v1-<"):
        return {"status": "unavailable", "error": "openrouter_api_key_missing"}
    try:
        max_exploits = max(1, min(16, int(env.get("OPENROUTER_MAX_EXPLOITS") or 8)))
        temperature = float(env.get("OPENROUTER_TEMPERATURE") or 0.2)
        max_tokens = int(env.get("OPENROUTER_MAX_TOKENS") or 8192)
    except (TypeError, ValueError):
        return {"status": "invalid", "error": "openrouter_configuration_invalid"}
    base = str(env.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1").rstrip("/")
    body = {"model": env.get("OPENROUTER_MODEL") or "deepseek/deepseek-r1:free",
            "temperature": temperature, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": (
                "Return JSON only. You are an untrusted planner for a LOCAL Solana fork. "
                "Generate at most the requested number of distinct exploit hypotheses. "
                "Do not invent accounts, args, instructions, balances, or evidence. "
                "Every item must be executable against the supplied IDL or be omitted."
            )}, {"role": "user", "content": json.dumps({
                "task": "generate independent executable exploit candidates from contract surfaces",
                "research": descriptive, "contract_analysis": contract_analysis,
                "risk_surface": risk_surface, "idl": idl, "accounts": accounts,
                "max_exploits": max_exploits,
                "required_schema": {"exploits": [{"id": "stable-id", "name": "short-name",
                    "instructions": [{"name": "IDL name", "args": {},
                                      "accounts": [{"name": "role", "address": "base58"}]}],
                    "sequence": [{"instruction": "IDL name"}],
                    "expected_outcome": {}, "preconditions": [],
                    "refutation_criterion": ""}]},
            }, ensure_ascii=False)}]}
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    if env.get("OPENROUTER_HTTP_REFERER"):
        headers["HTTP-Referer"] = env["OPENROUTER_HTTP_REFERER"]
    if env.get("OPENROUTER_TITLE"):
        headers["X-OpenRouter-Title"] = env["OPENROUTER_TITLE"]
    try:
        if http_post:
            response = http_post(base + "/chat/completions", api_key, body, env)
        else:
            request = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode(),
                                              headers=headers, method="POST")
            with urllib.request.urlopen(request, timeout=float(env.get("OPENROUTER_TIMEOUT_S") or 60)) as raw:
                response = json.loads(raw.read().decode())
    except (OSError, ValueError, urllib.error.URLError, TypeError):
        return {"status": "unavailable", "error": "openrouter_request_failed"}
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return {"status": "invalid", "error": "openrouter_response_invalid"}
    batch, error = parse_executable_p3_batch(content, idl, accounts, max_exploits=max_exploits)
    return {"status": "ready", "exploits": batch["exploits"]} if batch else {
        "status": "invalid", "error": error}
