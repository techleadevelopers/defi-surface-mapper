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
from urllib.parse import quote
from typing import Any, Callable

from .kamino import _b58decode
from ..diagnostics import request_diagnostic


def _openrouter_exception(exc: Exception, *, hypotheses: bool = False) -> dict[str, Any]:
    """Return provider diagnostics without exposing credentials or request data."""
    result: dict[str, Any] = {"status": "unavailable", "error": "openrouter_request_failed"}
    if isinstance(exc, urllib.error.HTTPError):
        result["error"] = "openrouter_http_error"
        result["http_status"] = int(exc.code)
        try:
            raw = exc.read(2048).decode("utf-8", errors="replace")
            payload = json.loads(raw)
            provider = payload.get("error") if isinstance(payload, dict) else None
            if isinstance(provider, dict):
                result["provider_error"] = {key: provider.get(key) for key in ("code", "type", "message")
                                             if provider.get(key) is not None}
        except (OSError, ValueError):
            pass
    elif isinstance(exc, urllib.error.URLError):
        result["provider_error"] = str(getattr(exc, "reason", "network_error"))[:240]
    else:
        result["provider_error"] = type(exc).__name__
    if hypotheses:
        result["hypotheses"] = []
    return result


def _openrouter_response_error(response: Any, *, hypotheses: bool = False) -> dict[str, Any] | None:
    if not isinstance(response, dict) or not isinstance(response.get("error"), dict):
        return None
    provider = response["error"]
    result: dict[str, Any] = {"status": "unavailable", "error": "openrouter_provider_error",
                              "provider_error": {key: provider.get(key) for key in ("code", "type", "message")
                                                 if provider.get(key) is not None}}
    if hypotheses:
        result["hypotheses"] = []
    return result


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


def _response_content(response: Any) -> tuple[str | None, dict[str, Any]]:
    """Extract assistant text and safe transport diagnostics from a response."""
    try:
        choice = response["choices"][0]
        message = choice.get("message") or {}
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) for part in content
                               if isinstance(part, dict))
        diagnostics = {
            "finish_reason": choice.get("finish_reason"),
            "content_length": len(content) if isinstance(content, str) else 0,
        }
        return content if isinstance(content, str) else None, diagnostics
    except (KeyError, IndexError, TypeError, AttributeError):
        return None, {"finish_reason": None, "content_length": 0}


def _json_mode(env: dict[str, str]) -> dict[str, Any]:
    """Request structured output unless an operator explicitly disables it."""
    if str(env.get("OPENROUTER_JSON_MODE", "true")).lower() in {"0", "false", "no"}:
        return {}
    return {"response_format": {"type": "json_object"}}


_DEFAULT_AI_FALLBACK_ORDER = (
    "gemini", "groq", "openrouter", "mistral", "sambanova", "github_models", "ia_false"
)


def _ai_fallback_order(env: dict[str, str]) -> list[str]:
    raw = str(env.get("AI_FALLBACK_ORDER") or ",".join(_DEFAULT_AI_FALLBACK_ORDER))
    order = [item.strip().lower() for item in raw.split(",") if item.strip()]
    return list(dict.fromkeys(order or list(_DEFAULT_AI_FALLBACK_ORDER)))


def _provider_config(provider: str, env: dict[str, str]) -> tuple[str, str, str] | None:
    configs = {
        "gemini": ("GEMINI_API_KEY", "GEMINI_MODEL", "GEMINI_BASE_URL",
                   "gemini-3.5-flash-lite", "https://generativelanguage.googleapis.com/v1beta"),
        "groq": ("GROQ_API_KEY", "GROQ_MODEL", "GROQ_BASE_URL",
                 "openai/gpt-oss-120b", "https://api.groq.com/openai/v1"),
        "openrouter": ("OPENROUTER_API_KEY", "OPENROUTER_MODEL", "OPENROUTER_BASE_URL",
                       "deepseek/deepseek-r1:free", "https://openrouter.ai/api/v1"),
        "mistral": ("MISTRAL_API_KEY", "MISTRAL_MODEL", "MISTRAL_BASE_URL",
                    "mistral-small-latest", "https://api.mistral.ai/v1"),
        "sambanova": ("SAMBANOVA_API_KEY", "SAMBANOVA_MODEL", "SAMBANOVA_BASE_URL",
                      "Meta-Llama-3.1-8B-Instruct", "https://api.sambanova.ai/v1"),
        "github_models": ("GITHUB_MODELS_API_KEY", "GITHUB_MODELS_MODEL", "GITHUB_MODELS_BASE_URL",
                          "openai/gpt-4o-mini", "https://models.inference.ai.azure.com"),
    }
    item = configs.get(provider)
    if not item:
        return None
    key_name, model_name, base_name, default_model, default_base = item
    key = str(env.get(key_name) or "").strip()
    if not key or key.startswith(("<", "sk-or-v1-<")):
        return None
    return key, str(env.get(model_name) or default_model), str(env.get(base_name) or default_base).rstrip("/")


def _provider_error(provider: str, error: str, **details: Any) -> dict[str, Any]:
    diagnostic = details.pop("diagnostic", None)
    result = {"provider": provider, "status": "unavailable", "error": error, **details}
    if diagnostic is None:
        diagnostic = request_diagnostic(provider=provider, operation="chat_completion",
                                        endpoint=None, outcome="failed", category="provider_outage")
    result["diagnostic"] = diagnostic
    return result


def _ai_response_diagnostic(provider: str, category: str) -> dict[str, Any]:
    return request_diagnostic(provider=provider, operation="chat_completion", endpoint=None,
                              outcome="failed", category=category)


def _call_provider(provider: str, body: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
    config = _provider_config(provider, env)
    if not config:
        return _provider_error(provider, "provider_key_missing")
    key, model, base = config
    try:
        if provider == "gemini":
            system = ""
            messages = body.get("messages") or []
            text_parts = []
            for message in messages:
                if isinstance(message, dict) and message.get("content"):
                    text_parts.append(f"{message.get('role', 'user')}: {message['content']}")
            gemini_body = {"contents": [{"role": "user", "parts": [{"text": "\n\n".join(text_parts)}]}],
                           "generationConfig": {"temperature": body.get("temperature", 0.2),
                                                 "maxOutputTokens": body.get("max_tokens", 4096)}}
            url = f"{base}/models/{quote(model, safe='')}:generateContent?key={quote(key, safe='')}"
            request = urllib.request.Request(url, data=json.dumps(gemini_body).encode(),
                                             headers={"Content-Type": "application/json"}, method="POST")
        else:
            request_body = {**body, "model": model}
            url = base + "/chat/completions"
            request = urllib.request.Request(
                url, data=json.dumps(request_body).encode(),
                headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=float(env.get("OPENROUTER_TIMEOUT_S") or 60)) as raw:
            payload = json.loads(raw.read().decode())
        if provider == "gemini":
            candidate = (payload.get("candidates") or [{}])[0]
            parts = ((candidate.get("content") or {}).get("parts") or [])
            content = "".join(str(part.get("text", "")) for part in parts if isinstance(part, dict))
            return {"choices": [{"message": {"content": content},
                                 "finish_reason": candidate.get("finishReason")}],
                    "model": payload.get("modelVersion", model)}
        return payload
    except urllib.error.HTTPError as exc:
        try:
            raw_error = exc.read(2048).decode("utf-8", errors="replace")
            parsed = json.loads(raw_error)
            provider_error = parsed.get("error") if isinstance(parsed, dict) else None
            message = provider_error.get("message") if isinstance(provider_error, dict) else None
        except (OSError, ValueError):
            message = None
        status = int(exc.code)
        category = "rate_limited" if status == 429 else ("invalid_request" if 400 <= status < 500 else "provider_outage")
        return _provider_error(provider, "provider_http_error", http_status=status,
                               provider_message=str(message or "")[:240], diagnostic=request_diagnostic(
                                   provider=provider, operation="chat_completion", endpoint=base,
                                   outcome="failed", http_status=status, category=category,
                                   timeout_seconds=float(env.get("OPENROUTER_TIMEOUT_S") or 60)))
    except (OSError, ValueError, TypeError, urllib.error.URLError) as exc:
        timed_out = "timeout" in str(exc).lower() or "timed out" in str(exc).lower()
        return _provider_error(provider, "provider_request_failed", provider_message=type(exc).__name__,
                               diagnostic=request_diagnostic(provider=provider, operation="chat_completion",
                                                             endpoint=base, outcome="failed", timeout_seconds=float(env.get("OPENROUTER_TIMEOUT_S") or 60),
                                                             timed_out=timed_out, exc=exc,
                                                             category="network_timeout" if timed_out else "network_failure"))


def _provider_responses(body: dict[str, Any], env: dict[str, str],
                        http_post: Callable[..., Any] | None = None):
    """Yield normalized responses in configured order; never yields secrets."""
    if http_post:
        try:
            yield "openrouter", http_post(
                str(env.get("OPENROUTER_BASE_URL") or "https://openrouter.ai/api/v1").rstrip("/") +
                "/chat/completions", str(env.get("OPENROUTER_API_KEY") or ""), body, env)
        except Exception as exc:
            timed_out = "timeout" in str(exc).lower() or "timed out" in str(exc).lower()
            yield "openrouter", _provider_error("openrouter", "provider_request_failed",
                                                 diagnostic=request_diagnostic(provider="openrouter",
                                                                               operation="chat_completion", endpoint=None,
                                                                               outcome="failed", exc=exc,
                                                                               timed_out=timed_out,
                                                                               category="network_timeout" if timed_out else "network_failure"))
        return
    for provider in _ai_fallback_order(env):
        if provider == "ia_false":
            break
        if provider not in {"gemini", "groq", "openrouter", "mistral", "sambanova", "github_models"}:
            continue
        # Optional providers are not failures when their key is absent.  Skip
        # them so diagnostics identify the real exhausted provider rather than
        # ending with a misleading ``provider_key_missing`` error.
        if _provider_config(provider, env) is None:
            continue
        response = _call_provider(provider, body, env)
        yield provider, response


def _configured_provider(env: dict[str, str]) -> bool:
    return any(_provider_config(provider, env) for provider in _ai_fallback_order(env)
               if provider != "ia_false")


def _validate_hypotheses(parsed: Any, names: list[str], maximum: int,
                         diagnostics: dict[str, Any]) -> dict[str, Any]:
    raw_items = parsed.get("hypotheses") if isinstance(parsed, dict) else None
    if isinstance(raw_items, list) and not raw_items:
        return {"status": "valid_empty", "error": None, "reason": "provider_returned_empty",
                "hypotheses": [], "count": 0, **diagnostics}
    if not isinstance(raw_items, list) or len(raw_items) > maximum:
        return {"status": "invalid", "error": "hypothesis_schema_invalid", "hypotheses": [], **diagnostics}
    allowed = set(names)
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_items):
        if not isinstance(item, dict):
            return {"status": "invalid", "error": "hypothesis_item_invalid", "hypotheses": [], **diagnostics}
        identifier = str(item.get("id") or f"hypothesis_{index + 1}").strip()
        instruction_names = item.get("instruction_names") or []
        confidence = str(item.get("confidence") or "low").lower()
        if not identifier or identifier in seen:
            return {"status": "invalid", "error": "hypothesis_id_invalid", "hypotheses": [], **diagnostics}
        if not isinstance(instruction_names, list) or not all(name in allowed for name in instruction_names):
            return {"status": "invalid", "error": "hypothesis_instruction_not_in_idl", "hypotheses": [], **diagnostics}
        if confidence not in {"low", "medium", "high"}:
            return {"status": "invalid", "error": "hypothesis_confidence_invalid", "hypotheses": [], **diagnostics}
        seen.add(identifier)
        output.append({"id": identifier, "title": str(item.get("title") or identifier),
                       "surface": str(item.get("surface") or "unknown"),
                       "instruction_names": instruction_names,
                       "preconditions": item.get("preconditions") if isinstance(item.get("preconditions"), list) else [],
                       "expected_observation": str(item.get("expected_observation") or ""),
                       "refutation_criterion": str(item.get("refutation_criterion") or ""),
                       "confidence": confidence, "status": "candidate",
                       "execution": "not_executable_without_adapter_and_fork_evidence"})
    return {"status": "ready", "source": "ai_untrusted_analysis",
            "hypotheses": output, "count": len(output), **diagnostics}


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
    if not isinstance(idl, dict) or not isinstance(idl.get("instructions"), list) or not idl["instructions"]:
        return {"status": "unavailable", "error": "idl_missing_or_empty"}
    if not _configured_provider(env):
        return {"status": "unavailable", "error": "openrouter_api_key_missing"}
    try:
        temperature = float(env.get("OPENROUTER_TEMPERATURE") or 0.2)
        max_tokens = int(env.get("OPENROUTER_MAX_TOKENS") or 4096)
    except (TypeError, ValueError):
        return {"status": "invalid", "error": "openrouter_configuration_invalid"}
    body = {
        "model": env.get("OPENROUTER_MODEL") or "deepseek/deepseek-r1:free",
        "temperature": temperature,
        "max_tokens": max_tokens,
        **_json_mode(env),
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
    attempts = []
    for provider, response in _provider_responses(body, env, http_post=http_post):
        provider_error = _openrouter_response_error(response)
        if provider_error or response.get("status") == "unavailable":
            attempts.append({"provider": provider, "status": "unavailable",
                             "error": (provider_error or response).get("error", "provider_failed"),
                             "diagnostic": (provider_error or response).get("diagnostic") or _ai_response_diagnostic(provider, "provider_error")})
            continue
        content, diagnostics = _response_content(response)
        if not content:
            attempts.append({"provider": provider, "status": "invalid",
                             "error": "openrouter_empty_content", "diagnostic": _ai_response_diagnostic(provider, "invalid_response"),
                             **diagnostics})
            continue
        p3, error = parse_executable_p3(content, idl, accounts)
        if p3:
            return {"status": "ready", "p3": p3, "provider": provider,
                    "provider_attempts": attempts, **diagnostics}
        attempts.append({"provider": provider, "status": "invalid", "error": error,
                         "diagnostic": _ai_response_diagnostic(provider, "schema_validation_failure"), **diagnostics})
    last = attempts[-1] if attempts else {}
    final_status = "unavailable" if attempts and all(item.get("status") == "unavailable" for item in attempts) else ("invalid" if attempts else "unavailable")
    return {"status": final_status,
            "error": last.get("error") or "ai_provider_exhausted",
            "provider_attempts": attempts}


def generate_executable_p3_batch(*, descriptive: dict[str, Any], idl: dict[str, Any],
                                 risk_surface: dict[str, Any],
                                 contract_analysis: dict[str, Any],
                                 accounts: dict[str, Any], env: dict[str, str],
                                 http_post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Ask OpenRouter for bounded exploit candidates; never executes them."""
    if not isinstance(idl, dict) or not isinstance(idl.get("instructions"), list) or not idl["instructions"]:
        return {"status": "unavailable", "error": "idl_missing_or_empty"}
    if not _configured_provider(env):
        return {"status": "unavailable", "error": "openrouter_api_key_missing"}
    try:
        max_exploits = max(1, min(16, int(env.get("OPENROUTER_MAX_EXPLOITS") or 8)))
        temperature = float(env.get("OPENROUTER_TEMPERATURE") or 0.2)
        max_tokens = int(env.get("OPENROUTER_MAX_TOKENS") or 8192)
    except (TypeError, ValueError):
        return {"status": "invalid", "error": "openrouter_configuration_invalid"}
    body = {"model": env.get("OPENROUTER_MODEL") or "deepseek/deepseek-r1:free",
            "temperature": temperature, "max_tokens": max_tokens,
            **_json_mode(env),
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
    attempts = []
    for provider, response in _provider_responses(body, env, http_post=http_post):
        provider_error = _openrouter_response_error(response)
        if provider_error or response.get("status") == "unavailable":
            attempts.append({"provider": provider, "status": "unavailable",
                             "error": (provider_error or response).get("error", "provider_failed"),
                             "diagnostic": (provider_error or response).get("diagnostic") or _ai_response_diagnostic(provider, "provider_error")})
            continue
        content, diagnostics = _response_content(response)
        if not content:
            attempts.append({"provider": provider, "status": "invalid",
                             "error": "openrouter_empty_content", "diagnostic": _ai_response_diagnostic(provider, "invalid_response"),
                             **diagnostics})
            continue
        batch, error = parse_executable_p3_batch(content, idl, accounts, max_exploits=max_exploits)
        if batch:
            return {"status": "ready", "exploits": batch["exploits"], "provider": provider,
                    "provider_attempts": attempts, **diagnostics}
        attempts.append({"provider": provider, "status": "invalid", "error": error,
                         "diagnostic": _ai_response_diagnostic(provider, "schema_validation_failure"), **diagnostics})
    last = attempts[-1] if attempts else {}
    final_status = "unavailable" if attempts and all(item.get("status") == "unavailable" for item in attempts) else ("invalid" if attempts else "unavailable")
    return {"status": final_status,
            "error": last.get("error") or "ai_provider_exhausted", "provider_attempts": attempts}


def generate_security_hypotheses(*, idl: dict[str, Any],
                                 contract_analysis: dict[str, Any],
                                 risk_surface: dict[str, Any],
                                 source_snapshot: dict[str, Any] | None,
                                 env: dict[str, str],
                                 http_post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Generate bounded, non-executable security hypotheses for any IDL."""
    if not isinstance(idl, dict) or not isinstance(idl.get("instructions"), list) or not idl["instructions"]:
        return {"status": "unavailable", "error": "idl_missing_or_empty", "hypotheses": []}
    if not _configured_provider(env):
        return {"status": "unavailable", "error": "openrouter_api_key_missing", "hypotheses": []}
    try:
        maximum = max(1, min(32, int(env.get("OPENROUTER_MAX_HYPOTHESES") or 16)))
        temperature = float(env.get("OPENROUTER_TEMPERATURE") or 0.2)
        max_tokens = int(env.get("OPENROUTER_MAX_TOKENS") or 4096)
    except (TypeError, ValueError):
        return {"status": "invalid", "error": "openrouter_configuration_invalid", "hypotheses": []}
    names = [item.get("name") for item in (idl.get("instructions") or [])
             if isinstance(item, dict) and isinstance(item.get("name"), str)]
    body = {"model": env.get("OPENROUTER_MODEL") or "deepseek/deepseek-r1:free",
            "temperature": temperature, "max_tokens": max_tokens,
            **_json_mode(env),
            "messages": [{"role": "system", "content": (
                "Return JSON only. You are an untrusted security reviewer. "
                "Generate hypotheses and verification checks, never exploit instructions, "
                "accounts, signatures, transactions, or claims of a vulnerability. "
                "Use only instruction names present in the supplied IDL."
            )}, {"role": "user", "content": json.dumps({
                "task": "inventory security hypotheses for this Solana program",
                "idl": idl, "contract_analysis": contract_analysis,
                "risk_surface": risk_surface, "source_snapshot": source_snapshot or {},
                "allowed_instruction_names": names, "max_hypotheses": maximum,
                "required_schema": {"hypotheses": [{"id": "stable-id", "title": "short title",
                    "surface": "oracle_pricing", "instruction_names": ["IDL name"],
                    "preconditions": [], "expected_observation": "state change to measure",
                    "refutation_criterion": "what disproves it", "confidence": "low|medium|high"}]},
            }, ensure_ascii=False)}]}
    attempts = []
    for provider, response in _provider_responses(body, env, http_post=http_post):
        provider_error = _openrouter_response_error(response, hypotheses=True)
        if provider_error or response.get("status") == "unavailable":
            attempts.append({"provider": provider, "status": "unavailable",
                             "error": (provider_error or response).get("error", "provider_failed"),
                             "diagnostic": (provider_error or response).get("diagnostic") or _ai_response_diagnostic(provider, "provider_error")})
            continue
        content, diagnostics = _response_content(response)
        if not content:
            attempts.append({"provider": provider, "status": "invalid",
                             "error": "openrouter_empty_content", "diagnostic": _ai_response_diagnostic(provider, "invalid_response"),
                             **diagnostics})
            continue
        parsed = _json_object(content)
        result = _validate_hypotheses(parsed, names, maximum, diagnostics)
        if result.get("status") in {"ready", "valid_empty"}:
            return {**result, "provider": provider, "provider_attempts": attempts}
        attempts.append({"provider": provider, "status": "invalid",
                         "error": result.get("error", "hypothesis_schema_invalid"),
                         "diagnostic": _ai_response_diagnostic(provider, "schema_validation_failure"), **diagnostics})
    last = attempts[-1] if attempts else {}
    final_status = "unavailable" if attempts and all(item.get("status") == "unavailable" for item in attempts) else ("invalid" if attempts else "unavailable")
    return {"status": final_status,
            "provider": last.get("provider"),
            "error": last.get("error") or "ai_provider_exhausted", "hypotheses": [],
            "provider_attempts": attempts}
