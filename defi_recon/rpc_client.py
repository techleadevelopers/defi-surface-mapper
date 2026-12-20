"""Credential-safe, read-only Solana RPC transport and provider health checks."""
from __future__ import annotations

import random
import time
from typing import Any, Callable

from .diagnostics import error_class, request_diagnostic, rpc_provider_id, safe_endpoint

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


TRANSIENT_CLASSES = {"rate_limited", "server_error", "timeout", "connection_error"}


def configured_rpc_sources(env: dict[str, str] | None, *, include_public: bool = False) -> list[dict[str, Any]]:
    """Resolve primary, secondary and optional diagnostic-public RPCs in order."""
    env = env or {}
    sources: list[dict[str, Any]] = []
    names = [("primary", "SOLANA_RPC_URL")] + [
        (f"secondary_{index}", f"SOLANA_RPC_URL_{index}") for index in range(1, 8)]
    # URL uniqueness is not provider independence. Two Helius URLs (or the
    # same provider with different query strings) are one provider for
    # failover/health accounting and must not be counted twice.
    seen_urls: set[str] = set()
    seen_providers: set[str] = set()
    for role, variable in names:
        url = str(env.get(variable) or "").strip()
        provider = rpc_provider_id(url) if url else ""
        if not url or url in seen_urls or provider in seen_providers:
            continue
        seen_urls.add(url)
        seen_providers.add(provider)
        sources.append({"role": role, "name": provider, "provider_id": provider,
                        "env_var": variable, "url": url, "read_only": True,
                        "endpoint": safe_endpoint(url), "independence_key": provider})
    if include_public:
        url = str(env.get("SOLANA_RPC_PUBLIC_URL") or "").strip()
        provider = rpc_provider_id(url) if url else ""
        if url and url not in seen_urls and provider not in seen_providers:
            sources.append({"role": "public_diagnostic", "name": provider,
                            "provider_id": provider, "env_var": "SOLANA_RPC_PUBLIC_URL",
                            "url": url, "read_only": True, "endpoint": safe_endpoint(url),
                            "independence_key": provider})
    return sources


def _retry_after(response: Any) -> float | None:
    value = getattr(response, "headers", {}).get("Retry-After") if getattr(response, "headers", None) else None
    try:
        return max(0.0, float(value)) if value is not None else None
    except (TypeError, ValueError):
        return None


def rpc_request(source: dict[str, Any], operation: str, params: list[Any] | None = None,
                *, timeout: float = 30.0, max_retries: int = 2,
                sleep: Callable[[float], None] | None = None,
                post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Perform a JSON-RPC read with bounded retry and a diagnostic per attempt."""
    if requests is None and post is None:
        return {"ok": False, "result": None, "diagnostics": [request_diagnostic(
            provider=str(source.get("provider_id") or source.get("name") or "unknown"),
            operation=operation, endpoint=source.get("url"), outcome="not_attempted",
            category="connection_error")], "source": source}
    sender = post or requests.post
    public_source = {key: value for key, value in source.items() if key != "url"}
    public_source["endpoint"] = safe_endpoint(source.get("url"))
    payload = {"jsonrpc": "2.0", "id": 1, "method": operation, "params": params or []}
    diagnostics: list[dict[str, Any]] = []
    sleep = sleep or time.sleep
    for attempt in range(max(0, int(max_retries)) + 1):
        started = time.monotonic()
        response = None
        try:
            response = sender(source["url"], json=payload, timeout=timeout)
            status = getattr(response, "status_code", None)
            if hasattr(response, "raise_for_status"):
                response.raise_for_status()
            try:
                body = response.json()
            except (TypeError, ValueError) as exc:
                diagnostic = request_diagnostic(
                    provider=str(source.get("provider_id") or source.get("name") or "unknown"),
                    operation=operation, endpoint=source.get("url"), outcome="failed",
                    retry_count=attempt, timeout_seconds=timeout, http_status=status,
                    exc=exc, malformed=True, elapsed_ms=(time.monotonic() - started) * 1000)
                diagnostics.append(diagnostic)
                return {"ok": False, "result": None, "diagnostics": diagnostics, "source": public_source}
            if not isinstance(body, dict):
                diagnostics.append(request_diagnostic(
                    provider=str(source.get("provider_id") or source.get("name") or "unknown"),
                    operation=operation, endpoint=source.get("url"), outcome="failed",
                    retry_count=attempt, timeout_seconds=timeout, http_status=status,
                    malformed=True, response_body=body, elapsed_ms=(time.monotonic() - started) * 1000))
                return {"ok": False, "result": None, "diagnostics": diagnostics, "source": public_source}
            if "error" in body:
                rpc_error = body.get("error")
                category = error_class(jsonrpc_error=rpc_error)
                diagnostics.append(request_diagnostic(
                    provider=str(source.get("provider_id") or source.get("name") or "unknown"),
                    operation=operation, endpoint=source.get("url"), outcome="failed",
                    retry_count=attempt, timeout_seconds=timeout, http_status=status,
                    jsonrpc_error=rpc_error, response_body=rpc_error,
                    elapsed_ms=(time.monotonic() - started) * 1000))
                if category in TRANSIENT_CLASSES and attempt < max_retries:
                    sleep(min(5.0, 0.25 * (2 ** attempt)) + random.uniform(0, 0.1))
                    continue
                return {"ok": False, "result": None, "rpc_error": rpc_error,
                        "diagnostics": diagnostics, "source": public_source}
            diagnostics.append(request_diagnostic(
                provider=str(source.get("provider_id") or source.get("name") or "unknown"),
                operation=operation, endpoint=source.get("url"), outcome="success",
                retry_count=attempt, timeout_seconds=timeout, http_status=status,
                category="none", response_body=None,
                elapsed_ms=(time.monotonic() - started) * 1000))
            return {"ok": True, "result": body.get("result"), "payload": body,
                    "diagnostics": diagnostics, "source": public_source}
        except Exception as exc:
            status = getattr(response, "status_code", None)
            retry_after = _retry_after(response) if status == 429 else None
            category = error_class(exc, http_status=status)
            body = None
            if response is not None:
                try:
                    body = response.json()
                except Exception:
                    body = getattr(response, "text", None)
            diagnostics.append(request_diagnostic(
                provider=str(source.get("provider_id") or source.get("name") or "unknown"),
                operation=operation, endpoint=source.get("url"), outcome="failed",
                retry_count=attempt, timeout_seconds=timeout, http_status=status,
                exc=exc, timed_out=category == "timeout", retry_after_seconds=retry_after,
                response_body=body,
                elapsed_ms=(time.monotonic() - started) * 1000))
            if category in TRANSIENT_CLASSES and attempt < max_retries:
                delay = retry_after if retry_after is not None else min(5.0, 0.25 * (2 ** attempt)) + random.uniform(0, 0.1)
                sleep(delay)
                continue
            return {"ok": False, "result": None, "diagnostics": diagnostics,
                    "source": public_source}
    return {"ok": False, "result": None, "diagnostics": diagnostics, "source": public_source}


def read_with_failover(sources: list[dict[str, Any]], operation: str, params: list[Any] | None = None,
                       *, timeout: float = 30.0, max_retries: int = 2,
                       sleep: Callable[[float], None] | None = None,
                       post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Fail over only after a transient/provider-specific failure."""
    all_diagnostics: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    for index, source in enumerate(sources):
        result = rpc_request(source, operation, params, timeout=timeout, max_retries=max_retries,
                             sleep=sleep, post=post)
        all_diagnostics.extend(result.get("diagnostics") or [])
        if result.get("ok"):
            decisions.append({"from": source.get("role"), "to": source.get("role"), "reason": "success"})
            return {**result, "diagnostics": all_diagnostics, "failover_decisions": decisions,
                    "selected_source": source}
        final = (result.get("diagnostics") or [{}])[-1]
        category = final.get("error_class")
        if index + 1 < len(sources) and category in TRANSIENT_CLASSES:
            decisions.append({"from": source.get("role"), "to": sources[index + 1].get("role"),
                              "reason": category})
            continue
        decisions.append({"from": source.get("role"), "to": None, "reason": category or "non_transient_failure"})
        return {**result, "diagnostics": all_diagnostics, "failover_decisions": decisions}
    return {"ok": False, "result": None, "diagnostics": all_diagnostics,
            "failover_decisions": decisions}


def provider_health(env: dict[str, str] | None, program_id: str | None = None,
                    *, sources: list[dict[str, Any]] | None = None,
                    max_retries: int = 2, sleep: Callable[[float], None] | None = None,
                    post: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Run identical read-only probes and report provider/slot/account provenance."""
    sources = sources or configured_rpc_sources(env)
    checks: list[dict[str, Any]] = []
    methods = [("getVersion", []), ("getHealth", []), ("getSlot", [])]
    if program_id:
        methods.extend([
            ("getAccountInfo", [program_id, {"encoding": "base64"}]),
            ("getProgramAccounts", [program_id, {"encoding": "base64", "dataSlice": {"offset": 0, "length": 0}}]),
        ])
    for source in sources:
        for operation, params in methods:
            result = rpc_request(source, operation, params, max_retries=max_retries, sleep=sleep, post=post)
            checks.append({"provider_id": source.get("provider_id"), "role": source.get("role"),
                           "operation": operation, "ok": result.get("ok"),
                           "slot": result.get("result", {}).get("context", {}).get("slot")
                           if isinstance(result.get("result"), dict) else result.get("result") if operation == "getSlot" else None,
                           "account_exists": ((result.get("result") or {}).get("value") is not None)
                           if operation == "getAccountInfo" and isinstance(result.get("result"), dict) else None,
                           "diagnostics": result.get("diagnostics", [])})
    by_provider: dict[str, Any] = {}
    for item in checks:
        by_provider.setdefault(item["provider_id"], []).append(item)
    slots = [item["slot"] for item in checks if item["operation"] == "getSlot" and isinstance(item["slot"], int)]
    return {"sources": [{key: value for key, value in source.items() if key != "url"} for source in sources],
            "checks": checks, "providers": by_provider,
            "slot_comparison": {"slots": slots, "fresh": len(set(slots)) <= 1 if slots else False,
                                 "max_slot": max(slots) if slots else None,
                                 "min_slot": min(slots) if slots else None}}
