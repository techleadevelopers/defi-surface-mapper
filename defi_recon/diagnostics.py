"""Small, credential-safe diagnostics shared by network integrations."""
from __future__ import annotations

import json
import re
import socket
import time
import urllib.error
from typing import Any
from urllib.parse import urlparse, urlunparse


def safe_endpoint(url: str | None) -> str | None:
    """Return an endpoint without query credentials or fragments."""
    if not url:
        return None
    parsed = urlparse(str(url))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))


def endpoint_classification(url: str | None, *, provider: str | None = None) -> str:
    host = (urlparse(str(url or "")).hostname or "").lower()
    if provider:
        return f"ai:{provider}"
    if "helius" in host:
        return "rpc:helius"
    if host in {"api.mainnet-beta.solana.com", "api.devnet.solana.com", "api.testnet.solana.com"}:
        return "rpc:solana"
    if host:
        return f"https:{host}"
    return "unknown"


def error_category(exc: BaseException | None = None, *, http_status: int | None = None,
                   jsonrpc_error: Any = None, malformed: bool = False) -> str:
    if http_status == 429:
        return "rate_limited"
    if http_status is not None and 400 <= http_status < 500:
        return "invalid_request"
    if http_status is not None and http_status >= 500:
        return "provider_outage"
    if malformed:
        return "malformed_response"
    if isinstance(jsonrpc_error, dict):
        code = jsonrpc_error.get("code")
        message = str(jsonrpc_error.get("message") or "").lower()
        if code in {-32600, -32602} or "invalid" in message:
            return "invalid_request"
        compact = message.replace("_", "").replace(" ", "")
        if "not found" in message or "account" in message and "missing" in message or "accountnotfound" in compact:
            return "missing_account"
        return "provider_error"
    if isinstance(exc, (TimeoutError, socket.timeout)) or isinstance(exc, urllib.error.URLError) and "timed out" in str(exc).lower():
        return "network_timeout"
    if isinstance(exc, (ConnectionError, urllib.error.URLError, OSError)):
        return "network_failure"
    return "provider_error"


def error_class(exc: BaseException | None = None, *, http_status: int | None = None,
                jsonrpc_error: Any = None, malformed: bool = False) -> str:
    """Stable, provider-neutral class used by the RPC reliability report."""
    if http_status == 401:
        return "authentication_error"
    if http_status == 403:
        return "forbidden"
    if http_status == 429:
        return "rate_limited"
    if http_status is not None and http_status >= 500:
        return "server_error"
    if malformed:
        return "malformed_response"
    if isinstance(jsonrpc_error, dict):
        code = jsonrpc_error.get("code")
        message = str(jsonrpc_error.get("message") or "").lower()
        if code == -32601 or "method not found" in message or "unsupported method" in message:
            return "unsupported_method"
        if code in {-32600, -32602} or "invalid" in message:
            return "invalid_request"
        if code in {-32005, -32016} or "rate limit" in message or "too many" in message:
            return "rate_limited"
        if "not found" in message or ("account" in message and ("missing" in message or "unknown" in message)):
            return "account_not_found"
        return "server_error"
    if isinstance(exc, (TimeoutError, socket.timeout)) or (
            isinstance(exc, urllib.error.URLError) and "timed out" in str(exc).lower()):
        return "timeout"
    if isinstance(exc, (ConnectionError, urllib.error.URLError, OSError)):
        return "connection_error"
    return "server_error"


def request_diagnostic(*, provider: str, operation: str, endpoint: str | None,
                       outcome: str, retry_count: int = 0, timeout_seconds: float | None = None,
                       timed_out: bool = False, exc: BaseException | None = None,
                       http_status: int | None = None, jsonrpc_error: Any = None,
                       malformed: bool = False, category: str | None = None,
                       elapsed_ms: float | None = None, response_body: Any = None,
                       retry_after_seconds: float | None = None) -> dict[str, Any]:
    canonical_class = error_class(exc, http_status=http_status, jsonrpc_error=jsonrpc_error,
                                  malformed=malformed)
    result: dict[str, Any] = {
        "provider_id": provider,
        "provider": provider,
        "operation": operation,
        "sanitized_endpoint": safe_endpoint(endpoint),
        "endpoint_classification": endpoint_classification(endpoint, provider=provider if provider.startswith("ai") else None),
        "http_status": http_status,
        "error_category": category or error_category(exc, http_status=http_status,
                                                       jsonrpc_error=jsonrpc_error, malformed=malformed),
        "error_class": canonical_class,
        "retry_count": int(retry_count),
        "timeout_seconds": timeout_seconds,
        "timed_out": bool(timed_out),
        "elapsed_ms": round(float(elapsed_ms), 3) if elapsed_ms is not None else None,
        "final_outcome": outcome,
    }
    if exc is not None:
        result["error_type"] = type(exc).__name__
    if isinstance(jsonrpc_error, dict) and jsonrpc_error.get("code") is not None:
        result["rpc_error_code"] = jsonrpc_error["code"]
        result["rpc_error_message"] = str(jsonrpc_error.get("message") or "")[:240]
    if response_body is not None:
        result["response_body"] = safe_json_error(response_body) or _sanitize_text(str(response_body)[:240])
    if retry_after_seconds is not None:
        result["retry_after_seconds"] = retry_after_seconds
    return result


def rpc_provider_id(url: str | None, configured_name: str | None = None) -> str:
    """Return a stable provider id without including URL credentials."""
    if configured_name:
        return str(configured_name)
    host = (urlparse(str(url or "")).hostname or "unknown").lower()
    if "helius" in host:
        return "helius"
    if host in {"api.mainnet-beta.solana.com", "api.devnet.solana.com", "api.testnet.solana.com"}:
        return "solana_public"
    return host or "unknown"


def safe_json_error(payload: Any) -> str | None:
    if not isinstance(payload, (dict, list)):
        return None
    try:
        return _sanitize_text(json.dumps(payload, ensure_ascii=False)[:240])
    except (TypeError, ValueError):
        return None


def _sanitize_text(value: str) -> str:
    value = re.sub(r"(?i)(api-key|apikey|token)=([^&\s\"']+)", r"\1=REDACTED", value)
    value = re.sub(r"(?i)(authorization\s*:\s*bearer\s+)([^\s\"']+)", r"\1REDACTED", value)
    value = re.sub(r"(?i)(seed|keypair|private[_-]?key)\s*[:=]\s*([^,\s\"']+)", r"\1=REDACTED", value)
    return value
