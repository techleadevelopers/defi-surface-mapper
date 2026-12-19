"""Safe Gemini/Groq configuration and connectivity diagnostic.

The script intentionally prints only key presence, model names, HTTP status,
and redacted provider diagnostics. It never prints credentials or response
headers. Run from the repository root with the project's .env loaded by
python-dotenv (or with variables already exported).
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - useful on a minimal Fly shell
    load_dotenv = None


ROOT = Path(__file__).resolve().parents[1]
if load_dotenv:
    load_dotenv(ROOT / ".env")
else:
    # Keep the diagnostic usable in the minimal runtime image without adding
    # a dependency. Only import simple KEY=value entries; never print values.
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            name = name.strip()
            if name and name not in os.environ:
                os.environ[name] = value.strip().strip("\"'")


def redact(value: object, secrets: list[str]) -> str:
    text = str(value or "")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)(bearer\s+)[^\s,]+", r"\1[REDACTED]", text)
    return text[:320]


def request(method: str, url: str, *, headers: dict[str, str] | None = None,
            payload: dict | None = None, secrets: list[str]) -> tuple[int | None, object, str | None]:
    body = None
    request_headers = {"Accept": "application/json", "User-Agent": "defi-recon-ai-diagnostic/1.0",
                       **(headers or {})}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    try:
        req = urllib.request.Request(url, data=body, headers=request_headers, method=method)
        with urllib.request.urlopen(req, timeout=20) as response:
            raw = response.read(1024 * 1024).decode("utf-8", errors="replace")
            try:
                return response.status, json.loads(raw), None
            except json.JSONDecodeError:
                return response.status, raw, None
    except urllib.error.HTTPError as exc:
        raw = exc.read(1024 * 1024).decode("utf-8", errors="replace")
        try:
            detail: object = json.loads(raw)
        except json.JSONDecodeError:
            detail = raw
        return exc.code, detail, None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, None, redact(getattr(exc, "reason", exc), secrets)


def error_text(payload: object, transport_error: str | None, secrets: list[str]) -> str:
    if transport_error:
        return transport_error
    if isinstance(payload, dict):
        item = payload.get("error")
        if isinstance(item, dict):
            return redact(item.get("message") or item.get("status") or item, secrets)
        return redact(payload.get("message") or payload, secrets)
    return redact(payload, secrets)


def category(status: int | None, payload: object, transport_error: str | None) -> str:
    if transport_error:
        return "network_or_timeout"
    if status in {401, 403}:
        return "authentication_or_permission"
    if status == 404:
        return "endpoint_or_model_not_found"
    if status == 429:
        return "rate_limit_or_quota"
    if status is not None and status >= 500:
        return "provider_outage"
    if status is not None and 200 <= status < 300:
        return "ok"
    return "provider_request_error"


def print_result(provider: str, configured_model: str, status: int | None,
                 payload: object, transport_error: str | None, secrets: list[str]) -> None:
    print(f"[{provider}] completion status={status or 'network_error'} category="
          f"{category(status, payload, transport_error)} model={configured_model}")
    if status is None or status < 200 or status >= 300:
        print(f"[{provider}] diagnostic={error_text(payload, transport_error, secrets)}")


def diagnose_groq(secrets: list[str]) -> None:
    key = os.getenv("GROQ_API_KEY", "").strip()
    model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile").strip()
    base = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/")
    print(f"[groq] key_present={bool(key)} base={base} model={model}")
    if not key:
        return
    headers = {"Authorization": f"Bearer {key}"}
    status, payload, transport = request("GET", f"{base}/models", headers=headers, secrets=secrets)
    model_ids = []
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        model_ids = [item.get("id") for item in payload["data"]
                     if isinstance(item, dict) and isinstance(item.get("id"), str)]
    print(f"[groq] models status={status or 'network_error'} category={category(status, payload, transport)} "
          f"configured_model_listed={model in model_ids} model_count={len(model_ids)}")
    if status is None or status < 200 or status >= 300:
        print(f"[groq] models_diagnostic={error_text(payload, transport, secrets)}")
    status, payload, transport = request(
        "POST", f"{base}/chat/completions", headers=headers,
        payload={"model": model, "messages": [{"role": "user", "content": "Reply with OK."}],
                 "max_tokens": 8}, secrets=secrets)
    print_result("groq", model, status, payload, transport, secrets)


def diagnose_gemini(secrets: list[str]) -> None:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite").strip()
    base = os.getenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
    print(f"[gemini] key_present={bool(key)} base={base} model={model}")
    if not key:
        return
    query = urllib.parse.urlencode({"key": key})
    status, payload, transport = request("GET", f"{base}/models?{query}", secrets=secrets)
    model_names = []
    if isinstance(payload, dict) and isinstance(payload.get("models"), list):
        model_names = [str(item.get("name", "")).removeprefix("models/")
                       for item in payload["models"] if isinstance(item, dict)]
    print(f"[gemini] models status={status or 'network_error'} category={category(status, payload, transport)} "
          f"configured_model_listed={model in model_names} model_count={len(model_names)}")
    if status is None or status < 200 or status >= 300:
        print(f"[gemini] models_diagnostic={error_text(payload, transport, secrets)}")
    endpoint = f"{base}/models/{urllib.parse.quote(model, safe='')}:generateContent?{query}"
    status, payload, transport = request(
        "POST", endpoint,
        payload={"contents": [{"parts": [{"text": "Reply with OK."}]}]}, secrets=secrets)
    print_result("gemini", model, status, payload, transport, secrets)


def main() -> int:
    secrets = [os.getenv(name, "").strip() for name in ("GEMINI_API_KEY", "GROQ_API_KEY")]
    print("AI provider diagnostic (credentials redacted)")
    diagnose_gemini(secrets)
    diagnose_groq(secrets)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
