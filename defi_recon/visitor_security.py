"""Small, dependency-free visitor security layer for the Railway HTTP bridge.

The state is intentionally process-local.  Railway deployments with more than
one replica should put a shared Redis limiter in front of the service; this
module still provides safe defaults and an audit trail for a single replica.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from http.server import BaseHTTPRequestHandler


ROOT = Path(__file__).resolve().parents[1]
_audit_default = (Path(os.environ["RAILWAY_VOLUME_MOUNT_PATH"]) / "visitor_security_audit.jsonl"
                  if os.environ.get("RAILWAY_VOLUME_MOUNT_PATH") else ROOT / "visitor_security_audit.jsonl")
AUDIT_PATH = Path(os.environ.get("VISITOR_AUDIT_LOG", str(_audit_default)))
_LOCK = threading.RLock()
_WINDOWS: dict[str, deque[float]] = defaultdict(deque)
_FAILURES: dict[str, deque[float]] = defaultdict(deque)
_PENALTIES: dict[str, tuple[int, float]] = {}
_IDENTITIES: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
_REVOKED_SESSIONS: set[str] = set()


def _int_env(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


def _hash(value: str) -> str:
    salt = os.environ.get("VISITOR_HASH_SALT", "defi-recon-visitor")
    return hashlib.sha256((salt + value).encode("utf-8", "replace")).hexdigest()[:32]


def _safe_compare(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8", "replace"), right.encode("utf-8", "replace"))


def _audit(event: str, identity: dict[str, Any], **details: Any) -> None:
    record = {
        "event": event,
        "utc": datetime.now(timezone.utc).isoformat(),
        "local": datetime.now().astimezone().isoformat(),
        "ip_hash": identity.get("ip_hash"),
        "fingerprint_hash": identity.get("fingerprint_hash"),
        "route": identity.get("route"),
        **details,
    }
    try:
        AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_PATH.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    except OSError:
        # Security decisions must not turn into a 500 because a log volume is
        # temporarily read-only.  The event remains available on stderr.
        print("[visitor-security] audit_write_failed", record, flush=True)


def client_ip(handler: BaseHTTPRequestHandler) -> str:
    forwarded = handler.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip() or "unknown"
    return handler.headers.get("X-Real-IP") or handler.client_address[0]


def identity_for(handler: BaseHTTPRequestHandler, route: str) -> dict[str, Any]:
    ua = handler.headers.get("User-Agent", "")[:300]
    fingerprint = handler.headers.get("X-Visitor-Fingerprint", "")[:256]
    viewport = handler.headers.get("X-Visitor-Viewport", "")[:32]
    browser = "other"
    for needle, value in (("edg/", "edge"), ("chrome", "chrome"), ("firefox", "firefox"),
                          ("safari", "safari"), ("curl", "bot")):
        if needle in ua.lower():
            browser = value
            break
    device = "mobile" if re.search(r"android|iphone|ipad|mobile", ua, re.I) else "desktop"
    if viewport and viewport.split("x", 1)[0].isdigit() and int(viewport.split("x", 1)[0]) < 700:
        device = "mobile"
    origin = handler.headers.get("Origin") or handler.headers.get("Referer", "")
    return {
        "ip_hash": _hash(client_ip(handler)),
        "fingerprint_hash": _hash(fingerprint) if fingerprint else None,
        "route": route,
        "user_agent": ua,
        "browser": browser,
        "device": device,
        "viewport": viewport,
        "origin": urlparse(origin).netloc[:160] if origin else None,
    }


def _admin_email() -> str:
    return os.environ.get("ADMIN_EMAIL", "admin@example.com").strip().lower()


def _verify_password(password: str, encoded: str) -> bool:
    if not encoded:
        return False
    # Supports common PBKDF2 format: pbkdf2_sha256$iterations$salt$digest.
    parts = encoded.split("$")
    if len(parts) == 4 and parts[0] in {"pbkdf2_sha256", "pbkdf2_sha512"}:
        digest = "sha256" if parts[0].endswith("256") else "sha512"
        try:
            actual = hashlib.pbkdf2_hmac(digest, password.encode(), parts[2].encode(), int(parts[1]))
            return _safe_compare(base64.b64encode(actual).decode(), parts[3]) or \
                _safe_compare(actual.hex(), parts[3])
        except (ValueError, TypeError):
            return False
    if encoded.startswith("sha256$"):
        return _safe_compare(hashlib.sha256(password.encode()).hexdigest(), encoded[7:])
    # crypt supports bcrypt/$2b$ on Railway Linux without adding a dependency.
    try:
        import crypt  # type: ignore
        return _safe_compare(crypt.crypt(password, encoded), encoded)
    except (ImportError, OSError):
        return False


def _session_secret() -> bytes:
    return os.environ.get("AUTH_SECRET", "").encode("utf-8")


def _signed_session(email: str) -> str | None:
    secret = _session_secret()
    if not secret:
        return None
    expires = int(time.time()) + _int_env("ADMIN_SESSION_TTL_SECONDS", 86400)
    nonce = secrets.token_urlsafe(18)
    payload = f"{email.strip().lower()}|{expires}|{nonce}"
    encoded = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
    signature = hmac.new(secret, encoded.encode(), hashlib.sha256).hexdigest()
    return f"{encoded}.{signature}"


def _session_email(token: str) -> str | None:
    secret = _session_secret()
    if not secret or not token or "." not in token:
        return None
    encoded, signature = token.rsplit(".", 1)
    expected = hmac.new(secret, encoded.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
        email, expires, nonce = raw.split("|", 2)
        if not nonce or int(expires) <= time.time():
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    with _LOCK:
        if token in _REVOKED_SESSIONS:
            return None
    return email.lower()


def _bearer(handler: BaseHTTPRequestHandler) -> str:
    header = handler.headers.get("Authorization", "")
    return header[7:].strip() if header.lower().startswith("bearer ") else ""


def admin_login(email: str, password: str, identity: dict[str, Any]) -> tuple[bool, str | None]:
    ok = email.strip().lower() == _admin_email() and _verify_password(
        password, os.environ.get("ADMIN_PASSWORD_HASH", ""))
    with _LOCK:
        if not ok:
            _FAILURES[identity["ip_hash"]].append(time.time())
            _audit("admin_login_failed", identity, reason="invalid_credentials")
            return False, None
        token = _signed_session(email)
        if not token:
            _audit("admin_login_failed", identity, reason="auth_secret_missing")
            return False, None
        _audit("admin_login_success", identity, subject=email.lower())
        return True, token


def is_admin(handler: BaseHTTPRequestHandler) -> bool:
    token = _bearer(handler)
    cookie = handler.headers.get("Cookie", "")
    if not token:
        match = re.search(r"(?:^|;\s*)admin_session=([^;]+)", cookie)
        token = match.group(1) if match else ""
    return _session_email(token) == _admin_email()


def authenticated_email(handler: BaseHTTPRequestHandler) -> str | None:
    token = _bearer(handler)
    if not token:
        match = re.search(r"(?:^|;\s*)admin_session=([^;]+)", handler.headers.get("Cookie", ""))
        token = match.group(1) if match else ""
    return _session_email(token)


def admin_logout(handler: BaseHTTPRequestHandler, identity: dict[str, Any]) -> bool:
    token = _bearer(handler)
    if not token:
        match = re.search(r"(?:^|;\s*)admin_session=([^;]+)", handler.headers.get("Cookie", ""))
        token = match.group(1) if match else ""
    email = _session_email(token)
    if not email:
        return False
    with _LOCK:
        _REVOKED_SESSIONS.add(token)
    _audit("admin_logout", identity, subject=email)
    return True


def _trim(queue: deque[float], now: float, seconds: int) -> None:
    while queue and (queue[0][0] if isinstance(queue[0], tuple) else queue[0]) <= now - seconds:
        queue.popleft()


def guard(handler: BaseHTTPRequestHandler, route: str, *, fork: bool = False) -> tuple[bool, int, dict[str, Any], dict[str, Any]]:
    identity = identity_for(handler, route)
    admin = is_admin(handler)
    now = time.time()
    bearer_hash = _hash(_bearer(handler)) if _bearer(handler) else "none"
    key = identity["ip_hash"] + ":" + str(identity.get("fingerprint_hash") or "none") + ":" + bearer_hash
    with _LOCK:
        identity_queue = _IDENTITIES[key]
        _trim(identity_queue, now, 3600)
        identity_queue.append((now, identity["ip_hash"], identity.get("fingerprint_hash") or "none"))
        penalty = _PENALTIES.get(identity["ip_hash"])
        if penalty and penalty[1] > now and not admin:
            remaining = max(1, int(penalty[1] - now + 0.99))
            _audit("request_blocked", identity, reason="penalty", level=penalty[0], action="block")
            return False, 429, {"ok": False, "error": "temporarily_limited",
                               "message": f"Acesso temporariamente limitado. Tente novamente em {remaining // 60 + (1 if remaining % 60 else 0)} minutos.",
                               "retry_after_seconds": remaining}, identity
        if admin:
            return True, 200, {}, identity
        window = 60
        limit = _int_env("VISITOR_RATE_LIMIT_PER_MINUTE", 20)
        if fork:
            read_route = route.startswith("/api/fork/status/") or route.startswith("/api/fork/evidence/")
            limit = _int_env("FORK_READ_RATE_LIMIT_PER_MINUTE", 120) if read_route else _int_env("FORK_RATE_LIMIT_PER_MINUTE", 5)
        elif handler.headers.get("Authorization", "").lower().startswith("bearer "):
            limit = _int_env("AUTH_RATE_LIMIT_PER_MINUTE", 120)
        # The primary quota is per IP.  The fingerprint is an additional
        # signal, never a way to evade an IP quota by rotating browser state.
        bucket = _WINDOWS[identity["ip_hash"] + (":fork" if fork else ":api")]
        _trim(bucket, now, window)
        if len(bucket) >= limit:
            level = 1 if len(bucket) < limit * 2 else 2
            duration = _int_env("VISITOR_THROTTLE_SECONDS", 30) if level == 1 else _int_env("VISITOR_BLOCK_SECONDS", 300)
            _PENALTIES[identity["ip_hash"]] = (level, now + duration)
            _audit("rate_limit", identity, reason="request_burst", level=level, action="throttle_or_block", limit=limit)
            message = "Muitas tentativas. Aguarde antes de continuar."
            return False, 429, {"ok": False, "error": "rate_limited", "message": message,
                               "retry_after_seconds": duration}, identity
        bucket.append(now)
        # A changing IP/fingerprint pair inside one hour is a useful signal,
        # but does not block a normal visitor by itself.
        variants = {(item[1], item[2]) for item in identity_queue}
        if len(variants) >= _int_env("VISITOR_IDENTITY_VARIANTS_PER_HOUR", 12):
            _audit("suspicious_identity_rotation", identity, reason="ip_or_fingerprint_rotation", variants=len(variants))
    return True, 200, {}, identity


def fork_token_valid(handler: BaseHTTPRequestHandler) -> bool:
    expected = os.environ.get("FORK_TEST_TOKEN", "").strip()
    header = handler.headers.get("Authorization", "")
    return bool(expected and header.lower().startswith("bearer ") and
                _safe_compare(header[7:].strip(), expected))


def audit_event(handler: BaseHTTPRequestHandler, event: str, **details: Any) -> None:
    _audit(event, identity_for(handler, handler.path), subject=authenticated_email(handler) or "anonymous", **details)


def audit_record(route: str, event: str, **details: Any) -> None:
    _audit(event, {"route": route, "ip_hash": None, "fingerprint_hash": None}, **details)
