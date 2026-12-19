"""Fail-closed wallet and fork readiness checks.

No private key, seed, token, or remote RPC credential is returned by this
module.  A wallet is accepted only as an external disposable signer for the
local validator and only after every readiness check succeeds.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
SECRET_WORDS = ("api-key=", "apikey=", "token=", "authorization: bearer", "secret", "private", "seed", "keypair")
_INLINE_SECRET_PATTERNS = (
    # Keep the useful endpoint/diagnostic context, but never persist the value.
    (re.compile(r"(?i)(api[-_]?key\s*[:=]\s*)[^&\s,;\"'<>)}\]]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(token\s*[:=]\s*)[^&\s,;\"'<>)}\]]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;\"'<>)}\]]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\b(?:seed|keypair)\s*[:=]\s*)[^\s,;\"'<>)}\]]+"), r"\1[REDACTED]"),
)
SAFE_ENV = {"COMSPEC", "LANG", "LC_ALL", "PATHEXT", "PATH", "SYSTEMROOT", "TEMP", "TMP", "WINDIR",
            "PYTHONHOME", "PYTHONPATH", "PYTHONUNBUFFERED"}


def _b58decode(value: str) -> bytes:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = 0
    for char in value:
        if char not in alphabet:
            raise ValueError("invalid_base58")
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


def _ed25519_public(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed_invalid")
    p = 2**255 - 19
    d = (-121665 * pow(121666, p - 2, p)) % p
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    inv2 = pow(2, p - 2, p)
    x_base, y_base = 15112221349535400772501151409588531511454012693041857206046113283949847762202, 46316835694926478169428394003475163141307993866256225615783033603165251855960
    def add(point_a, point_b):
        x1, y1 = point_a; x2, y2 = point_b
        den_x = pow(1 + d * x1 * x2 * y1 * y2, p - 2, p)
        den_y = pow(1 - d * x1 * x2 * y1 * y2, p - 2, p)
        return ((x1 * y2 + x2 * y1) * den_x % p,
                (y1 * y2 + x1 * x2) * den_y % p)
    result = (0, 1)
    base = (x_base, y_base)
    while scalar:
        if scalar & 1:
            result = add(result, base)
        base = add(base, base)
        scalar >>= 1
    x, y = result
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def redact_secrets(value: Any) -> Any:
    """Recursively redact credentials and key material from audit output."""
    if isinstance(value, dict):
        return {str(key): ("[REDACTED]" if any(word in str(key).lower() for word in SECRET_WORDS)
                           else redact_secrets(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, str):
        lower = value.lower()
        # Preserve the historical scalar redaction for a value that consists
        # only of one labelled secret (e.g. ``token=secret``).
        if re.fullmatch(r"(?i)\s*(?:api[-_]?key|token|seed|keypair)\s*[:=]\s*[^;,&]+", value):
            return "[REDACTED]"
        if re.fullmatch(r"(?i)\s*authorization\s*:\s*bearer\s+[^;,&]+", value):
            return "[REDACTED]"
        redacted = value
        for pattern, replacement in _INLINE_SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        # Provider tokens that are not attached to a labelled URL/query value
        # must still never be emitted as a scalar diagnostic.
        if redacted != value:
            return redacted
        if any(word in lower for word in SECRET_WORDS) or value.startswith("gsk_") or value.startswith("sk-"):
            return "[REDACTED]"
    return value


def _local(url: str | None) -> bool:
    try:
        return (urlparse(str(url or "")).hostname or "").lower() in LOCAL_HOSTS
    except ValueError:
        return False


def _hash_version(script: str | list[str] | None) -> tuple[str | None, str | None]:
    if not script:
        return None, None
    path = Path(script[0] if isinstance(script, list) else shlex.split(str(script))[0])
    try:
        data = path.read_bytes()
    except OSError:
        return None, None
    digest = hashlib.sha256(data).hexdigest()
    text = data.decode("utf-8", "ignore")
    version = None
    for line in text.splitlines():
        if "VERSION" in line.upper() and "=" in line:
            version = line.split("=", 1)[1].strip().strip("'\"")
            break
    return digest, version or "unknown"


class ForkWalletPreflight:
    def __init__(self, *, rpc_url: str, wallet_path: str | None, rpc_call: Callable[..., Any] | None = None,
                 airdrop: Callable[..., Any] | None = None, mainnet_history_checker: Callable[..., Any] | None = None,
                 liquidity_script: str | list[str] | None = None, liquidity_state_checker: Callable[..., Any] | None = None,
                 reset_script: str | list[str] | None = None, snapshot_provider: Callable[..., Any] | None = None,
                 decoder: Callable[..., Any] | None = None, accounts_json: str | dict[str, Any] | None = None,
                 repo_root: str | None = None, timeout_s: float = 60.0):
        self.rpc_url, self.wallet_path, self.rpc_call = rpc_url, wallet_path, rpc_call
        self.airdrop, self.mainnet_history_checker = airdrop, mainnet_history_checker
        self.liquidity_script, self.liquidity_state_checker = liquidity_script, liquidity_state_checker
        self.reset_script, self.snapshot_provider = reset_script, snapshot_provider
        self.decoder, self.accounts_json = decoder, accounts_json
        self.repo_root, self.timeout_s = repo_root, timeout_s

    def _rpc(self, method: str, params: list[Any]) -> Any:
        try:
            return self.rpc_call(method, params) if callable(self.rpc_call) else None
        except Exception:
            return None

    def _load_wallet(self) -> tuple[str | None, str | None]:
        if not isinstance(self.wallet_path, str) or not self.wallet_path:
            return None, "wallet_invalid"
        path = Path(self.wallet_path).expanduser()
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            return None, "wallet_invalid"
        if self.repo_root and _within(resolved, Path(self.repo_root).resolve()):
            return None, "wallet_invalid"
        if resolved.name == ".env" or resolved.suffix in {".env", ".example"}:
            return None, "wallet_invalid"
        allowed_roots = [Path(tempfile.gettempdir()).resolve(), (Path.home() / ".config" / "solana").resolve()]
        if not any(_within(resolved, root) for root in allowed_roots):
            return None, "wallet_invalid"
        try:
            raw = resolved.read_text(encoding="utf-8").strip()
            try:
                parsed = json.loads(raw)
                key_bytes = bytes(parsed) if isinstance(parsed, list) and all(isinstance(x, int) for x in parsed) else None
            except (ValueError, TypeError):
                key_bytes = _b58decode(raw)
        except (OSError, ValueError, TypeError):
            return None, "wallet_invalid"
        if not isinstance(key_bytes, bytes) or len(key_bytes) != 64:
            return None, "wallet_invalid"
        try:
            derived = _ed25519_public(key_bytes[:32])
        except ValueError:
            return None, "wallet_invalid"
        if derived != key_bytes[32:]:
            return None, "wallet_invalid"
        return _b58encode(derived), None

    def _run_script(self, command: str | list[str] | None, extra: list[str] | None = None) -> bool:
        if not command:
            return False
        args = command if isinstance(command, list) else shlex.split(command, posix=os.name != "nt")
        env = {key: value for key, value in os.environ.items() if key in SAFE_ENV}
        env["FORK_RPC_URL"] = self.rpc_url
        try:
            result = subprocess.run([*args, *(extra or [])], env=env, timeout=self.timeout_s,
                                    check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError, ValueError):
            return False

    def _accounts(self) -> tuple[dict[str, Any], str | None]:
        value = self.accounts_json
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (ValueError, TypeError):
                return {}, "layout_invalid"
        if not isinstance(value, dict) or not value:
            return {}, "account_unresolved"
        return value, None

    def run(self, plans: list[dict[str, Any]] | None = None, *, estimated_cost_lamports: int = 0) -> dict[str, Any]:
        checks: dict[str, Any] = {key: False for key in (
            "keypair_valid", "wallet_local_only", "airdrop_confirmed", "balance_sufficient",
            "liquidity_provisioned", "reset_verified", "decoder_ready", "accounts_resolved")}
        blocking: list[str] = []
        wallet_pubkey, error = self._load_wallet()
        checks["keypair_valid"] = error is None
        if error:
            blocking.append(error)
        if not _local(self.rpc_url):
            blocking.append("wallet_not_local")
        elif wallet_pubkey and callable(self.mainnet_history_checker):
            try:
                checks["wallet_local_only"] = not bool(self.mainnet_history_checker(wallet_pubkey))
            except Exception:
                checks["wallet_local_only"] = False
            if not checks["wallet_local_only"]:
                blocking.append("wallet_not_local")
        else:
            blocking.append("wallet_not_local")
        lamports = None
        airdrop_tx = None
        if wallet_pubkey and checks["wallet_local_only"]:
            try:
                airdrop_tx = self.airdrop(wallet_pubkey, self.rpc_url) if callable(self.airdrop) else None
                balance = self._rpc("getBalance", [wallet_pubkey, {"commitment": "confirmed"}])
                lamports = balance.get("value") if isinstance(balance, dict) else None
                checks["airdrop_confirmed"] = bool(airdrop_tx) and isinstance(lamports, int) and lamports > 0
            except Exception:
                checks["airdrop_confirmed"] = False
            if not checks["airdrop_confirmed"]:
                blocking.append("airdrop_failed" if not airdrop_tx else "wallet_empty")
            checks["balance_sufficient"] = isinstance(lamports, int) and lamports >= int(estimated_cost_lamports)
            if not checks["balance_sufficient"]:
                blocking.append("balance_insufficient")
        if callable(self.liquidity_state_checker) and self._run_script(self.liquidity_script):
            checks["liquidity_provisioned"] = bool(self.liquidity_state_checker(self.rpc_url))
        if not checks["liquidity_provisioned"]:
            blocking.append("liquidity_missing")
        initial = self.snapshot_provider(self.rpc_url) if callable(self.snapshot_provider) else None
        if self._run_script(self.reset_script) and callable(self.snapshot_provider):
            final = self.snapshot_provider(self.rpc_url)
            checks["reset_verified"] = bool(initial) and bool(final) and _snapshot_hash(initial) == _snapshot_hash(final)
        if not checks["reset_verified"]:
            blocking.append("reset_missing" if not self.reset_script else "reset_failed")
        accounts, account_error = self._accounts()
        if callable(self.decoder):
            checks["decoder_ready"] = True
            for item in accounts.values():
                address = item.get("address") if isinstance(item, dict) else None
                if not isinstance(address, str):
                    checks["decoder_ready"] = False; blocking.append("layout_invalid"); continue
                info = self._rpc("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
                value = info.get("value") if isinstance(info, dict) else None
                try:
                    if not isinstance(value, dict) or value.get("owner") != item.get("owner"):
                        blocking.append("account_owner_mismatch"); checks["accounts_resolved"] = False; continue
                    if self.decoder(address, value, item) is False:
                        checks["decoder_ready"] = False; blocking.append("layout_invalid")
                except Exception:
                    checks["decoder_ready"] = False; blocking.append("decoder_missing")
        else:
            blocking.append("decoder_missing")
        if account_error:
            blocking.append(account_error)
        if accounts and checks["decoder_ready"] and "account_owner_mismatch" not in blocking:
            checks["accounts_resolved"] = True
        blocking = list(dict.fromkeys(blocking))
        return redact_secrets({"ready": not blocking, "wallet_pubkey": wallet_pubkey,
                               "wallet_balance_lamports": lamports, "airdrop_tx": airdrop_tx,
                               "preconditions": checks, "blocking_reasons": blocking,
                               "accounts_source": "accounts_json" if accounts else None,
                               "liquidity_script_sha256": _hash_version(self.liquidity_script)[0],
                               "liquidity_script_version": _hash_version(self.liquidity_script)[1],
                               "reset_script_sha256": _hash_version(self.reset_script)[0],
                               "reset_script_version": _hash_version(self.reset_script)[1],
                               "reset_verified": checks["reset_verified"]})


def _within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _snapshot_hash(snapshot: Any) -> str | None:
    if not isinstance(snapshot, dict):
        return None
    return hashlib.sha256(json.dumps(redact_secrets(snapshot), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


__all__ = ["ForkWalletPreflight", "redact_secrets"]
