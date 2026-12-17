"""Read-only temporal snapshots and deterministic state diffs."""
from __future__ import annotations

import base64
import hashlib
import time
from datetime import datetime, timezone
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def _rpc(url: str, method: str, params: list[Any], timeout: int = 15) -> dict[str, Any]:
    if not url or requests is None:
        raise RuntimeError("temporal RPC unavailable")
    response = requests.post(url, json={"jsonrpc": "2.0", "id": 1,
                                        "method": method, "params": params}, timeout=timeout)
    response.raise_for_status()
    return response.json()


def snapshot(accounts: list[str] | dict[str, Any], slot: int | None,
             rpc_url: str | None = None, timeout: int = 15,
             slot_range: int = 0) -> dict[str, Any]:
    """Capture account state without mutating chain state.

    A mapping is accepted for deterministic/offline tests; a list uses
    getAccountInfo when an RPC endpoint is supplied.
    """
    captured_at = datetime.now(timezone.utc).isoformat()
    if isinstance(accounts, dict):
        return {"status": "ok", "slot": slot, "captured_at": captured_at,
                "accounts": accounts, "slot_range": slot_range}
    result: dict[str, Any] = {"status": "ok", "slot": slot,
                              "captured_at": captured_at, "accounts": {},
                              "slot_range": slot_range}
    try:
        for account in accounts:
            response = _rpc(rpc_url or "", "getAccountInfo",
                            [account, {"encoding": "base64"}], timeout)
            value = (response.get("result") or {}).get("value")
            result["accounts"][account] = value
        return result
    except Exception as exc:
        return {**result, "status": "unavailable", "error": type(exc).__name__}


def _find(value: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        for key in keys:
            if key in value:
                return value[key]
        for nested in value.values():
            found = _find(nested, keys)
            if found is not None:
                return found
    if isinstance(value, list):
        for nested in value:
            found = _find(nested, keys)
            if found is not None:
                return found
    return None


def _digest(value: Any) -> str:
    return hashlib.sha256(repr(value).encode()).hexdigest()


def diff_snapshots(prev: dict[str, Any], curr: dict[str, Any], reserve_drop_pct: float = 10.0) -> list[dict[str, Any]]:
    if (prev or {}).get("status") == "unavailable" or (curr or {}).get("status") == "unavailable":
        return [{"type": "unavailable", "status": "unavailable",
                 "reason": (curr or {}).get("error") or (prev or {}).get("error")}]
    anomalies: list[dict[str, Any]] = []
    previous = (prev or {}).get("accounts", {})
    current = (curr or {}).get("accounts", {})
    for account in sorted(set(previous) | set(current)):
        old, new = previous.get(account), current.get(account)
        old_authority = _find(old, ("upgrade_authority", "authority"))
        new_authority = _find(new, ("upgrade_authority", "authority"))
        if old_authority != new_authority and old_authority is not None and new_authority is not None:
            anomalies.append({"type": "upgrade_authority_changed", "account": account,
                              "from": old_authority, "to": new_authority})
        old_oracle = _find(old, ("oracle", "oracle_address"))
        new_oracle = _find(new, ("oracle", "oracle_address"))
        if old_oracle != new_oracle and old_oracle is not None and new_oracle is not None:
            anomalies.append({"type": "oracle_changed", "account": account,
                              "from": old_oracle, "to": new_oracle})
        old_reserve = _find(old, ("reserve", "reserve_amount", "liquidity"))
        new_reserve = _find(new, ("reserve", "reserve_amount", "liquidity"))
        if isinstance(old_reserve, (int, float)) and isinstance(new_reserve, (int, float)) and old_reserve > 0:
            drop = ((old_reserve - new_reserve) / old_reserve) * 100
            if drop >= reserve_drop_pct:
                anomalies.append({"type": "reserve_dropped_pct", "account": account,
                                  "from": old_reserve, "to": new_reserve, "drop_pct": round(drop, 3)})
        old_config = _find(old, ("config", "configuration"))
        new_config = _find(new, ("config", "configuration"))
        if old_config is not None and new_config is not None and _digest(old_config) != _digest(new_config):
            anomalies.append({"type": "config_changed", "account": account})
    return anomalies


def state_freshness(current: dict[str, Any], current_slot: int | None = None) -> dict[str, Any]:
    if (current or {}).get("status") == "unavailable":
        return {"status": "unavailable", "age_slots": None,
                "captured_at": current.get("captured_at")}
    slot = current.get("slot")
    return {"status": "observed", "last_snapshot_slot": slot,
            "age_slots": (current_slot - slot) if current_slot is not None and slot is not None else None,
            "captured_at": current.get("captured_at")}
