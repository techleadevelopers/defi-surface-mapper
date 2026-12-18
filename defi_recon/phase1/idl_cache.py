"""Small, inspectable IDL cache keyed by deployed program and reference slot."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .onchain_binding import canonical_hash


def _root(env: dict[str, str]) -> Path:
    return Path(env.get("IDL_CACHE_DIR") or ".cache/idl")


def cache_slot(env: dict[str, str]) -> int | None:
    value = env.get("FORK_SLOT") or env.get("IDL_CACHE_SLOT")
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def load_cached_idl(program_id: str, slot: int | None, env: dict[str, str]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if slot is None:
        return None, None
    directory = _root(env) / str(program_id) / str(slot)
    if not directory.exists():
        return None, None
    ttl = int(env.get("IDL_CACHE_TTL", "86400") or 86400)
    for path in sorted(directory.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
        try:
            if ttl >= 0 and (os.path.getmtime(path) + ttl) < __import__("time").time():
                continue
            value = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(value, dict) and isinstance(value.get("idl"), dict):
                return value["idl"], {"source": "idl_cache", "status": "hit", "path": str(path),
                                      "program_id": program_id, "slot": slot, "idl_hash": value.get("idl_hash")}
        except (OSError, ValueError, TypeError):
            continue
    return None, None


def store_cached_idl(program_id: str, slot: int | None, idl: dict[str, Any], env: dict[str, str]) -> dict[str, Any] | None:
    if slot is None or not isinstance(idl, dict):
        return None
    digest = canonical_hash(idl)
    path = _root(env) / str(program_id) / str(slot) / f"{digest}.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"program_id": program_id, "slot": slot,
                                    "idl_hash": digest, "idl": idl}, sort_keys=True), encoding="utf-8")
    except OSError:
        return None
    return {"source": "idl_cache", "status": "stored", "path": str(path),
            "program_id": program_id, "slot": slot, "idl_hash": digest}
