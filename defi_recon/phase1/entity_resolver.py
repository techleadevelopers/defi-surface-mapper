"""Entity Resolver — link mint <-> program <-> pool <-> vault <-> protocol."""
from __future__ import annotations

from typing import Any

from ..models import MintInfo, ProgramInfo, PoolInfo


def _rpc(rpc_url: str, method: str, params: list) -> dict:
    import requests
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    r = requests.post(rpc_url, json=payload, timeout=30)
    r.raise_for_status()
    return r.json()


def resolve_mint(rpc_url: str, mint: str) -> MintInfo:
    """Fetch mint account and map authority fields."""
    info = MintInfo(mint=mint)
    try:
        res = _rpc(rpc_url, "getAccountInfo", [mint, {"encoding": "jsonParsed"}])
        val = (res.get("result", {}) or {}).get("value") or {}
        data = val.get("data", {})
        parsed = data.get("parsed", {}) if isinstance(data, dict) else {}
        pinfo = parsed.get("info", {})
        info.mint_authority = pinfo.get("mintAuthority")
        info.freeze_authority = pinfo.get("freezeAuthority")
        info.decimals = pinfo.get("decimals")
        owner = val.get("owner")
        if owner and "TokenzQd" in owner:
            info.token2022 = True
    except Exception:
        pass
    return info


def resolve_program(rpc_url: str, program_id: str, label: str | None = None) -> ProgramInfo:
    """Program verification is looked up in Phase1 source_intel; here we
    just record the program id and label."""
    return ProgramInfo(program_id=program_id, label=label, verified_source=False)


def resolve_pools(rpc_url: str, program_ids: list[str], limit: int = 50) -> list[PoolInfo]:
    pools: list[PoolInfo] = []
    for pid in program_ids:
        try:
            res = _rpc(rpc_url, "getProgramAccounts", [pid, {"encoding": "base64", "dataSlice": {"offset": 0, "length": 0}}])
            for acc in (res.get("result") or [])[:limit]:
                pools.append(PoolInfo(account=acc.get("pubkey"), type="program_account",
                                      lamports=int(acc.get("account", {}).get("lamports", 0))))
        except Exception:
            continue
    return pools


def build_entity(rpc_url: str, mints: list[str], programs: list[dict]) -> dict[str, Any]:
    """Return a raw entity dict ready for source_intel / architecture."""
    return {
        "mints": [resolve_mint(rpc_url, m) for m in mints] if rpc_url else [MintInfo(mint=m) for m in mints],
        "programs": [resolve_program(rpc_url, p["id"], p.get("label")) for p in programs],
        "pools": resolve_pools(rpc_url, [p["id"] for p in programs]) if rpc_url else [],
    }