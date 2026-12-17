"""Entity Resolver — link mint <-> program <-> pool <-> vault <-> protocol."""
from __future__ import annotations

import base64
from typing import Any

from ..models import MintInfo, ProgramInfo, PoolInfo


RAYDIUM_AMM_V4_PROGRAM_ID = "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"


def _base58_encode(value: bytes) -> str:
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(value, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    return alphabet[0] * (len(value) - len(value.lstrip(b"\x00"))) + (encoded or alphabet[0])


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
                                      lamports=int(acc.get("account", {}).get("lamports", 0)),
                                      owner_program=pid))
        except Exception:
            continue
    return pools


def resolve_relationships(rpc_url: str, mints: list[MintInfo], programs: list[ProgramInfo],
                          pools: list[PoolInfo]) -> list[dict[str, Any]]:
    """Return evidence-backed links without treating labels as ownership proof."""
    relationships = []
    program_ids = {p.program_id for p in programs}
    for mint in mints:
        if mint.mint_authority in program_ids:
            relationships.append({"from": mint.mint, "to": mint.mint_authority,
                                  "relation": "mint_authority", "status": "confirmed",
                                  "confidence": 1.0, "basis": "mint account mintAuthority",
                                  "evidence": "direct on-chain authority"})
    for pool in pools:
        relationships.append({"from": pool.account, "to": pool.owner_program,
                              "relation": "pool_candidate", "status": "inferred",
                              "confidence": 0.65, "basis": "program account ownership",
                              "evidence": "returned by getProgramAccounts; pool role not decoded"})
    return relationships


def build_entity(rpc_url: str, mints: list[str], programs: list[dict]) -> dict[str, Any]:
    """Return a raw entity dict ready for source_intel / architecture."""
    mints = [item.get("mint") or item.get("id") for item in (mints or [])
             if isinstance(item, dict)] + [item for item in (mints or []) if isinstance(item, str)]
    programs = [{"id": item} if isinstance(item, str) else item for item in (programs or [])]
    resolved_mints = [resolve_mint(rpc_url, m) for m in mints] if rpc_url else [MintInfo(mint=m) for m in mints]
    resolved_programs = [resolve_program(rpc_url, p["id"], p.get("label")) for p in programs]
    resolved_pools = resolve_pools(rpc_url, [p["id"] for p in programs]) if rpc_url else []
    return {"mints": resolved_mints, "programs": resolved_programs, "pools": resolved_pools,
            "relationships": resolve_relationships(rpc_url, resolved_mints, resolved_programs, resolved_pools)}


def resolve_pool_account(rpc_url: str, pool_account: str,
                         owner_program: str | None = None) -> dict[str, Any]:
    """Decode pool fields from RPC without external source lookups.

    Raydium AMM v4 stores the two token mints at byte offsets 400 and 432.
    The account must contain at least one non-zero vault/mint/lp-mint field;
    zero-filled program accounts are not valid pools and remain unresolved.
    """
    try:
        encoding = "base64" if owner_program == RAYDIUM_AMM_V4_PROGRAM_ID else "jsonParsed"
        response = _rpc(rpc_url, "getAccountInfo", [pool_account, {"encoding": encoding}])
        value = (response.get("result") or {}).get("value") or {}
    except Exception as exc:
        return {"status": "unavailable", "reason": type(exc).__name__, "mints": [],
                "owner": owner_program}
    data = value.get("data") or {}
    owner = value.get("owner") or owner_program
    if owner == RAYDIUM_AMM_V4_PROGRAM_ID and isinstance(data, list) and data:
        try:
            raw = base64.b64decode(data[0], validate=True)
        except (ValueError, TypeError):
            raw = b""
        fields = (raw[336:368], raw[368:400], raw[400:432], raw[432:464], raw[464:496])
        if len(raw) != 752 or not any(field and any(field) for field in fields):
            return {"status": "unresolved", "pool": pool_account, "owner": owner,
                    "mints": [], "evidence": {"source": "getAccountInfo",
                                                 "encoding": "base64", "layout": "raydium_amm_v4",
                                                 "active": False}}
        base_mint = raw[400:432]
        quote_mint = raw[432:464]
        base_vault = raw[336:368]
        quote_vault = raw[368:400]
        mints = [_base58_encode(base_mint), _base58_encode(quote_mint)]
        if any(not field or not any(field) for field in (raw[400:432], raw[432:464])):
            mints = []
        return {"status": "resolved" if len(set(mints)) == 2 else "unresolved",
                "pool": pool_account, "owner": owner, "mints": mints,
                "vaults": [_base58_encode(base_vault), _base58_encode(quote_vault)]
                if all(any(field) for field in (base_vault, quote_vault)) else [],
                "resolution_source": "rpc",
                "evidence": {"source": "getAccountInfo", "encoding": "base64",
                             "layout": "raydium_amm_v4", "base_mint_offset": 400,
                             "quote_mint_offset": 432, "active": True}}
    parsed = data.get("parsed") if isinstance(data, dict) else None
    info = parsed.get("info", {}) if isinstance(parsed, dict) else {}
    def first(*keys):
        for key in keys:
            if info.get(key):
                return info[key]
            if isinstance(data, dict) and data.get(key):
                return data[key]
            if value.get(key):
                return value[key]
        return None
    base_mint = first("baseMint", "base_mint", "tokenA", "token_a", "mintA", "mint_a")
    quote_mint = first("quoteMint", "quote_mint", "tokenB", "token_b", "mintB", "mint_b")
    mints = [mint for mint in (base_mint, quote_mint) if isinstance(mint, str) and mint]
    return {"status": "resolved" if len(set(mints)) >= 2 and owner else "unresolved",
            "pool": pool_account, "owner": owner, "mints": list(dict.fromkeys(mints)),
            "resolution_source": "rpc" if len(set(mints)) >= 2 and owner else None,
            "evidence": {"source": "getAccountInfo", "encoding": "jsonParsed",
                         "pool": pool_account, "owner": owner}}
