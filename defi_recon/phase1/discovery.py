"""Discovery Engine — find new mints/programs/pools without a known target.

Sources are pluggable. Each returns raw candidate dicts:
    {"kind": "mint"|"program"|"pool", "id": "...", "source": "..."}
"""
from __future__ import annotations

import json
import os
from typing import Any

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def _rpc_call(rpc_url: str, method: str, params: list) -> dict:
    if requests is None:
        raise RuntimeError("requests not installed")
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    r = requests.post(rpc_url, json=payload, timeout=30)
    r.raise_for_status()
    return r.json()


def discover_from_helius_webhook(webhook_file: str) -> list[dict]:
    """Ingest Helius webhook payloads from a file (one JSON object per line)."""
    cands: list[dict] = []
    if not os.path.exists(webhook_file):
        return cands
    with open(webhook_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev_type = evt.get("type", "")
            if "MINT" in ev_type.upper():
                for tok in evt.get("tokenTransfers", []) or []:
                    m = tok.get("mint")
                    if m:
                        cands.append({"kind": "mint", "id": m, "source": "helius_webhook"})
            if "PROGRAM" in ev_type.upper():
                pid = evt.get("programId") or evt.get("accountData", {}).get("account")
                if pid:
                    cands.append({"kind": "program", "id": pid, "source": "helius_webhook"})
    return cands


def discover_from_dune(query_id: str, api_key: str) -> list[dict]:
    """Optional Dune backfill. Returns [] if key missing or request fails."""
    if not api_key or requests is None:
        return []
    try:
        url = f"https://api.dune.com/api/v1/query/{query_id}/results"
        r = requests.get(url, headers={"X-Dune-API-Key": api_key}, timeout=60)
        r.raise_for_status()
        rows = r.json().get("result", {}).get("rows", [])
    except Exception:
        return []
    cands = []
    for row in rows:
        if row.get("mint"):
            cands.append({"kind": "mint", "id": row["mint"], "source": "dune"})
    return cands


def discover_from_launchpad(rpc_url: str, program_id: str, limit: int = 100) -> list[dict]:
    """List accounts of a known launchpad program (read-only)."""
    try:
        res = _rpc_call(rpc_url, "getProgramAccounts", [program_id, {"encoding": "base64", "dataSlice": {"offset": 0, "length": 0}}])
    except Exception:
        return []
    cands = []
    for acc in res.get("result", [])[:limit]:
        cands.append({"kind": "program_account", "id": acc.get("pubkey"), "source": f"program:{program_id}"})
    return cands


def dedupe(cands: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for c in cands:
        key = (c.get("kind"), c.get("id"))
        if key in seen or not c.get("id"):
            continue
        seen.add(key)
        out.append(c)
    return out


def run_discovery(config: dict, env: dict) -> list[dict]:
    """Aggregate all configured sources into a deduped candidate list."""
    rpc_url = env.get("SOLANA_RPC_URL", "")
    all_cands: list[dict] = []
    src_cfg = config.get("phase1", {}).get("discovery", {}).get("sources", [])

    if "helius_webhook" in src_cfg:
        wf = env.get("HELIUS_WEBHOOK_FILE", "webhook_events.jsonl")
        all_cands += discover_from_helius_webhook(wf)
    if "dune" in src_cfg:
        all_cands += discover_from_dune(env.get("DUNE_QUERY_ID", ""), env.get("DUNE_API_KEY", ""))
    if "launchpad" in src_cfg and rpc_url:
        lp_prog = env.get("LAUNCHPAD_PROGRAM_ID", "")
        if lp_prog:
            all_cands += discover_from_launchpad(rpc_url, lp_prog)

    return dedupe(all_cands)