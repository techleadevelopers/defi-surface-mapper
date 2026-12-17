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
            if any(marker in ev_type.upper() for marker in ("PROGRAM", "DEPLOY")):
                pid = (evt.get("programId") or evt.get("program_id")
                       or evt.get("accountData", {}).get("account"))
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
        res = _rpc_call(rpc_url, "getProgramAccounts", [program_id, {
            "encoding": "base64", "dataSlice": {"offset": 0, "length": 0},
            "withContext": True,
        }])
    except Exception:
        return []
    result = res.get("result") or []
    slot = None
    if isinstance(result, dict):
        slot = (result.get("context") or {}).get("slot")
        result = result.get("value") or []
    cands = []
    for acc in result[:limit]:
        cands.append({"kind": "program_account", "id": acc.get("pubkey"),
                      "source": f"launchpad:{program_id}", "slot": slot,
                      "provenance": {"provider": "launchpad", "program_id": program_id,
                                      "method": "getProgramAccounts", "slot": slot}})
    return cands


def discover_from_deploy_events(webhook_file: str) -> list[dict]:
    """Extract newly observed program deployments from deploy-style events."""
    candidates = discover_from_helius_webhook(webhook_file)
    out = []
    for candidate in candidates:
        if candidate.get("kind") == "program":
            candidate = dict(candidate)
            candidate["source"] = "deploy_events"
            candidate["provenance"] = {"provider": "deploy_events", "read_only": True}
            out.append(candidate)
    return out


def discover_from_rpc_program(rpc_url: str, program_id: str, limit: int = 100) -> list[dict]:
    """Discover accounts and executable program accounts owned by a provider.

    This uses the same read-only RPC provider as the launchpad source and does
    not require a preconfigured token list.  Account ownership is retained as
    provenance so callers can decide how strongly to classify a candidate.
    """
    try:
        res = _rpc_call(rpc_url, "getProgramAccounts", [program_id, {
            "encoding": "jsonParsed",
            "dataSlice": {"offset": 0, "length": 0},
            "withContext": True,
        }])
    except Exception:
        return []
    out = []
    result = res.get("result") or []
    slot = None
    if isinstance(result, dict):
        slot = (result.get("context") or {}).get("slot")
        result = result.get("value") or []
    for acc in result[:limit]:
        pubkey = acc.get("pubkey")
        if pubkey:
            out.append({"kind": "program_account", "id": pubkey,
                        "source": f"rpc_owner:{program_id}",
                        "slot": slot,
                        "provenance": {"owner": program_id, "method": "getProgramAccounts",
                                        "slot": slot}})
    return out


def dedupe(cands: list[dict]) -> list[dict]:
    seen: dict[tuple[str, str], dict] = {}
    out = []
    for c in cands:
        key = (c.get("kind"), c.get("id"))
        if not c.get("id"):
            continue
        if key not in seen:
            item = dict(c)
            item["sources"] = [c.get("source", "unknown")]
            item["provenance"] = [c.get("provenance", {"source": c.get("source", "unknown")})]
            seen[key] = item
            out.append(item)
            continue
        item = seen[key]
        source = c.get("source", "unknown")
        if source not in item["sources"]:
            item["sources"].append(source)
        provenance = c.get("provenance", {"source": source})
        if provenance not in item["provenance"]:
            item["provenance"].append(provenance)
    return out


def run_discovery(config: dict, env: dict) -> list[dict]:
    """Aggregate all configured sources into a deduped candidate list."""
    rpc_urls = [env.get("SOLANA_RPC_URL", "")] + [env.get(f"SOLANA_RPC_URL_{i}", "") for i in range(1, 8)]
    rpc_urls = list(dict.fromkeys(url for url in rpc_urls if url))
    all_cands: list[dict] = []
    src_cfg = config.get("phase1", {}).get("discovery", {}).get("sources", [])

    if "helius_webhook" in src_cfg:
        wf = env.get("HELIUS_WEBHOOK_FILE", "webhook_events.jsonl")
        all_cands += discover_from_helius_webhook(wf)
    if "deploy_events" in src_cfg:
        wf = env.get("HELIUS_WEBHOOK_FILE", "webhook_events.jsonl")
        all_cands += discover_from_deploy_events(wf)
    if "dune" in src_cfg:
        all_cands += discover_from_dune(env.get("DUNE_QUERY_ID", ""), env.get("DUNE_API_KEY", ""))
    if "launchpad" in src_cfg and rpc_urls:
        launchpad_ids = [env.get("LAUNCHPAD_PROGRAM_ID", "")]
        launchpad_ids += [item.strip() for item in env.get("LAUNCHPAD_PROGRAM_IDS", "").split(",")]
        for lp_prog in dict.fromkeys(item for item in launchpad_ids if item):
            for rpc_url in rpc_urls:
                all_cands += discover_from_launchpad(rpc_url, lp_prog)
                all_cands += discover_from_rpc_program(rpc_url, lp_prog)

    return dedupe(all_cands)
