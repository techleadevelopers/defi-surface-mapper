"""Discovery Engine — find new mints/programs/pools without a known target.

Sources are pluggable. Each returns raw candidate dicts:
    {"kind": "mint"|"program"|"pool", "id": "...", "source": "..."}
"""
from __future__ import annotations

import json
import os
import base64
from typing import Any

from .source_intel import is_valid_solana_address

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

try:
    import websocket
except ImportError:  # pragma: no cover
    websocket = None


def _rpc_call(rpc_url: str, method: str, params: list) -> dict:
    if requests is None:
        raise RuntimeError("requests not installed")
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    r = requests.post(rpc_url, json=payload, timeout=30)
    r.raise_for_status()
    return r.json()


def _event_text(event: dict[str, Any]) -> str:
    parts = [str(event.get("type", "")), str(event.get("description", ""))]
    parts.extend(str(log) for log in event.get("logs", []) or [])
    for instruction in event.get("instructions", []) or []:
        parts.append(json.dumps(instruction, sort_keys=True))
    return " ".join(parts).lower()


def _event_value(event: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if event.get(key):
            return event[key]
        nested = event.get("accounts") or event.get("accountData") or {}
        if isinstance(nested, dict) and nested.get(key):
            return nested[key]
    for instruction in event.get("instructions", []) or []:
        parsed = instruction.get("parsed") if isinstance(instruction, dict) else None
        info = parsed.get("info", {}) if isinstance(parsed, dict) else {}
        for key in keys:
            if info.get(key):
                return info[key]
            if instruction.get(key):
                return instruction[key]
    return None


def discover_from_creation_event(event: dict[str, Any],
                                pool_program_ids: dict[str, set[str]] | None = None) -> list[dict]:
    """Convert creation/deploy/pool events into common discovery candidates."""
    text = _event_text(event)
    slot = event.get("slot") or event.get("context", {}).get("slot")
    tx = event.get("tx") or event.get("signature") or event.get("transactionSignature")
    base = {"source": "event", "slot": slot, "tx": tx,
            "provenance": {"provider": "event", "slot": slot, "tx": tx}}
    candidates = []
    if "initializemint" in text or "initializemint2" in text:
        mint = _event_value(event, "mint")
        if mint:
            candidates.append({**base, "kind": "mint", "id": mint})
    if "deploywithmaxdatalen" in text:
        program_id = _event_value(event, "programId", "program_id", "program")
        if program_id:
            candidates.append({**base, "kind": "program", "id": program_id})
    pool_markers = ("initializepool", "initialize2", "createpool", "create_pool", "initialize_pool")
    if any(marker in text for marker in pool_markers):
        pool = _event_value(event, "pool", "poolId", "pool_id", "amm", "pair")
        if pool:
            provider = "pool_event"
            program_id = event.get("programId") or event.get("program_id")
            for name, ids in (pool_program_ids or {}).items():
                if program_id in ids:
                    provider = name
                    break
            candidates.append({**base, "kind": "pool", "id": pool,
                               "provenance": {**base["provenance"], "provider": provider,
                                               "owner": program_id}})
    return candidates


def discover_from_incidents(incidents: list[dict[str, Any]], env: dict[str, str] | None = None,
                            resolve_onchain: bool = True) -> list[dict]:
    """Turn cited incident identities into candidates using shared provenance."""
    from .source_intel import incident_to_candidates
    candidates = []
    for incident in incidents:
        candidates.extend(incident_to_candidates(incident, env))
    if not resolve_onchain:
        return candidates
    rpc_urls = []
    if env:
        rpc_urls = [env.get("SOLANA_RPC_URL", "")] + [env.get(f"SOLANA_RPC_URL_{i}", "") for i in range(1, 8)]
    rpc_urls = list(dict.fromkeys(url for url in rpc_urls if url))
    for candidate in candidates:
        for rpc_url in rpc_urls:
            try:
                response = _rpc_call(rpc_url, "getAccountInfo", [candidate["id"], {"encoding": "jsonParsed"}])
                value = (response.get("result") or {}).get("value")
                if not value:
                    continue
                parsed = ((value.get("data") or {}).get("parsed")
                          if isinstance(value.get("data"), dict) else None) or {}
                info = parsed.get("info") or {}
                if value.get("executable"):
                    candidate["kind"] = "program"
                elif parsed.get("type") == "mint" or "decimals" in info:
                    candidate["kind"] = "mint"
                candidate["provenance"] = {**candidate.get("provenance", {}),
                                            "resolution": "onchain",
                                            "rpc": rpc_url,
                                            "owner": value.get("owner"),
                                            "executable": bool(value.get("executable"))}
                break
            except Exception:
                continue
    return candidates


def discover_from_helius_webhook(webhook_file: str,
                                 pool_program_ids: dict[str, set[str]] | None = None) -> list[dict]:
    """Ingest Helius webhook payloads from a JSONL file."""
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
            cands.extend(discover_from_creation_event(evt, pool_program_ids))
            ev_type = evt.get("type", "")
            if "MINT" in ev_type.upper():
                for tok in evt.get("tokenTransfers", []) or []:
                    m = tok.get("mint")
                    if m:
                        cands.append({"kind": "mint", "id": m, "source": "helius_webhook",
                                      "slot": evt.get("slot"), "tx": evt.get("signature")})
            if any(marker in ev_type.upper() for marker in ("PROGRAM", "DEPLOY")):
                pid = (evt.get("programId") or evt.get("program_id")
                       or evt.get("accountData", {}).get("account"))
                if pid:
                    cands.append({"kind": "program", "id": pid, "source": "helius_webhook",
                                  "slot": evt.get("slot"), "tx": evt.get("signature")})
    return cands


def discover_from_logs_subscribe(ws_url: str, pool_program_ids: dict[str, set[str]] | None = None,
                                 max_messages: int = 100, timeout: int = 10) -> list[dict]:
    """Consume a bounded read-only logsSubscribe window when websocket is installed."""
    if websocket is None or not ws_url:
        return []
    candidates = []
    try:
        connection = websocket.create_connection(ws_url, timeout=timeout)
        connection.send(json.dumps({"jsonrpc": "2.0", "id": 1,
                                     "method": "logsSubscribe",
                                     "params": ["all", {"commitment": "confirmed"}]}))
        connection.recv()  # subscription acknowledgement
        for _ in range(max_messages):
            message = json.loads(connection.recv())
            value = ((message.get("params") or {}).get("result") or {}).get("value") or {}
            candidates.extend(discover_from_creation_event({
                "logs": value.get("logs", []), "signature": value.get("signature"),
                "slot": (message.get("params") or {}).get("context", {}).get("slot"),
            }, pool_program_ids))
        connection.close()
    except Exception:
        try:
            connection.close()
        except Exception:
            pass
    return candidates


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
    if not is_valid_solana_address(program_id):
        return [{"kind": "program", "source": "launchpad", "resolution": "unresolved",
                 "resolution_reason": "invalid_program_id",
                 "search_evidence": [{"source": "program_id_validation",
                                      "status": "invalid_program_id"}]}]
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
    if not is_valid_solana_address(program_id):
        return [{"kind": "program", "source": "rpc", "resolution": "unresolved",
                 "resolution_reason": "invalid_program_id",
                 "search_evidence": [{"source": "program_id_validation",
                                      "status": "invalid_program_id"}]}]
    raydium_v4 = program_id == "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"
    config = {"encoding": "base64", "filters": [{"dataSize": 752}],
              "withContext": True} if raydium_v4 else {
        "encoding": "jsonParsed", "dataSlice": {"offset": 0, "length": 0},
        "withContext": True,
    }
    try:
        res = _rpc_call(rpc_url, "getProgramAccounts", [program_id, config])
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
            if raydium_v4:
                data = (acc.get("account") or {}).get("data") or []
                encoded = data[0] if isinstance(data, list) and data else ""
                try:
                    raw = base64.b64decode(encoded, validate=True)
                except (ValueError, TypeError):
                    raw = b""
                fields = (raw[336:368], raw[368:400], raw[400:432],
                          raw[432:464], raw[464:496])
                if len(raw) != 752 or not any(field and any(field) for field in fields):
                    continue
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
        key = (c.get("kind", "incident"), c.get("id") or c.get("reference") or
               c.get("protocol") or c.get("date") or json.dumps(c, sort_keys=True))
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


def run_discovery(config: dict, env: dict, diagnostics: list[dict] | None = None,
                  mode: str = "all", source: str | None = None) -> list[dict]:
    """Aggregate all configured sources into a deduped candidate list."""
    if mode not in {"all", "incident", "new-mints"}:
        raise ValueError(f"unsupported discovery mode: {mode}")
    configured_source = config.get("phase1", {}).get("discovery", {}).get("source", "all")
    source = source or configured_source or "all"
    if source not in {"all", "rpc", "github"}:
        raise ValueError(f"unsupported discovery source: {source}")
    rpc_urls = [env.get("SOLANA_RPC_URL", "")] + [env.get(f"SOLANA_RPC_URL_{i}", "") for i in range(1, 8)]
    rpc_urls = list(dict.fromkeys(url for url in rpc_urls if url))
    all_cands: list[dict] = []
    src_cfg = config.get("phase1", {}).get("discovery", {}).get("sources", [])
    diagnostics = diagnostics if diagnostics is not None else []

    def report(source: str, status: str, found: int = 0, resolved: int = 0,
               error: str | None = None) -> None:
        diagnostics.append({"source": source, "status": status,
                            "items_found": found, "items_resolved": resolved,
                            "error": error})

    pool_program_ids = {
        name: {item.strip() for item in env.get(f"{name.upper()}_PROGRAM_IDS", "").split(",") if item.strip()}
        for name in ("raydium", "orca", "meteora")
    }

    event_mode = mode in {"all", "new-mints"} and source in {"all", "rpc"}
    incident_mode = mode in {"all", "incident"} and source in {"all", "github"}
    seed_mode = mode == "all" and source in {"all", "rpc"}
    event_enabled = event_mode and (mode == "new-mints" or
                                    "helius_webhook" in src_cfg or "events" in src_cfg or
                                    "creation_events" in src_cfg)
    if event_enabled:
        wf = env.get("HELIUS_WEBHOOK_FILE", "webhook_events.jsonl")
        found = discover_from_helius_webhook(wf, pool_program_ids)
        all_cands += found
        report("event", "ok" if found else "empty", len(found), len(found),
               None if found else "no_webhook_events")
    else:
        report("event", "disabled")
    if event_mode and (mode == "new-mints" or "deploy_events" in src_cfg):
        wf = env.get("HELIUS_WEBHOOK_FILE", "webhook_events.jsonl")
        found = discover_from_deploy_events(wf)
        all_cands += found
        report("event", "ok" if found else "empty", len(found), len(found))
    if event_mode and (mode == "new-mints" or "logs_subscribe" in src_cfg):
        ws_url = env.get("HELIUS_LOGS_WS_URL", "")
        if not ws_url and env.get("HELIUS_API_KEY"):
            ws_url = f"wss://mainnet.helius-rpc.com/?api-key={env['HELIUS_API_KEY']}"
        try:
            max_messages = int(env.get("DISCOVERY_LOGS_MAX_MESSAGES", "100") or 100)
            timeout = int(env.get("DISCOVERY_LOGS_TIMEOUT", "10") or 10)
        except ValueError:
            max_messages, timeout = 100, 10
        found = discover_from_logs_subscribe(ws_url, pool_program_ids,
                                             max_messages=max_messages, timeout=timeout)
        all_cands += found
        report("event", "ok" if found else "empty", len(found), len(found))
    if event_mode and rpc_urls:
        for provider, program_ids in pool_program_ids.items():
            for program_id in sorted(program_ids):
                for rpc_url in rpc_urls:
                    found = discover_from_rpc_program(rpc_url, program_id)
                    for candidate in found:
                        candidate["source"] = f"pool_provider:{provider}"
                        candidate["provenance"] = {**candidate.get("provenance", {}),
                                                   "provider": provider, "program_id": program_id,
                                                   "read_only": True}
                    all_cands += found
                    report("rpc_owner", "ok" if found else "empty", len(found), len(found))
    if seed_mode and "dune" in src_cfg:
        found = discover_from_dune(env.get("DUNE_QUERY_ID", ""), env.get("DUNE_API_KEY", ""))
        all_cands += found
        report("dune", "ok" if found else "empty", len(found), len(found))
    elif seed_mode:
        report("dune", "disabled")
    incident_terms = [item.strip() for item in env.get("INCIDENT_DISCOVERY_TERMS", "").split(",") if item.strip()]
    if incident_mode and (mode == "incident" or "incidents" in src_cfg or
                          "incident" in src_cfg or incident_terms):
        from .source_intel import search_incidents
        incident_found = 0
        incident_resolved = 0
        for term in incident_terms:
            incidents = search_incidents(term, config=config, env=env)
            incident_found += len(incidents)
            found = discover_from_incidents(incidents, env, resolve_onchain=source != "github")
            if source == "github":
                from .source_intel import enrich_unresolved_candidate
                # GitHub-only discovery does not execute the runtime cascade;
                # keep the legacy callable shape for integrations that wrap
                # this enrichment hook.
                found = [enrich_unresolved_candidate(item, env, github_only=True)
                         for item in found]
            incident_resolved += sum(1 for item in found
                                     if item.get("id") and item.get("resolution") != "unresolved")
            all_cands += found
        report("incident", "no_resolvable_id" if incident_found and not incident_resolved else
               "ok" if incident_resolved else "empty", incident_found, incident_resolved)
    elif incident_mode:
        report("incident", "disabled")
    if seed_mode and "launchpad" in src_cfg and rpc_urls:
        launchpad_ids = [env.get("LAUNCHPAD_PROGRAM_ID", "")]
        launchpad_ids += [item.strip() for item in env.get("LAUNCHPAD_PROGRAM_IDS", "").split(",")]
        for lp_prog in dict.fromkeys(item for item in launchpad_ids if item):
            for rpc_url in rpc_urls:
                launchpad = discover_from_launchpad(rpc_url, lp_prog)
                owner = discover_from_rpc_program(rpc_url, lp_prog)
                all_cands += launchpad + owner
                report("launchpad", "ok" if launchpad else "empty", len(launchpad), len(launchpad))
                report("rpc_owner", "ok" if owner else "empty", len(owner), len(owner))
    elif seed_mode and "launchpad" not in src_cfg:
        report("launchpad", "disabled")
    elif seed_mode:
        report("launchpad", "rpc_error", error="no_rpc_configured")

    return dedupe(all_cands)
