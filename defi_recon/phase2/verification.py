"""Independent checks for phase-2 observations.

The verifier is deliberately conservative. It annotates evidence and never
turns an unavailable or fallback-only observation into a confirmed finding.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..phase1.source_intel import (
    build_documented_vulnerabilities,
    incident_provider_log,
    search_incidents,
)
from ..evidence import evidence_intelligence

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        text = str(value)
        if len(text) == 7:
            text += "-01"
        if len(text) == 10:
            text += "T00:00:00+00:00"
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def check_freshness(timestamp: Any, max_age_seconds: int | None = None) -> dict[str, Any]:
    parsed = _parse_timestamp(timestamp)
    if parsed is None:
        return {"check": "freshness", "status": "unverified", "reason": "missing_or_invalid_timestamp"}
    age_days = max(0, (datetime.now(timezone.utc).date() - parsed.date()).days)
    result = {"check": "freshness", "status": "observed", "age_days": age_days}
    if max_age_seconds is not None:
        result["status"] = "fresh" if age_days * 86400 <= max_age_seconds else "stale"
    return result


def check_economic_quantity(observation: dict[str, Any]) -> dict[str, Any]:
    left = observation.get("left_quantity")
    right = observation.get("right_quantity")
    left_unit = observation.get("left_unit")
    right_unit = observation.get("right_unit")
    if left is None or right is None or not left_unit or not right_unit:
        return {"check": "economic_quantity", "status": "unverified",
                "reason": "quantity_or_unit_missing"}
    if left_unit != right_unit:
        return {"check": "economic_quantity", "status": "contradictory",
                "reason": "different_units", "left_unit": left_unit, "right_unit": right_unit}
    return {"check": "economic_quantity", "status": "comparable",
            "same_unit": True, "left": left, "right": right}


def check_update_rules(observation: dict[str, Any]) -> dict[str, Any]:
    documented = observation.get("documented_update_rule")
    observed = observation.get("observed_update_rule")
    if not documented or not observed:
        return {"check": "update_rule", "status": "unverified",
                "reason": "documented_or_observed_rule_missing"}
    return {"check": "update_rule", "status": "consistent" if documented == observed else "contradictory",
            "documented": documented, "observed": observed}


def invariant_share_rate(total_assets: int | float, total_shares: int | float,
                         rate: int | float) -> dict[str, Any]:
    if total_shares <= 0:
        return {"invariant": "share_rate", "status": "unverified", "reason": "non_positive_shares"}
    expected = total_assets / total_shares
    return {"invariant": "share_rate", "status": "pass" if expected == rate else "fail",
            "expected": expected, "observed": rate}


def invariant_liquidity(reserves: int | float, liabilities: int | float,
                        reported: int | float) -> dict[str, Any]:
    expected = reserves - liabilities
    return {"invariant": "liquidity", "status": "pass" if expected == reported else "fail",
            "expected": expected, "observed": reported}


def _source_check(source: dict[str, Any], role: str) -> dict[str, Any]:
    result = dict(source)
    result["role"] = role
    result["status"] = source.get("status", "unverified")
    result.setdefault("direct_evidence", False)
    return result


def read_only_rpc(source: dict[str, Any], method: str = "getSlot",
                  params: list | None = None) -> dict[str, Any]:
    """Query one configured source without mutating chain state."""
    if requests is None or not source.get("url") or source.get("read_only") is False:
        return {"source": source.get("name", "unknown"), "status": "unverified",
                "reason": "source_unavailable_or_not_read_only"}
    try:
        response = requests.post(source["url"], json={"jsonrpc": "2.0", "id": 1,
                                                        "method": method, "params": params or []}, timeout=30)
        response.raise_for_status()
        payload = response.json()
        if "error" in payload:
            return {"source": source.get("name", "unknown"), "status": "failed",
                    "error": payload["error"]}
        return {"source": source.get("name", "unknown"), "status": "observed",
                "method": method, "result": payload.get("result"), "direct_evidence": True}
    except Exception as exc:
        return {"source": source.get("name", "unknown"), "status": "failed",
                "error_type": type(exc).__name__}


def collect_source_evidence(sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results = []
    seen = set()
    for source in sources:
        identity = (source.get("url") or source.get("name") or "").strip().lower()
        if identity and identity in seen:
            results.append({"source": source.get("name", "unknown"), "status": "duplicate",
                            "reason": "duplicate_independent_source", "independent": False})
            continue
        if identity:
            seen.add(identity)
        result = read_only_rpc(source, source.get("method", "getSlot"), source.get("params", []))
        result["fallback"] = bool(source.get("fallback"))
        results.append(result)
    return results


def check_onchain_observation(record: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    """Read pool/vault accounts and compare direct observations with risk_surface.

    An account read alone is not proof that a detector is exploitable. Explicit
    expected observations in risk_surface can produce confirmed_onchain;
    otherwise a matching case remains inferred_from_case. RPC errors are
    returned as unavailable and never clear an existing finding.
    """
    env = env or {}
    rpc_urls = [env.get("SOLANA_RPC_URL", "")]
    rpc_urls.extend(env.get(f"SOLANA_RPC_URL_{index}", "") for index in range(1, 8))
    rpc_urls = list(dict.fromkeys(url for url in rpc_urls if url))
    pools = record.get("pools") or []
    addresses = []
    for pool in pools:
        if isinstance(pool, str):
            addresses.append(pool)
        elif isinstance(pool, dict):
            address = pool.get("account") or pool.get("address") or pool.get("vault")
            if address:
                addresses.append(address)
    addresses.extend(record.get("pool_accounts") or [])
    addresses = list(dict.fromkeys(addresses))
    if not rpc_urls or not addresses or requests is None:
        return {"check": "onchain_observation", "status": "unavailable",
                "reason": "rpc_or_pool_account_unavailable", "attempted_rpcs": rpc_urls,
                "preserved_finding": True}
    observed = []
    attempted_rpcs = []
    for address in addresses:
        last_error = None
        for rpc_url in rpc_urls:
            attempted_rpcs.append(rpc_url)
            try:
                response = requests.post(
                    rpc_url,
                    json={"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
                          "params": [address, {"encoding": "jsonParsed"}]},
                    timeout=30,
                )
                response.raise_for_status()
                payload = response.json()
                if "error" in payload:
                    raise RuntimeError(str(payload["error"]))
                value = (payload.get("result") or {}).get("value")
                observed.append({"address": address, "exists": value is not None,
                                 "owner": (value or {}).get("owner"),
                                 "lamports": (value or {}).get("lamports"),
                                 "rpc": rpc_url})
                break
            except Exception as exc:
                last_error = exc
        else:
            return {"check": "onchain_observation", "status": "unavailable",
                    "reason": "rpc_request_failed", "error_type": type(last_error).__name__,
                    "address": address, "attempted_rpcs": attempted_rpcs,
                    "preserved_finding": True}
    risk_surface = record.get("risk_surface") or {}
    expected = risk_surface.get("onchain_observation") or {}
    expected_accounts = set(expected.get("accounts") or [])
    observed_addresses = {item["address"] for item in observed if item["exists"]}
    matches_account = not expected_accounts or expected_accounts.issubset(observed_addresses)
    active = []
    if risk_surface.get("cache_window"):
        active.append(f"cache_window:{risk_surface['cache_window']}")
    if len(risk_surface.get("price_sources") or []) > 1:
        active.append(f"price_sources:{len(risk_surface['price_sources'])}")
    expected_surface = set(expected.get("matched_risk_surface") or [])
    matches_surface = not expected_surface or expected_surface.issubset(set(active))
    status = "confirmed_onchain" if expected and matches_account and matches_surface else "inferred_from_case"
    return {"check": "onchain_observation", "status": status, "accounts": observed,
            "attempted_rpcs": attempted_rpcs, "matched_risk_surface": active,
            "direct_evidence": status == "confirmed_onchain"}


def verify_finding(record: dict[str, Any], evidence: list[dict[str, Any]],
                   env: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Recheck existing observations using supplied independent evidence.

    Case files may provide ``independent_evidence`` and ``fallback_evidence``.
    A primary failure causes fallback to be attempted, but fallback remains
    explicitly unverified unless it contains direct evidence and agrees with
    the original observation.
    """
    verification: list[dict[str, Any]] = []
    env = env or {}
    # P2 is provenance analysis.  It may improve evidence quality and expose
    # conflicts, but it is intentionally separate from phase-2 promotion.
    intelligence = evidence_intelligence(
        [item for item in (record.get("search_evidence") or [])
         if isinstance(item, dict)] +
        [item for item in evidence if isinstance(item, dict)]
    )
    anomalies = record.get("temporal_anomalies") or []
    intelligence["reassessment_required"] = any(
        isinstance(item, dict) and item.get("type") in {
            "upgrade_authority_changed", "bytecode_changed", "program_changed",
        }
        for item in anomalies
    )
    record["evidence_intelligence"] = intelligence
    if env:
        term = record.get("protocol_id") or record.get("id") or ""
        provider_results = search_incidents(term, config=record.get("config"), env=env)
        existing_news = record.get("news") or []
        record["news"] = existing_news + [item for item in provider_results if item not in existing_news]
        record["incident_providers"] = incident_provider_log(term, config=record.get("config"), env=env)
    else:
        record.setdefault("incident_providers", [])
    documented = build_documented_vulnerabilities(record)
    record["documented_vulnerabilities"] = documented
    record["unverified_mentions"] = [item for item in documented
                                      if item.get("status") == "unverified"]
    contradictions: list[dict[str, Any]] = []
    verified_documents = [item for item in documented if item.get("status") != "unverified"]
    for index, vulnerability in enumerate(verified_documents):
        item = {"check": "documented_vulnerability", "status": vulnerability["status"],
                             "evidence_status": vulnerability["evidence_status"],
                             "confirmation": vulnerability["confirmation"],
                             "contradiction": vulnerability["contradiction"],
                             "matched_risk_surface": vulnerability["matched_risk_surface"],
                             "vulnerability_index": index, "checks": []}
        if vulnerability["contradiction"]:
            contradiction = {"type": "documented_vs_detector",
                             "reason": "audit says fixed, on-chain still shows pattern",
                             "matched_risk_surface": vulnerability["matched_risk_surface"]}
            contradictions.append(contradiction)
            item["checks"].append({"check": "contradiction", "status": "contradictory",
                                    **contradiction})
        verification.append(item)
    record["contradictions"] = contradictions
    def append_check(check: dict[str, Any]) -> None:
        targets = [item for item in verification
                   if item.get("check") == "documented_vulnerability"]
        if targets:
            for target in targets:
                target.setdefault("checks", []).append(check)
        else:
            verification.append(check)

    onchain = check_onchain_observation(record, env)
    record["onchain_observation"] = onchain
    append_check(onchain)
    for item in evidence:
        append_check({"check": "observation", "status": "inference",
                      "source": item.get("source", "unknown"),
                      "direct_evidence": item.get("source") not in ("hypothesis", None)})
        if item.get("date"):
            append_check(check_freshness(item.get("date")))
        if any(key in item for key in ("left_quantity", "right_quantity", "left_unit", "right_unit")):
            append_check(check_economic_quantity(item))
        if any(key in item for key in ("documented_update_rule", "observed_update_rule")):
            append_check(check_update_rules(item))

    independent = []
    seen_independent = set()
    for source in record.get("independent_evidence") or []:
        identity = str(source.get("url") or source.get("source") or source.get("name") or "").strip().lower()
        if identity and identity in seen_independent:
            append_check({"check": "duplicate_source", "status": "contradictory",
                          "source": source.get("source"), "reason": "duplicate_not_independent"})
            continue
        if identity:
            seen_independent.add(identity)
        independent.append(source)
    configured_sources = record.get("evidence_sources") or []
    if configured_sources:
        independent.extend(collect_source_evidence(configured_sources))
    deduplicated_independent = []
    seen_independent = set()
    for source in independent:
        identity = str(source.get("url") or source.get("source") or source.get("name") or "").strip().lower()
        if identity and identity in seen_independent:
            append_check({"check": "duplicate_source", "status": "contradictory",
                          "source": source.get("source") or source.get("name"),
                          "reason": "duplicate_not_independent"})
            continue
        if identity:
            seen_independent.add(identity)
        deduplicated_independent.append(source)
    independent = deduplicated_independent
    fallback = record.get("fallback_evidence") or []
    for source in independent:
        append_check(_source_check(source, "independent"))
    if fallback and (not independent or any(source.get("status") in {"failed", "unavailable"}
                                           for source in independent)):
        for source in fallback:
            item = _source_check(source, "fallback")
            item["status"] = "unverified" if item.get("status") == "confirmed" else item["status"]
            item["fallback_does_not_confirm"] = True
            append_check(item)
    observed = [source for source in independent if source.get("status") == "observed"]
    values = {repr(source.get("observation", source.get("result"))) for source in observed}
    if len(values) > 1:
        append_check({"check": "source_consensus", "status": "contradictory",
                      "sources": [source.get("source") for source in observed]})
    elif len(observed) >= 2:
        append_check({"check": "source_consensus", "status": "corroborated",
                      "sources": [source.get("source") for source in observed],
                      "confirmed": False,
                      "reason": "independent RPC corroboration is not finding confirmation"})
    if not independent and not fallback:
        append_check({"check": "independent_source", "status": "unverified",
                      "reason": "no_independent_source_available"})
    return verification
