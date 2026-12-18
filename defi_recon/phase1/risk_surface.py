"""Risk Surface Extractor — the HYLO checklist, extracted from case/data."""
from __future__ import annotations

from typing import Any

from ..models import RiskSurface
from .graph import build_dependency_graph, risk_correlation


def detect_accounting_inconsistencies(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Compare explicitly supplied quantities without guessing their units."""
    findings = []
    for name, expected_key, observed_key in (
        ("share_accounting", "expected_share_rate", "observed_share_rate"),
        ("collateral_valuation", "expected_collateral_value", "observed_collateral_value"),
        ("liquidity_accounting", "expected_liquidity", "observed_liquidity"),
    ):
        expected = record.get(expected_key)
        observed = record.get(observed_key)
        if expected is None or observed is None:
            continue
        findings.append({"detector": name, "status": "consistent" if expected == observed else "inconsistent",
                         "expected": expected, "observed": observed,
                         "units": record.get(f"{name}_units")})
    return findings


def build_cross_program_graph(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Emit dependency paths from explicit resolver relationships only."""
    edges = record.get("relationships") or []
    graph: dict[str, list[str]] = {}
    for edge in edges:
        source = edge.get("from")
        target = edge.get("to")
        if source and target:
            graph.setdefault(source, []).append(target)
    programs = [p.get("program_id") or p.get("id") for p in record.get("programs", [])]
    dependencies = []
    for start in programs:
        queue = [(start, [start])]
        visited = {start}
        while queue:
            node, path = queue.pop(0)
            for target in graph.get(node, []):
                if target in visited:
                    continue
                visited.add(target)
                next_path = path + [target]
                if target in programs and target != start:
                    dependencies.append({"from": start, "to": target, "path": next_path,
                                         "status": "inferred", "basis": "resolver relationship graph"})
                queue.append((target, next_path))
    return dependencies


def extract_risk_surface(record: dict[str, Any]) -> RiskSurface:
    """Extract risk surface from case-provided fields plus static hints.

    Never invents data: missing fields stay None / empty.
    """
    rs = record.get("risk_surface") or {}
    out = RiskSurface(
        price_sources=list(rs.get("price_sources") or []),
        cache_window=rs.get("cache_window"),
        rate_derivation=rs.get("rate_derivation"),
        caps_per_tx=rs.get("caps_per_tx"),
        cooldown=rs.get("cooldown"),
        pausable=rs.get("pausable"),
        loss_absorber=rs.get("loss_absorber"),
        duplicate_price_references=list(rs.get("duplicate_price_references") or []),
        stale_pricing=rs.get("stale_pricing"),
        share_accounting_consistent=rs.get("share_accounting_consistent"),
        collateral_valuation_consistent=rs.get("collateral_valuation_consistent"),
        liquidity_accounting_consistent=rs.get("liquidity_accounting_consistent"),
        cross_program_dependencies=list(rs.get("cross_program_dependencies") or []),
        accounting_inconsistencies=list(rs.get("accounting_inconsistencies") or []),
        risk_correlation=list(rs.get("risk_correlation") or []),
        temporal_anomalies=list(rs.get("temporal_anomalies") or record.get("temporal_anomalies") or []),
        state_freshness=rs.get("state_freshness") or record.get("state_freshness") or {},
        reproduction_method=rs.get("reproduction_method"),
        refutation_criterion=rs.get("refutation_criterion"),
        attestation_consistent=rs.get("attestation_consistent"),
        bridge_state_consistent=rs.get("bridge_state_consistent"),
        launch_state_consistent=rs.get("launch_state_consistent"),
        pool_reserves=rs.get("pool_reserves"),
        pool_account=rs.get("pool_account"),
        oracle_account=rs.get("oracle_account"),
        oracle_accounts=list(rs.get("oracle_accounts") or []),
        vault_account=rs.get("vault_account"),
        vault_accounts=list(rs.get("vault_accounts") or []),
        attestation_account=rs.get("attestation_account"),
        attestation_accounts=list(rs.get("attestation_accounts") or []),
    )

    if len(out.price_sources) > 1 and not out.duplicate_price_references:
        out.duplicate_price_references = [{"sources": out.price_sources,
                                           "status": "requires_verification"}]
    if out.stale_pricing is None:
        out.stale_pricing = bool(out.cache_window and out.cache_window.lower() not in ("none", "block"))

    for field_name, marker in (("share_accounting_consistent", "share"),
                               ("collateral_valuation_consistent", "collateral"),
                               ("liquidity_accounting_consistent", "liquidity")):
        if getattr(out, field_name) is None and marker in str(out.rate_derivation or "").lower():
            setattr(out, field_name, None)

    dependency_graph = build_dependency_graph(record)
    program_ids = [p.get("program_id") or p.get("id") for p in record.get("programs", [])]
    if not out.cross_program_dependencies:
        nodes = {node["id"]: node for node in dependency_graph.get("nodes", [])}
        adjacency: dict[str, list[str]] = {}
        for edge in dependency_graph.get("edges", []):
            adjacency.setdefault(edge["from"], []).append(edge["to"])
        for start, node in nodes.items():
            if node.get("type") != "amm_pool":
                continue
            pending = [(start, [start])]
            visited = {start}
            while pending:
                current, path = pending.pop(0)
                for target in adjacency.get(current, []):
                    if target in visited:
                        continue
                    visited.add(target)
                    next_path = path + [target]
                    if nodes.get(target, {}).get("type") in {"program", "external_program"}:
                        out.cross_program_dependencies.append({"from": start, "to": target,
                                                               "path": next_path,
                                                               "status": "inferred",
                                                               "basis": "protocol dependency graph"})
                    pending.append((target, next_path))
        if not out.cross_program_dependencies and len(program_ids) > 1:
            out.cross_program_dependencies = [{"programs": program_ids, "status": "unverified",
                                               "basis": "no explicit resolver path"}]
    out.accounting_inconsistencies = detect_accounting_inconsistencies(record)

    # static hints from program labels / metadata
    blob = " ".join(
        [str(p.get("label") or "") for p in record.get("programs", [])]
        + [str(m.get("symbol") or "") for m in record.get("mints", [])]
    ).lower()
    if not out.cache_window and "epoch" in blob:
        out.cache_window = "epoch"
    if not out.price_sources and out.cache_window:
        out.price_sources = ["live", "cached"]
    # Hylo's generated IDL exposes both epoch/LST price updates and separate
    # mint/redeem paths. These are deterministic surface indicators only: the
    # resolver still has to prove the concrete account state before any claim
    # can be promoted.
    if str(record.get("protocol") or "").lower() == "hylo":
        idl = record.get("idl") if isinstance(record.get("idl"), dict) else {}
        names = " ".join(str(item.get("name") or "") for item in idl.get("instructions", [])
                         if isinstance(item, dict)).lower()
        if names and any(marker in names for marker in ("mint_stablecoin", "redeem_stablecoin", "update_lst_prices")):
            out.cache_window = out.cache_window or "epoch"
            out.price_sources = out.price_sources or ["live", "stored"]
            if out.stale_pricing is None:
                out.stale_pricing = True
            if out.collateral_valuation_consistent is None:
                out.collateral_valuation_consistent = None
    out.risk_correlation = risk_correlation(dependency_graph, out)
    return out
