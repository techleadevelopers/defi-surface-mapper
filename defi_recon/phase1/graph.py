"""Protocol dependency graph and compound-risk correlation helpers."""
from __future__ import annotations

from typing import Any


def _add_node(nodes: dict[str, dict[str, Any]], node_id: Any, node_type: str) -> None:
    if node_id:
        nodes.setdefault(str(node_id), {"id": str(node_id), "type": node_type})


def _add_edge(edges: list[dict[str, Any]], source: Any, target: Any, relation: str) -> None:
    if source and target and not any(e["from"] == str(source) and e["to"] == str(target)
                                    and e["relation"] == relation for e in edges):
        edges.append({"from": str(source), "to": str(target), "relation": relation})


def build_dependency_graph(record: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    for program in record.get("programs", []) or []:
        program_id = program.get("program_id") or program.get("id") if isinstance(program, dict) else program
        _add_node(nodes, program_id, "program")
    for mint in record.get("mints", []) or []:
        mint_id = mint.get("mint") or mint.get("id") if isinstance(mint, dict) else mint
        _add_node(nodes, mint_id, "mint")
    for pool in record.get("pools", []) or []:
        if not isinstance(pool, dict):
            continue
        pool_id = pool.get("account") or pool.get("id")
        _add_node(nodes, pool_id, "amm_pool")
        owner = pool.get("owner_program") or pool.get("program_id")
        _add_node(nodes, owner, "program")
        _add_edge(edges, pool_id, owner, "uses_program")
        for mint in pool.get("mints", []) or [pool.get("base_mint"), pool.get("quote_mint")]:
            _add_node(nodes, mint, "mint")
            _add_edge(edges, pool_id, mint, "depends_on")
        for vault in pool.get("vaults", []) or [pool.get("base_vault"), pool.get("quote_vault")]:
            _add_node(nodes, vault, "vault")
            _add_edge(edges, pool_id, vault, "depends_on")
    for vault in record.get("vaults", []) or []:
        vault_id = vault.get("address") or vault.get("id") if isinstance(vault, dict) else vault
        _add_node(nodes, vault_id, "vault")
    for oracle in (record.get("oracles") or record.get("oracle_accounts") or []):
        if not isinstance(oracle, dict):
            oracle = {"id": oracle}
        oracle_id = oracle.get("address") or oracle.get("id") or oracle.get("oracle")
        _add_node(nodes, oracle_id, "oracle")
        owner = oracle.get("external_program") or oracle.get("owner_program") or oracle.get("program_id")
        if owner:
            _add_node(nodes, owner, "external_program")
            _add_edge(edges, oracle_id, owner, "uses_program")
        for pool in record.get("pools", []) or []:
            pool_id = pool.get("account") if isinstance(pool, dict) else pool
            _add_edge(edges, pool_id, oracle_id, "reads_oracle")
    for relation in record.get("relationships", []) or []:
        if not isinstance(relation, dict):
            continue
        relation_name = relation.get("relation") or "depends_on"
        if relation_name not in {"depends_on", "reads_oracle", "uses_program"}:
            relation_name = "depends_on"
        _add_edge(edges, relation.get("from"), relation.get("to"), relation_name)
    return {"nodes": list(nodes.values()), "edges": edges}


def risk_correlation(graph: dict[str, Any], risk_surface: dict[str, Any] | Any) -> list[dict[str, Any]]:
    surface = risk_surface if isinstance(risk_surface, dict) else getattr(risk_surface, "__dict__", {})
    nodes = {node.get("id"): node for node in graph.get("nodes", [])}
    correlations = []
    stale = bool(surface.get("stale_pricing") or surface.get("cache_window") not in (None, "", "none", "block"))
    for edge in graph.get("edges", []):
        source = nodes.get(edge.get("from"), {})
        target = nodes.get(edge.get("to"), {})
        if edge.get("relation") == "reads_oracle" and source.get("type") == "amm_pool" and stale:
            correlations.append({"from": edge["from"], "to": edge["to"],
                                 "reason": "oracle stale", "severity": "high"})
        if edge.get("relation") == "uses_program" and target.get("type") == "external_program":
            correlations.append({"from": edge["from"], "to": edge["to"],
                                 "reason": "cross-program financial dependency", "severity": "medium"})
    return correlations
