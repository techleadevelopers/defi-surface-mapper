"""CLI entrypoint for DeFi Recon."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*a, **k):
        return False

from .phase1.discovery import run_discovery
from .phase1.entity_resolver import build_entity, resolve_relationships
from .phase1.source_intel import attach_source_intel
from .phase1.architecture import classify_architecture
from .phase1.risk_surface import extract_risk_surface
from .phase1.queue import apply_queue
from .phase2.hypothesis import generate_hypotheses
from .phase2.static_analysis import analyze_static
from .phase2.fork_sim import run_simulation
from .phase2.cap_check import check_caps
from .phase2.scorer import finalize_finding
from .phase2.verification import verify_finding
from .storage import get_storage, write_jsonl, load_jsonl
from .models import ReconRecord, RiskSurface, MintInfo, ProgramInfo, PoolInfo, AuditFinding, PublicIncident


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_env() -> dict:
    load_dotenv()
    keys = (
        "SOLANA_RPC_URL", "HELIUS_API_KEY", "DUNE_API_KEY", "DUNE_QUERY_ID",
        "GITHUB_TOKEN", "GITHUB_REPO", "SOLANA_TEST_VALIDATOR_BIN", "LAUNCHPAD_PROGRAM_ID",
        "HELIUS_WEBHOOK_FILE", "LAUNCHPAD_PROGRAM_IDS", "INCIDENT_CACHE_TTL",
        "HELIUS_LOGS_WS_URL", "DISCOVERY_LOGS_MAX_MESSAGES", "DISCOVERY_LOGS_TIMEOUT",
        "RAYDIUM_PROGRAM_IDS", "ORCA_PROGRAM_IDS", "METEORA_PROGRAM_IDS",
        "INCIDENT_DISCOVERY_TERMS",
        "INCIDENT_DEFILLAMA_ENABLED", "INCIDENT_REKT_ENABLED", "INCIDENT_GOOGLE_NEWS_ENABLED",
        "INCIDENT_GITHUB_ENABLED", "INCIDENT_HELIUS_ENABLED",
        "DEFI_RECON_STORAGE", "DEFI_RECON_SQLITE_PATH", "DATABASE_URL",
    ) + tuple(f"SOLANA_RPC_URL_{i}" for i in range(1, 8))
    return {k: os.environ.get(k, "") for k in keys}


def _persist_records(env: dict[str, str], collection: str, out: str, records: list[Any]) -> int:
    """Use the selected backend while retaining the historical JSONL artifact."""
    backend = env.get("DEFI_RECON_STORAGE", "jsonl").lower()
    if backend == "jsonl":
        return write_jsonl(out, records)
    count = get_storage(backend, env).write(collection, records)
    if out:
        write_jsonl(out, records)
    return count


def _normalize_case(case: dict) -> dict:
    """Turn a case JSON into the internal record shape."""
    rec = dict(case)
    rec["mints"] = [MintInfo(**m).__dict__ if isinstance(m, dict) else m for m in case.get("mints", [])]
    rec["programs"] = [ProgramInfo(**p).__dict__ if isinstance(p, dict) else p for p in case.get("programs", [])]
    rec["pools"] = [PoolInfo(**p).__dict__ if isinstance(p, dict) else p for p in case.get("pools", [])]
    rec["audit"] = [AuditFinding(**a).__dict__ if isinstance(a, dict) else a for a in case.get("audit", [])]
    rec["public_incidents"] = [PublicIncident(**i).__dict__ if isinstance(i, dict) else i for i in case.get("public_incidents", [])]
    return rec


def cmd_discover(args, cfg, env):
    diagnostics = []
    cands = run_discovery(cfg, env, diagnostics)
    for candidate in cands:
        candidate["discovery_diagnostics"] = diagnostics
    out = args.out or "recon_candidates.jsonl"
    n = _persist_records(env, "recon", out, cands)
    print(f"[discover] {n} candidatos -> {out}")
    if not cands:
        print(json.dumps({"discovery_diagnostics": diagnostics}, ensure_ascii=False))


def cmd_recon(args, cfg, env):
    src = args.input or "recon_candidates.jsonl"
    cands = load_jsonl(src)
    records = []
    for c in cands:
        mints = [c["id"]] if c.get("kind") == "mint" else []
        owner = None
        for provenance in c.get("provenance", []) if isinstance(c.get("provenance"), list) else [c.get("provenance")]:
            if isinstance(provenance, dict):
                owner = provenance.get("owner") or provenance.get("program_id") or owner
        if not owner and str(c.get("source", "")).startswith(("launchpad:", "program:")):
            owner = c["source"].split(":", 1)[1]
        programs = ([{"id": c["id"], "label": None}] if c.get("kind") == "program"
                    else [{"id": owner, "label": None}] if owner else [])
        ent = build_entity(env.get("SOLANA_RPC_URL", ""), mints, programs)
        if c.get("kind") in ("program_account", "pool"):
            ent["pools"].append(PoolInfo(account=c["id"],
                                          type="launchpad_candidate" if c.get("kind") == "program_account" else "event_candidate",
                                          owner_program=owner))
            ent["relationships"].extend(resolve_relationships(
                "", [], ent["programs"], ent["pools"][-1:]))
        rec = {
            "id": c.get("id", "unknown"),
            "discovery_source": c.get("source", "unknown"),
            "mints": [m.__dict__ for m in ent["mints"]],
            "programs": [p.__dict__ for p in ent["programs"]],
            "pools": [p.__dict__ for p in ent["pools"]],
            "relationships": ent.get("relationships", []),
            "discovery_provenance": c.get("provenance", []),
            "documented_vulnerabilities": c.get("documented_vulnerabilities", []),
            "candidate_kind": c.get("kind"),
            "discovered_slot": c.get("slot"),
        }
        rec = attach_source_intel(rec, env, cfg)
        rec["architecture"] = classify_architecture(rec)
        rs = extract_risk_surface(rec)
        rec["risk_surface"] = rs.__dict__
        records.append(rec)
    final = apply_queue(records, cfg)
    out = args.out or "recon.jsonl"
    n = _persist_records(env, "recon", out, final)
    print(f"[recon] {n} registros -> {out}")


def _verify_case(case: dict, cfg: dict, env: dict, dry_run: bool):
    rec = _normalize_case(case)
    rec["evidence_sources"] = rec.get("evidence_sources") or [
        {"name": f"rpc_{i}", "url": env.get(f"SOLANA_RPC_URL_{i}", ""), "read_only": True}
        for i in range(1, 8) if env.get(f"SOLANA_RPC_URL_{i}", "")
    ]
    hs = generate_hypotheses(rec)
    ev = analyze_static(rec, hs)
    sim = run_simulation(rec, cfg, env, dry_run=dry_run)
    caps = check_caps(rec)
    finding = finalize_finding(rec, hs, ev, sim, caps, cfg)
    finding.verification = verify_finding(rec, finding.evidence, env)
    finding.incident_providers = rec.get("incident_providers", [])
    finding.onchain_observation = rec.get("onchain_observation", {})
    finding.unverified_mentions = rec.get("unverified_mentions", [])
    return rec, finding


def cmd_verify(args, cfg, env):
    if args.from_recon:
        candidates = load_jsonl(args.from_recon)
        selected = [candidate for candidate in candidates if candidate.get("queue") == "verify"]
        for candidate in selected:
            rec, finding = _verify_case(candidate, cfg, env, dry_run=True)
            target = str(rec.get("id", "target"))
            safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", target).strip("._") or "target"
            out = f"findings_{safe_id}.jsonl"
            n = _persist_records(env, "findings", out, [finding])
            print(f"[verify] {n} finding -> {out}")
        print(f"[verify] {len(selected)} candidatos da fila verify processados em dry-run")
        return
    path = args.case or "cases/hylo.json"
    with open(path, "r", encoding="utf-8") as f:
        case = json.load(f)
    rec, finding = _verify_case(case, cfg, env, dry_run=args.dry_run)

    out = args.out or f"findings_{rec.get('id','target')}.jsonl"
    n = _persist_records(env, "findings", out, [finding])
    print(f"[verify] {n} finding -> {out}")
    print(json.dumps(finding.to_dict(), indent=2, ensure_ascii=False))


def cmd_storage_import(args, env):
    records = load_jsonl(args.source)
    collection = "findings" if any(
        isinstance(record, dict) and "protocol_id" in record and "hypothesis" in record
        for record in records
    ) else "recon"
    storage = get_storage(args.backend, env)
    count = storage.write(collection, records)
    print(f"[storage] {count} registros importados -> {args.backend}:{collection}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="defi-recon")
    ap.add_argument("--config", default="config.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover"); d.add_argument("--out")
    r = sub.add_parser("recon"); r.add_argument("--input"); r.add_argument("--out")
    v = sub.add_parser("verify"); v.add_argument("--case"); v.add_argument("--from-recon", dest="from_recon"); v.add_argument("--out"); v.add_argument("--dry-run", action="store_true")
    st = sub.add_parser("storage")
    sts = st.add_subparsers(dest="storage_cmd", required=True)
    imp = sts.add_parser("import")
    imp.add_argument("--from", dest="source", required=True)
    imp.add_argument("--to", dest="backend", choices=("jsonl", "sqlite", "postgres"), required=True)

    args = ap.parse_args(argv)
    cfg = load_config(args.config) if os.path.exists(args.config) else {}
    env = load_env()

    if args.cmd == "discover":
        cmd_discover(args, cfg, env)
    elif args.cmd == "recon":
        cmd_recon(args, cfg, env)
    elif args.cmd == "verify":
        cmd_verify(args, cfg, env)
    elif args.cmd == "storage" and args.storage_cmd == "import":
        cmd_storage_import(args, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
