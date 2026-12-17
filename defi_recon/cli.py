"""CLI entrypoint for DeFi Recon."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

try:
    from dotenv import load_dotenv
except ImportError:
    def load_dotenv(*a, **k):
        return False

from .phase1.discovery import run_discovery
from .phase1.entity_resolver import build_entity
from .phase1.source_intel import attach_source_intel
from .phase1.architecture import classify_architecture
from .phase1.risk_surface import extract_risk_surface
from .phase1.queue import apply_queue
from .phase2.hypothesis import generate_hypotheses
from .phase2.static_analysis import analyze_static
from .phase2.fork_sim import run_simulation
from .phase2.cap_check import check_caps
from .phase2.scorer import finalize_finding
from .storage import write_jsonl, load_jsonl
from .models import ReconRecord, RiskSurface, MintInfo, ProgramInfo, PoolInfo, AuditFinding, PublicIncident


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def load_env() -> dict:
    load_dotenv()
    return {k: os.environ.get(k, "") for k in (
        "SOLANA_RPC_URL", "HELIUS_API_KEY", "DUNE_API_KEY", "DUNE_QUERY_ID",
        "GITHUB_TOKEN", "SOLANA_TEST_VALIDATOR_BIN", "LAUNCHPAD_PROGRAM_ID",
        "HELIUS_WEBHOOK_FILE",
    )}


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
    cands = run_discovery(cfg, env)
    out = args.out or "recon_candidates.jsonl"
    n = write_jsonl(out, cands)
    print(f"[discover] {n} candidatos -> {out}")


def cmd_recon(args, cfg, env):
    src = args.input or "recon_candidates.jsonl"
    cands = load_jsonl(src)
    records = []
    for c in cands:
        mints = [c["id"]] if c.get("kind") == "mint" else []
        programs = [{"id": c["id"], "label": None}] if c.get("kind") == "program" else []
        ent = build_entity(env.get("SOLANA_RPC_URL", ""), mints, programs)
        rec = {
            "id": c.get("id", "unknown"),
            "discovery_source": c.get("source", "unknown"),
            "mints": [m.__dict__ for m in ent["mints"]],
            "programs": [p.__dict__ for p in ent["programs"]],
            "pools": [p.__dict__ for p in ent["pools"]],
        }
        rec = attach_source_intel(rec, env)
        rec["architecture"] = classify_architecture(rec)
        rs = extract_risk_surface(rec)
        rec["risk_surface"] = rs.__dict__
        records.append(rec)
    final = apply_queue(records, cfg)
    out = args.out or "recon.jsonl"
    n = write_jsonl(out, final)
    print(f"[recon] {n} registros -> {out}")


def cmd_verify(args, cfg, env):
    path = args.case or "cases/hylo.json"
    with open(path, "r", encoding="utf-8") as f:
        case = json.load(f)
    rec = _normalize_case(case)

    hs = generate_hypotheses(rec)
    ev = analyze_static(rec, hs)
    sim = run_simulation(rec, cfg, env, dry_run=args.dry_run)
    caps = check_caps(rec)
    finding = finalize_finding(rec, hs, ev, sim, caps, cfg)

    out = args.out or f"findings_{rec.get('id','target')}.jsonl"
    n = write_jsonl(out, [finding])
    print(f"[verify] {n} finding -> {out}")
    print(json.dumps(finding.to_dict(), indent=2, ensure_ascii=False))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="defi-recon")
    ap.add_argument("--config", default="config.yaml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover"); d.add_argument("--out")
    r = sub.add_parser("recon"); r.add_argument("--input"); r.add_argument("--out")
    v = sub.add_parser("verify"); v.add_argument("--case"); v.add_argument("--out"); v.add_argument("--dry-run", action="store_true")

    args = ap.parse_args(argv)
    cfg = load_config(args.config) if os.path.exists(args.config) else {}
    env = load_env()

    if args.cmd == "discover":
        cmd_discover(args, cfg, env)
    elif args.cmd == "recon":
        cmd_recon(args, cfg, env)
    elif args.cmd == "verify":
        cmd_verify(args, cfg, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())