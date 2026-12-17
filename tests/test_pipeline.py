"""Smoke tests for the pipeline (no network, no mainnet)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from defi_recon.phase1.architecture import classify_architecture, is_financial
from defi_recon.phase1.risk_surface import extract_risk_surface
from defi_recon.phase1.queue import score_risk, route_to_queue
from defi_recon.phase2.hypothesis import generate_hypotheses
from defi_recon.phase2.static_analysis import analyze_static
from defi_recon.phase2.cap_check import check_caps
from defi_recon.phase2.scorer import finalize_finding
from defi_recon.models import SimulationResult


def load_case():
    with open(os.path.join(os.path.dirname(__file__), "..", "cases", "hylo.json")) as f:
        return json.load(f)


def test_token_only_not_financial():
    rec = {"id": "spl", "mints": [{"symbol": "FOO"}], "programs": []}
    assert classify_architecture(rec) == "token_only"
    assert is_financial("token_only") is False


def test_hylo_architecture_financial():
    rec = load_case()
    assert classify_architecture(rec) == "cdp_stable_lst"
    assert is_financial("cdp_stable_lst") is True


def test_hylo_scores_critical():
    rec = load_case()
    cfg = {"phase1": {"scoring": {"duplicate_price_source": 30, "cache_window_gt_block": 20,
                                  "inflatable_rate": 20, "no_cap_per_tx": 15,
                                  "unmitigated_audit_finding": 20, "recent_incident": 10,
                                  "unverified_or_unaudited": 10, "robust_cap_cooldown": -20,
                                  "pausable_with_insurance": -15},
                      "risk_queue": {"threshold": 60}}}
    rec["risk_surface"] = extract_risk_surface(rec).__dict__
    s = score_risk(rec, cfg)
    assert s >= 60, f"expected >=60, got {s}"
    assert route_to_queue(s, cfg) == "verify"


def test_hypotheses_generated():
    rec = load_case()
    hs = generate_hypotheses(rec)
    assert any("cache" in h or "duplicate" in h or "donation" in h for h in hs)


def test_finalize_finding_dry_run():
    rec = load_case()
    hs = generate_hypotheses(rec)
    ev = analyze_static(rec, hs)
    sim = SimulationResult(fork="dry_run")
    caps = check_caps(rec)
    cfg = {"phase2": {"severity": {"critical_pool_impact_pct": 50, "high_pool_impact_pct": 10}}}
    f = finalize_finding(rec, hs, ev, sim, caps, cfg)
    assert f.exploitable is False  # dry run has no pnl
    assert f.severity == "info"