"""Read-only quality metrics for recon and verification JSONL artifacts."""
from __future__ import annotations

import glob
import json
from pathlib import Path
from typing import Any, Iterable


VERIFIED_STATES = {"verified_invariant", "economic_impact_confirmed", "confirmed"}
DISCARDED_STATES = {"discarded", "rejected", "refuted", "false_positive"}


def _read_paths(paths: str | Path | Iterable[str | Path] | None) -> list[dict[str, Any]]:
    if paths is None:
        return []
    if isinstance(paths, (str, Path)):
        paths = [paths]
    records: list[dict[str, Any]] = []
    for item in paths:
        matches = sorted(glob.glob(str(item))) or [str(item)]
        for path in matches:
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if line:
                            value = json.loads(line)
                            if isinstance(value, dict):
                                records.append(value)
            except FileNotFoundError:
                continue
    return records


def _state(record: dict[str, Any]) -> str:
    return str(record.get("state") or "").lower()


def _is_verified(record: dict[str, Any]) -> bool:
    return _state(record) in VERIFIED_STATES or bool(record.get("verified_invariant"))


def _numeric_cost(value: Any) -> float:
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        return float(value)
    return {"low": 1.0, "medium": 2.0, "high": 3.0}.get(str(value).lower(), 0.0)


def _freshness_days(record: dict[str, Any]) -> float | None:
    freshness = record.get("state_freshness") or {}
    if isinstance(freshness, dict):
        for key in ("age_days", "age", "age_seconds"):
            value = freshness.get(key)
            if isinstance(value, (int, float)):
                return float(value) / 86400.0 if key == "age_seconds" else float(value)
    for key in ("age_days", "freshness_age_days"):
        if isinstance(record.get(key), (int, float)):
            return float(record[key])
    return None


def _has_independent_evidence(record: dict[str, Any]) -> bool:
    if record.get("independent_evidence") is True:
        return True
    checks = record.get("verification") or []
    for check in checks:
        if not isinstance(check, dict):
            continue
        name = str(check.get("check") or "").lower()
        status = str(check.get("status") or "").lower()
        if ("independent" in name or check.get("independent") is True) and status not in {
                "unverified", "unavailable", "failed", "inference"}:
            return True
    return False


def calculate_metrics(recon: Iterable[dict[str, Any]],
                       findings: Iterable[dict[str, Any]]) -> dict[str, Any]:
    candidates = list(recon)
    finding_records = list(findings)
    verified = [item for item in finding_records if _is_verified(item)]
    verified_ids = {str(item.get("protocol_id") or item.get("id") or "") for item in verified}

    ranked = sorted(candidates, key=lambda item: float(item.get("precision_score") or 0), reverse=True)
    top_ten = ranked[:10]
    precision_hits = sum(
        str(item.get("id") or item.get("protocol") or "") in verified_ids
        for item in top_ten
    )

    discarded = sum(_state(item) in DISCARDED_STATES for item in finding_records)
    total_hypotheses = len(finding_records)
    freshness = [_freshness_days(item) for item in candidates]
    freshness = [value for value in freshness if value is not None]
    independent = sum(_has_independent_evidence(item) for item in finding_records)
    costs = sum(_numeric_cost(item.get("cost_estimate", item.get("scheduler_cost", 0)))
                for item in candidates)
    if not costs:
        costs = sum(_numeric_cost(item.get("cost_estimate", 0)) for item in finding_records)
    reproducible = sum(bool(item.get("reproduction_method") and
                            item.get("refutation_criterion")) for item in finding_records)
    candidate_count = len(candidates)
    return {
        "precision_at_10": precision_hits / len(top_ten) if top_ten else 0.0,
        "precision_at_10_count": precision_hits,
        "precision_at_10_total": len(top_ten),
        "false_positive_rate": discarded / total_hypotheses if total_hypotheses else 0.0,
        "verification_rate": len(verified) / candidate_count if candidate_count else 0.0,
        "evidence_coverage": independent / total_hypotheses if total_hypotheses else 0.0,
        "data_freshness": sum(freshness) / len(freshness) if freshness else None,
        "cost_per_verified_finding": costs / len(verified) if verified else None,
        "reproducibility_rate": reproducible / total_hypotheses if total_hypotheses else 0.0,
        "candidates": candidate_count,
        "findings": total_hypotheses,
        "verified_findings": len(verified),
    }


def calculate_metrics_from_paths(recon: str | Path | Iterable[str | Path] | None,
                                 findings: str | Path | Iterable[str | Path] | None) -> dict[str, Any]:
    return calculate_metrics(_read_paths(recon), _read_paths(findings))
