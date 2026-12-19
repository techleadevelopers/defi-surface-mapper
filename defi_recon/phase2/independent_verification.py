"""Independent promotion gates for local-fork execution results."""
from __future__ import annotations

import math
from typing import Any, Callable


def executor_state_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return {}
    old = before.get("accounts") if isinstance(before.get("accounts"), dict) else {}
    new = after.get("accounts") if isinstance(after.get("accounts"), dict) else {}
    changed: dict[str, Any] = {}
    for address in sorted(set(old) | set(new)):
        left, right = old.get(address, {}), new.get(address, {})
        fields = {key: {"before": left.get(key), "after": right.get(key)}
                  for key in sorted(set(left) | set(right))
                  if left.get(key) != right.get(key)}
        if fields:
            changed[address] = fields
    return {"slot": after.get("slot"), "before": old, "after": new,
            "diff": changed, "provenance": {"source": "executor_fork_rpc",
                                               "method": "executor_state_diff"}}


def recalculate_independent_validation(before: dict[str, Any], after: dict[str, Any],
                                       evidence: list[dict[str, Any]], *,
                                       invariant_checker: Callable[..., Any] | None = None,
                                       plan: dict[str, Any] | None = None) -> dict[str, Any]:
    """Recalculate structural validation from RPC states and trace evidence.

    The checker, when supplied, evaluates the protocol invariant only.  It is
    never allowed to supply the final ``passed`` flag or replace the observed
    before/after states.
    """
    diff = executor_state_diff(before, after)
    fields: dict[str, Any] = {
        "state_present": bool(before) and bool(after),
        "state_slots_monotonic": isinstance(before.get("slot"), int) and
        isinstance(after.get("slot"), int) and after["slot"] >= before["slot"],
        "accounts_compared": bool(diff.get("before")) and bool(diff.get("after")),
        "evidence_present": bool(evidence),
        "evidence_matches_state": False,
        "invariant_checked": False,
    }
    if isinstance(evidence, list):
        for item in evidence:
            if not isinstance(item, dict):
                continue
            if item.get("before") == before and item.get("after") == after:
                fields["evidence_matches_state"] = True
                break
    checker_result: dict[str, Any] = {}
    if callable(invariant_checker):
        try:
            value = invariant_checker(before, after, plan or {})
            if isinstance(value, dict):
                checker_result = dict(value)
                fields["invariant_checked"] = checker_result.get("passed") is True
            elif isinstance(value, bool):
                checker_result = {"passed": value}
                fields["invariant_checked"] = True
        except Exception:
            checker_result = {"passed": False, "status": "checker_error"}
    passed = all(fields.values()) and checker_result.get("passed") is True
    return {"passed": passed, "status": "valid" if passed else "failed",
            "fields": fields, "invariant": checker_result,
            "provenance": {"source": "executor_fork_rpc",
                           "recalculated": True,
                           "observed_slots": [before.get("slot"), after.get("slot")],
                           "evidence_count": len(evidence) if isinstance(evidence, list) else 0}}


def recalculate_economic_assessment(economic: dict[str, Any] | None, *,
                                    independent_validation: dict[str, Any],
                                    observed_state: dict[str, Any],
                                    evidence: list[dict[str, Any]],
                                    invariant_violated: bool,
                                    artificial_conditions: Any,
                                    data_source: Any,
                                    reference_only: bool = False) -> dict[str, Any]:
    """Recompute net USD and classify impact without trusting declarations."""
    source = data_source if data_source in {"synthetic_fixture", "operator_script", "real"} else None
    raw = economic if isinstance(economic, dict) else {}
    required = ("pnl_usd", "fees_costs_usd", "slippage_usd", "capital_usd")
    values: dict[str, float] = {}
    costs_complete = True
    for key in required:
        value = raw.get(key)
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(float(value)):
            costs_complete = False
            break
        values[key] = float(value)
    units_valid = str(raw.get("units", "USD")).upper() == "USD"
    net_usd = (values["pnl_usd"] - values["fees_costs_usd"] - values["slippage_usd"] - values["capital_usd"]
               if costs_complete and units_valid else None)
    evidence_complete = isinstance(observed_state, dict) and bool(observed_state) and bool(evidence)
    independent_passed = isinstance(independent_validation, dict) and independent_validation.get("passed") is True
    base = {"pnl_usd": values.get("pnl_usd"), "fees_costs_usd": values.get("fees_costs_usd"),
            "slippage_usd": values.get("slippage_usd"), "capital_usd": values.get("capital_usd"),
            "net_usd": net_usd, "units": "USD", "units_valid": units_valid,
            "costs_complete": costs_complete, "evidence_complete": evidence_complete,
            "data_source": source, "reference_only": bool(reference_only),
            "artificial_conditions": artificial_conditions}
    admissible = (evidence_complete and independent_passed and source in {"operator_script", "real"}
                  and artificial_conditions is False and not reference_only)
    if not admissible:
        state = "candidate"
    elif invariant_violated and net_usd is not None and net_usd <= 0:
        state = "verified_invariant"
    elif invariant_violated and net_usd is not None and net_usd > 0:
        state = "economic_impact_confirmed"
    else:
        state = "candidate"
    base["state"] = state
    base["promotion_gate"] = state in {"verified_invariant", "economic_impact_confirmed"}
    return base


__all__ = ["executor_state_diff", "recalculate_independent_validation",
           "recalculate_economic_assessment"]
