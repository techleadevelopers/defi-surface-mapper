from defi_recon.phase2.independent_verification import (
    executor_state_diff, recalculate_economic_assessment,
    recalculate_independent_validation,
)


def _states():
    before = {"slot": 10, "accounts": {"pool": {"lamports": 100}}}
    after = {"slot": 11, "accounts": {"pool": {"lamports": 90}}}
    evidence = [{"before": before, "after": after}]
    return before, after, evidence


def _validation():
    before, after, evidence = _states()
    return recalculate_independent_validation(
        before, after, evidence, invariant_checker=lambda *_: {"passed": True})


def _economic(**kwargs):
    before, after, evidence = _states()
    artificial_conditions = kwargs.pop("artificial_conditions", False)
    reference_only = kwargs.pop("reference_only", False)
    return recalculate_economic_assessment(
        {"pnl_usd": 20, "fees_costs_usd": 2, "slippage_usd": 3, "capital_usd": 5},
        independent_validation=_validation(), observed_state=executor_state_diff(before, after),
        evidence=evidence, invariant_violated=True, artificial_conditions=artificial_conditions,
        data_source="operator_script", reference_only=reference_only, **kwargs)


def test_positive_net_is_economic_impact_confirmed():
    result = _economic()
    assert result["net_usd"] == 10
    assert result["state"] == "economic_impact_confirmed"


def test_non_positive_net_is_verified_invariant_only():
    before, after, evidence = _states()
    result = recalculate_economic_assessment(
        {"pnl_usd": 5, "fees_costs_usd": 2, "slippage_usd": 2, "capital_usd": 2},
        independent_validation=_validation(), observed_state=executor_state_diff(before, after),
        evidence=evidence, invariant_violated=True, artificial_conditions=False,
        data_source="operator_script")
    assert result["net_usd"] == -1
    assert result["state"] == "verified_invariant"


def test_missing_cost_artificial_reference_and_failed_validation_stay_candidate():
    before, after, evidence = _states()
    common = {"observed_state": executor_state_diff(before, after), "evidence": evidence,
              "invariant_violated": True, "data_source": "operator_script"}
    missing = recalculate_economic_assessment({"pnl_usd": 10, "fees_costs_usd": 1},
                                               independent_validation=_validation(),
                                               artificial_conditions=False, **common)
    assert missing["state"] == "candidate"
    artificial = _economic(artificial_conditions=True)
    assert artificial["state"] == "candidate"
    reference = _economic(reference_only=True)
    assert reference["state"] == "candidate"
    failed = _economic()
    failed = recalculate_economic_assessment(
        {"pnl_usd": 20, "fees_costs_usd": 2, "slippage_usd": 3, "capital_usd": 5},
        independent_validation={"passed": False}, observed_state=common["observed_state"],
        evidence=evidence, invariant_violated=True, artificial_conditions=False,
        data_source="operator_script")
    assert failed["state"] == "candidate"


def test_missing_observed_or_evidence_stays_candidate():
    result = recalculate_economic_assessment(
        {"pnl_usd": 20, "fees_costs_usd": 2, "slippage_usd": 3, "capital_usd": 5},
        independent_validation={"passed": True}, observed_state={}, evidence=[],
        invariant_violated=True, artificial_conditions=False, data_source="real")
    assert result["state"] == "candidate"
