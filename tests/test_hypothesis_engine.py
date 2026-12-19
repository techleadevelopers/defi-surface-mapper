import pytest

from defi_recon.phase2.hypothesis_engine import (build_hypothesis_inventory,
                                                 executable_p3_from_inventory,
                                                 materialize_hypotheses)
from defi_recon.phase2.hylo import _b58encode


KEY = _b58encode(bytes(range(32)))
PROGRAM = _b58encode(bytes(range(1, 33)))


def _idl():
    return {"instructions": [{
        "name": "swapExactIn",
        "accounts": [{"name": "pool", "isMut": True}, {"name": "authority", "isSigner": True}],
        "args": [{"name": "amount", "type": "u64"}],
    }]}


def _hypothesis():
    return {"id": "h1", "instruction_names": ["swapExactIn"],
            "args": {"swapExactIn": {"amount": 10}},
            "accounts": {"swapExactIn": {"pool": KEY, "authority": KEY}},
            "invariant": "pool_value_is_conserved",
            "refutation_criterion": "observed invariant remains true",
            "expected_cost": {"fees_usd": 0.01, "capital_usd": 100}}


def test_materializable_hypothesis_becomes_plan():
    plans = materialize_hypotheses([_hypothesis()], _idl(),
                                   resolved_accounts={
                                       "pool": {"address": KEY, "owner": PROGRAM, "exists": True},
                                       "authority": {"address": KEY, "owner": PROGRAM, "exists": True},
                                   }, program_id=PROGRAM)
    assert plans[0]["status"] == "ready"
    assert plans[0]["instructions"][0]["args"] == {"amount": 10}
    assert plans[0]["instructions"][0]["accounts"][0]["address"] == KEY
    assert plans[0]["expected_cost"]["capital_usd"] == 100


def test_sanctum_resolver_shape_counts_as_confirmed_account():
    plans = materialize_hypotheses([_hypothesis()], _idl(), resolved_accounts={
        "pool": {"address": KEY, "owner": PROGRAM, "decoded": {"account_type": "PoolStateV2"}},
        "authority": {"address": KEY, "owner": PROGRAM, "decoded": {"account_type": "PoolStateV2"}},
    }, program_id=PROGRAM)
    assert plans[0]["status"] == "ready"


@pytest.mark.parametrize("change,reason", [
    ({"instruction_names": ["not_in_idl"]}, "instruction_not_in_idl"),
    ({"args": {"swapExactIn": {"amount": "not-an-int"}}}, "args_type_invalid"),
    ({"accounts": {"swapExactIn": {"pool": KEY}}}, "account_existence_unverified"),
])
def test_non_materializable_hypothesis_is_preserved_with_reason(change, reason):
    item = _hypothesis()
    item.update(change)
    if "instruction_names" in change:
        item["args"] = {}
        item["accounts"] = {}
    plans = materialize_hypotheses([item], _idl(), resolved_accounts={})
    assert plans[0]["status"] == "hypothesis_not_executable"
    assert plans[0]["reason"] == reason


def test_missing_resolution_is_not_treated_as_existing_account():
    plans = materialize_hypotheses([_hypothesis()], _idl(), resolved_accounts=None)
    assert plans[0]["status"] == "hypothesis_not_executable"
    assert plans[0]["reason"] == "account_existence_unverified"


def test_five_hypotheses_are_all_reported():
    hypotheses = [_hypothesis() | {"id": f"h{i}"} for i in range(5)]
    inventory = build_hypothesis_inventory(hypotheses, _idl(), resolved_accounts={})
    assert inventory["count"] == 5
    assert inventory["not_executable_count"] == 5
    assert len(inventory["plans"]) == 5


def test_ready_inventory_plan_becomes_deterministic_p3_without_inference():
    inventory = build_hypothesis_inventory([_hypothesis()], _idl(), resolved_accounts={
        "pool": {"address": KEY, "owner": PROGRAM, "exists": True},
        "authority": {"address": KEY, "owner": PROGRAM, "exists": True},
    }, program_id=PROGRAM)
    p3 = executable_p3_from_inventory(inventory)
    assert len(p3) == 1
    assert p3[0]["validation"]["source"] == "hypothesis_inventory"
    assert p3[0]["instructions"][0]["name"] == "swapExactIn"
    assert p3[0]["instructions"][0]["args"] == {"amount": 10}


def test_descriptive_inventory_plan_never_becomes_deterministic_p3():
    assert executable_p3_from_inventory({"plans": [{
        "hypothesis_id": "h1", "status": "hypothesis_not_executable",
        "instructions": [],
    }]}) == []
