from reference_common import base, write_result

if __name__ == "__main__":
    raise SystemExit(write_result(base(
        status="inconclusive", reproduction=False, invariant_violated=False,
        caps_bypassed=None, net_usd=None,
        observed={"contradictions": [{"field": "cap", "before": 100, "after": 100}],
                  "state_diff": {"inconsistent": True}},
        evidence=[{"type": "contradiction", "account": "synthetic_vault"}],
        independent_validation={"passed": False, "method": "reference_replay"}, economic={},
    )))
