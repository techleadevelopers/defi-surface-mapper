from reference_common import base, write_result

if __name__ == "__main__":
    raise SystemExit(write_result(base(
        status="inconclusive", reproduction=False, invariant_violated=False,
        caps_bypassed=None, net_usd=None,
        observed={}, evidence=[], independent_validation={}, economic={},
    )))
