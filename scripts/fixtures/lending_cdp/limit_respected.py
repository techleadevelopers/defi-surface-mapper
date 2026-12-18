from reference_common import base, write_result

if __name__ == "__main__":
    raise SystemExit(write_result(base(
        status="verified", reproduction=True, invariant_violated=False,
        caps_bypassed=False, net_usd=0.0,
        observed={"cap_before": 100, "cap_after": 100, "state_diff": {"cap": "respected"}},
        evidence=[{"type": "state_diff", "account": "synthetic_vault", "cap_respected": True}],
        independent_validation={"passed": True, "method": "reference_replay"},
        economic={"pnl_usd": 0.0, "fees_costs_usd": 0.0, "net_usd": 0.0,
                  "capital_usd": 100.0, "slippage_usd": 0.0},
    )))
