from defi_recon.phase2.p3_generator import (generate_executable_p3, generate_executable_p3_batch,
                                            generate_security_hypotheses, parse_executable_p3,
                                            parse_executable_p3_batch)


PROGRAM = "11111111111111111111111111111111"
IDL = {"instructions": [{"name": "mint", "args": [{"name": "amount", "type": "u64"}]}]}
ACCOUNTS = {"mint": PROGRAM}


def test_openrouter_missing_key_is_c():
    result = generate_executable_p3(descriptive={}, idl=IDL, risk_surface={}, accounts=ACCOUNTS, env={})
    assert result == {"status": "unavailable", "error": "openrouter_api_key_missing"}


def test_parser_rejects_descriptive_model_output():
    parsed, error = parse_executable_p3({"sequence": ["mint"]}, IDL, ACCOUNTS)
    assert parsed is None
    assert error == "p3_model_output_descriptive_or_incomplete"


def test_openrouter_mock_output_is_parser_validated():
    def post(url, key, body, env):
        return {"choices": [{"message": {"content": (
            '{"instructions":[{"name":"mint","args":{"amount":5},'
            '"accounts":[{"name":"mint","address":"11111111111111111111111111111111"}]}],'
            '"sequence":[{"instruction":"mint"}],"expected_outcome":{},'
            '"preconditions":[],"refutation_criterion":"supply unchanged"}'
        )}}]}

    result = generate_executable_p3(descriptive={"status": "supplied"}, idl=IDL,
                                    risk_surface={}, accounts=ACCOUNTS,
                                    env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=post)
    assert result["status"] == "ready"
    assert result["p3"]["sequence"][0]["instruction"] == "mint"


def test_parser_rejects_placeholder_account():
    payload = {"instructions": [{"name": "mint", "args": {"amount": 5},
                                  "accounts": [{"name": "mint", "address": "<account>"}]}],
               "sequence": [{"instruction": "mint"}]}
    parsed, error = parse_executable_p3(payload, IDL, {})
    assert parsed is None
    assert error == "p3_account_not_concrete"


def test_batch_parser_validates_each_candidate_and_preserves_ids():
    item = {"instructions": [{"name": "mint", "args": {"amount": 5},
                               "accounts": [{"name": "mint", "address": PROGRAM}]}],
            "sequence": [{"instruction": "mint"}]}
    parsed, error = parse_executable_p3_batch({"exploits": [
        {"id": "live-stored", **item}, {"id": "fee-path", **item}]}, IDL, ACCOUNTS)
    assert error is None
    assert [x["exploit_id"] for x in parsed["exploits"]] == ["live-stored", "fee-path"]


def test_batch_generator_requires_batch_schema():
    def post(url, key, body, env):
        return {"choices": [{"message": {"content": '{"instructions": []}'}}]}
    result = generate_executable_p3_batch(
        descriptive={}, contract_analysis={}, idl=IDL, risk_surface={}, accounts=ACCOUNTS,
        env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=post)
    assert result["status"] == "invalid"


def test_universal_security_analysis_is_non_executable_and_idl_bounded():
    def post(url, key, body, env):
        return {"choices": [{"message": {"content": (
            '{"hypotheses":[{"id":"oracle-check","title":"price freshness",'
            '"surface":"oracle_pricing","instruction_names":["mint"],'
            '"preconditions":["oracle account"],"expected_observation":"stored price changes",'
            '"refutation_criterion":"price remains fresh","confidence":"medium"}]}'
        )}}]}
    result = generate_security_hypotheses(
        idl=IDL, contract_analysis={"surfaces": {"oracle_pricing": ["mint"]}},
        risk_surface={"stale_pricing": True}, source_snapshot={},
        env={"OPENROUTER_API_KEY": "sk-or-v1-test"}, http_post=post)
    assert result["status"] == "ready"
    assert result["hypotheses"][0]["execution"].startswith("not_executable")
