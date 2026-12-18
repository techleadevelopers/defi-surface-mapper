from defi_recon.phase2.p3_generator import generate_executable_p3, parse_executable_p3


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
