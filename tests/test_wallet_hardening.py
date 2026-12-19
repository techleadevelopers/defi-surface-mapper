import base64
import json

from defi_recon.phase2.wallet_hardening import ForkWalletPreflight, _b58encode, _ed25519_public, redact_secrets


def _wallet(tmp_path):
    seed = bytes(range(32))
    public = _ed25519_public(seed)
    path = tmp_path / "wallet.json"
    path.write_text(json.dumps(list(seed + public)), encoding="utf-8")
    return path, _b58encode(public)


def _preflight(tmp_path, **overrides):
    path, pubkey = _wallet(tmp_path)
    state = {"pool": {"owner": "owner", "data": "state"}}
    def rpc(method, params):
        if method == "getBalance": return {"value": 1000}
        if method == "getAccountInfo": return {"value": {"owner": "owner", "data": [base64.b64encode(b"x").decode(), "base64"]}}
        return None
    values = {
        "rpc_url": "http://127.0.0.1:8899", "wallet_path": str(path), "rpc_call": rpc,
        "airdrop": lambda pubkey, url: "airdrop-tx", "mainnet_history_checker": lambda pubkey: False,
        "liquidity_script": ["python", "-c", "pass"], "liquidity_state_checker": lambda url: True,
        "reset_script": ["python", "-c", "pass"], "snapshot_provider": lambda url: state,
        "decoder": lambda address, value, item: True,
        "accounts_json": {"pool": {"address": "11111111111111111111111111111111", "owner": "owner"}},
    }
    values.update(overrides)
    return ForkWalletPreflight(**values), pubkey


def test_all_wallet_preconditions_green(tmp_path):
    result, pubkey = _preflight(tmp_path)
    audit = result.run(estimated_cost_lamports=100)
    assert audit["ready"] is True
    assert audit["wallet_pubkey"] == pubkey
    assert all(audit["preconditions"].values())


def test_invalid_keypair_is_fail_closed(tmp_path):
    result, _ = _preflight(tmp_path, wallet_path=str(tmp_path / "missing.json"))
    audit = result.run()
    assert audit["ready"] is False
    assert "wallet_invalid" in audit["blocking_reasons"]


def test_mainnet_history_is_rejected(tmp_path):
    result, _ = _preflight(tmp_path, mainnet_history_checker=lambda pubkey: True)
    audit = result.run()
    assert "wallet_not_local" in audit["blocking_reasons"]


def test_airdrop_and_balance_fail_closed(tmp_path):
    result, _ = _preflight(tmp_path, airdrop=lambda *args: None)
    audit = result.run()
    assert "airdrop_failed" in audit["blocking_reasons"]
    result, _ = _preflight(tmp_path, rpc_call=lambda method, params: {"value": 0} if method == "getBalance" else None)
    audit = result.run()
    assert "wallet_empty" in audit["blocking_reasons"]


def test_liquidity_reset_decoder_and_owner_fail_closed(tmp_path):
    result, _ = _preflight(tmp_path, liquidity_state_checker=lambda url: False)
    assert "liquidity_missing" in result.run()["blocking_reasons"]
    result, _ = _preflight(tmp_path, reset_script=None)
    assert "reset_missing" in result.run()["blocking_reasons"]
    result, _ = _preflight(tmp_path, decoder=None)
    assert "decoder_missing" in result.run()["blocking_reasons"]
    result, _ = _preflight(tmp_path, accounts_json={"pool": {"address": "11111111111111111111111111111111", "owner": "wrong"}})
    assert "account_owner_mismatch" in result.run()["blocking_reasons"]


def test_redaction_never_returns_secret_material():
    value = redact_secrets({"OPENROUTER_API_KEY": "sk-or-secret", "Authorization: Bearer": "abc",
                            "wallet_pubkey": "safe-pubkey", "nested": ["token=secret"]})
    assert value["OPENROUTER_API_KEY"] == "[REDACTED]"
    assert value["wallet_pubkey"] == "safe-pubkey"
    assert value["nested"][0] == "[REDACTED]"


def test_redaction_masks_credentials_embedded_in_rpc_and_diagnostics():
    secret = "XYZ-HELIUS-SECRET"
    value = redact_secrets({
        "onchain_observation": {
            "accounts": [{"rpc": f"https://mainnet.helius-rpc.com/?api-key={secret}"}],
            "attempted_rpcs": [f"https://rpc.example/?api-key={secret}"],
        },
        "diagnostic": f"Authorization: Bearer {secret}; token={secret}; seed={secret}; keypair={secret}",
    })
    serialized = json.dumps(value)
    assert secret not in serialized
    assert "api-key=[REDACTED]" in serialized
    assert "Authorization: Bearer [REDACTED]" in serialized
