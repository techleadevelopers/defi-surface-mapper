import base64
import hashlib

import pytest

from defi_recon.phase2.adapters.sanctum import (
    SANCTUM_PROGRAM_ID,
    SanctumAccountDecoder,
    SanctumStateResolver,
    build_sanctum_anchor_instructions,
    resolve_idl_pda,
)
from defi_recon.phase2.adapters.sanctum import _sanctum_adapter
from defi_recon.phase2.hylo import _anchor_discriminator, _b58encode


KEY = _b58encode(bytes(range(32)))


def _idl():
    return {
        "address": SANCTUM_PROGRAM_ID,
        "accounts": [{
            "name": "PoolStateV2",
            "type": {"kind": "struct", "fields": [
                {"name": "totalSolValue", "type": "u64"},
                {"name": "protocolFeeNanos", "type": "u32"},
                {"name": "version", "type": "u8"},
                {"name": "admin", "type": "publicKey"},
            ]},
        }],
        "instructions": [{
            "name": "setProtocolFee",
            "accounts": [{"name": "poolState", "isMut": True, "isSigner": False},
                         {"name": "admin", "isMut": False, "isSigner": True}],
            "args": [{"name": "protocolFeeNanos", "type": "u32"}],
        }],
    }


def _account_info(raw, owner=SANCTUM_PROGRAM_ID):
    return {"owner": owner, "data": [base64.b64encode(raw).decode(), "base64"]}


def test_decoder_decodes_real_anchor_layout_and_pubkey():
    raw = (_anchor_discriminator("PoolStateV2") + (123).to_bytes(8, "little") +
           (456).to_bytes(4, "little") + b"\x02" + bytes(range(32)))
    decoded = SanctumAccountDecoder(_idl()).decode("PoolStateV2", raw, owner=SANCTUM_PROGRAM_ID,
                                                    expected_owner=SANCTUM_PROGRAM_ID)
    assert decoded["decoded"]["totalSolValue"] == 123
    assert decoded["decoded"]["protocolFeeNanos"] == 456
    assert decoded["decoded"]["version"] == 2
    assert decoded["decoded"]["admin"] == KEY


def test_decoder_rejects_wrong_discriminator_and_owner():
    decoder = SanctumAccountDecoder(_idl())
    with pytest.raises(ValueError, match="account_discriminator_mismatch"):
        decoder.decode("PoolStateV2", b"bad" * 20, owner=SANCTUM_PROGRAM_ID)
    raw = _anchor_discriminator("PoolStateV2") + bytes(8 + 4 + 1 + 32)
    with pytest.raises(ValueError, match="account_owner_mismatch"):
        decoder.decode("PoolStateV2", raw, owner="11111111111111111111111111111111",
                       expected_owner=SANCTUM_PROGRAM_ID)


def test_pda_is_not_guessed_when_idl_has_no_seeds():
    blocked = resolve_idl_pda({"name": "poolState"}, SANCTUM_PROGRAM_ID, {})
    assert blocked == {"status": "blocked", "address": None, "reason": "pda_seeds_missing"}


def test_pda_can_only_use_explicit_idl_const_seed():
    result = resolve_idl_pda({"pda": {"seeds": [{"kind": "const", "value": [115, 116, 97, 116, 101]}]}},
                             SANCTUM_PROGRAM_ID, {})
    assert result["status"] == "derived"
    assert isinstance(result["address"], str)


def test_resolver_requires_rpc_owner_and_decodes_account():
    raw = _anchor_discriminator("PoolStateV2") + (1).to_bytes(8, "little") + (2).to_bytes(4, "little") + b"\x01" + bytes(32)
    calls = []

    def rpc(method, params):
        calls.append(method)
        return _account_info(raw)

    resolved = SanctumStateResolver(_idl(), rpc_call=rpc).resolve(
        {"pool": {"address": KEY, "account_type": "PoolStateV2"}}, required=["pool"])
    assert resolved.status == "ready"
    assert resolved.accounts["pool"]["decoded"]["account_type"] == "PoolStateV2"
    assert calls == ["getAccountInfo"]


def test_resolver_fails_closed_on_owner_mismatch():
    raw = _anchor_discriminator("PoolStateV2") + bytes(8 + 4 + 1 + 32)
    resolved = SanctumStateResolver(_idl(), rpc_call=lambda *_: _account_info(raw, "wrong-owner")).resolve(
        {"pool": KEY}, required=["pool"])
    assert resolved.status == "candidate"
    assert "account_owner_mismatch" in resolved.blocking


def test_resolver_discovers_decodable_program_accounts_without_selecting_a_role():
    raw = _anchor_discriminator("PoolStateV2") + (1).to_bytes(8, "little") + (2).to_bytes(4, "little") + b"\x01" + bytes(32)

    def rpc(method, params):
        assert method == "getProgramAccounts"
        return [{"pubkey": KEY, "account": _account_info(raw)}]

    resolved = SanctumStateResolver(_idl(), rpc_call=rpc).resolve()
    assert resolved.status == "candidate"
    assert resolved.discovered["PoolStateV2"] == [KEY]
    assert resolved.accounts == {}
    assert "account_role_unselected" in resolved.blocking


def test_typed_instruction_builder_encodes_exact_args_and_accounts():
    built = build_sanctum_anchor_instructions(
        _idl(), [{"instruction": "setProtocolFee", "args": {"protocolFeeNanos": 100}}],
        {"poolState": KEY, "admin": KEY})
    assert built[0]["program_id"] == SANCTUM_PROGRAM_ID
    assert built[0]["instruction"] == "setProtocolFee"
    assert built[0]["data"][-4:] == (100).to_bytes(4, "little")
    assert [a["name"] for a in built[0]["accounts"]] == ["poolState", "admin"]


def test_typed_instruction_builder_rejects_missing_account_or_extra_arg():
    with pytest.raises(ValueError, match="typed_args_mismatch"):
        build_sanctum_anchor_instructions(_idl(), [{"instruction": "setProtocolFee", "args": {}}],
                                          {"poolState": KEY, "admin": KEY})
    with pytest.raises(ValueError, match="account_unresolved"):
        build_sanctum_anchor_instructions(_idl(), [{"instruction": "setProtocolFee", "args": {"protocolFeeNanos": 1}}],
                                          {"poolState": KEY})


def test_sanctum_adapter_requires_explicit_local_executor_after_typed_materialization():
    raw = _anchor_discriminator("PoolStateV2") + (1).to_bytes(8, "little") + (2).to_bytes(4, "little") + b"\x01" + bytes(32)

    def rpc(method, params):
        return _account_info(raw)

    result = _sanctum_adapter(
        case={"program_id": SANCTUM_PROGRAM_ID, "idl": _idl(),
              "account_bindings": {"poolState": {"address": KEY, "account_type": "PoolStateV2"},
                                    "admin": {"address": KEY, "account_type": "PoolStateV2"}},
              "required_accounts": ["poolState", "admin"],
              "operator_sequence": [{"instruction": "setProtocolFee", "args": {"protocolFeeNanos": 1}}]},
        plan={}, rpc_call=rpc, rpc_url="http://127.0.0.1:8899", fork_accounts=[KEY],
    )
    assert result["status"] == "blocked"
    assert result["reason"] == "local_executor_missing"
    assert result["instructions"][0]["program_id"] == SANCTUM_PROGRAM_ID
