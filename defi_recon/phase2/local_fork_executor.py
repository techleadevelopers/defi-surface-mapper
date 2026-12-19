"""Isolated local-fork executor for materialised adversarial plans.

This executor accepts plans produced by ``hypothesis_engine`` and performs no
network mutation outside an explicitly local RPC endpoint.  Signing,
instruction construction, liquidity setup, and reset are injected so protocol
adapters remain responsible for their real ABI and account semantics.
"""
from __future__ import annotations

import base64
import json
import math
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .fork_sim import _resource_preexec, _script_memory_mb, _script_timeout
from .independent_verification import (executor_state_diff,
                                       recalculate_economic_assessment,
                                       recalculate_independent_validation)
from .wallet_hardening import ForkWalletPreflight


LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SAFE_ENV = {"COMSPEC", "LANG", "LC_ALL", "PATHEXT", "PATH", "SYSTEMROOT",
             "TEMP", "TMP", "WINDIR", "PYTHONHOME", "PYTHONPATH", "PYTHONUNBUFFERED"}


def _is_local(url: str | None) -> bool:
    try:
        return (urlparse(str(url or "")).hostname or "").lower() in LOCAL_HOSTS
    except ValueError:
        return False


def _pubkeys_from_plan(plan: dict[str, Any]) -> list[str]:
    result: list[str] = []
    for item in plan.get("instructions", []) if isinstance(plan, dict) else []:
        for account in item.get("accounts", []) if isinstance(item, dict) else []:
            address = account.get("address") if isinstance(account, dict) else None
            if isinstance(address, str) and address not in result:
                result.append(address)
    return result


def _state_diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    if not before or not after:
        return {}
    old = before.get("accounts") if isinstance(before.get("accounts"), dict) else {}
    new = after.get("accounts") if isinstance(after.get("accounts"), dict) else {}
    changed: dict[str, Any] = {}
    for address in sorted(set(old) | set(new)):
        before_item, after_item = old.get(address, {}), new.get(address, {})
        fields = {key: {"before": before_item.get(key), "after": after_item.get(key)}
                  for key in sorted(set(before_item) | set(after_item))
                  if before_item.get(key) != after_item.get(key)}
        if fields:
            changed[address] = fields
    return {"slot": after.get("slot"), "before": old, "after": new,
            "diff": changed, "provenance": {"source": "executor_fork_rpc",
                                               "method": "executor_state_diff"}}


@dataclass
class ForkExecution:
    status: str = "candidate"
    fallback_used: str = "C"
    verification_level: str = "synthetic_simulation"
    error: str | None = None
    observed_state: dict[str, Any] = field(default_factory=dict)
    simulation_evidence: list[dict[str, Any]] = field(default_factory=list)
    independent_validation: dict[str, Any] = field(default_factory=dict)
    economic_assessment: dict[str, Any] = field(default_factory=dict)
    artificial_conditions: bool = True
    exploit_results: list[dict[str, Any]] = field(default_factory=list)
    wallet_audit: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "fallback_used": self.fallback_used,
                "verification_level": self.verification_level, "error": self.error,
                "observed_state": self.observed_state,
                "simulation_evidence": self.simulation_evidence,
                "independent_validation": self.independent_validation,
                "economic_assessment": self.economic_assessment,
                "artificial_conditions": self.artificial_conditions,
                "exploit_results": self.exploit_results,
                "wallet_audit": self.wallet_audit}


class LocalForkAttackExecutor:
    """Execute already-materialised plans against a local validator only."""

    def __init__(self, rpc_url: str, *, rpc_call: Callable[..., Any] | None = None,
                 keypair_factory: Callable[[], Any] | None = None,
                 instruction_builder: Callable[..., Any] | None = None,
                 signer: Callable[..., Any] | None = None,
                 sender: Callable[..., Any] | None = None,
                 liquidity_provider: Callable[..., bool] | None = None,
                 fork_reset: Callable[..., bool] | None = None,
                 independent_validator: Callable[..., dict[str, Any]] | None = None,
                 economic_calculator: Callable[..., dict[str, Any]] | None = None,
                 wallet_preflight: ForkWalletPreflight | None = None,
                 validator_bin: str = "solana-test-validator",
                 fork_source: str = "mainnet-beta"):
        self.rpc_url = rpc_url
        self.rpc_call = rpc_call
        self.keypair_factory = keypair_factory
        self.instruction_builder = instruction_builder
        self.signer = signer
        self.sender = sender
        self.liquidity_provider = liquidity_provider
        self.fork_reset = fork_reset
        self.independent_validator = independent_validator
        self.economic_calculator = economic_calculator
        self.wallet_preflight = wallet_preflight
        self.validator_bin = validator_bin
        self.fork_source = fork_source

    def preflight(self, plans: list[dict[str, Any]], accounts: list[str] | None = None) -> list[str]:
        missing: list[str] = []
        if not _is_local(self.rpc_url):
            missing.append("validator_missing")
        if not callable(self.rpc_call):
            missing.append("validator_missing")
        if not plans:
            missing.append("plans_missing")
        if not accounts and not any(_pubkeys_from_plan(plan) for plan in plans):
            missing.append("account_missing")
        if not callable(self.instruction_builder) or not callable(self.signer) \
                or not callable(self.sender) or not callable(self.keypair_factory):
            missing.append("signing_adapter_missing")
        if not callable(self.liquidity_provider):
            missing.append("liquidity_missing")
        if len(plans) > 1 and not callable(self.fork_reset):
            missing.append("reset_missing")
        return list(dict.fromkeys(missing))

    def _rpc(self, method: str, params: list[Any]) -> Any:
        if not callable(self.rpc_call):
            return None
        try:
            return self.rpc_call(method, params)
        except Exception:
            return None

    def _snapshot(self, addresses: list[str]) -> dict[str, Any]:
        slot = self._rpc("getSlot", [{"commitment": "confirmed"}])
        if not isinstance(slot, int) or not addresses:
            return {}
        state: dict[str, Any] = {}
        for address in addresses:
            info = self._rpc("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
            value = info.get("value") if isinstance(info, dict) else None
            if not isinstance(value, dict):
                return {}
            state[address] = {"owner": value.get("owner"), "lamports": value.get("lamports"),
                              "executable": bool(value.get("executable")),
                              "data": value.get("data")}
        return {"slot": slot, "accounts": state,
                "provenance": {"source": "executor_fork_rpc", "methods": ["getSlot", "getAccountInfo"]}}

    def _local_validator_healthy(self) -> bool:
        health = self._rpc("getHealth", [])
        return health == "ok"

    def _child_env(self, accounts: list[str]) -> dict[str, str]:
        env = {key: value for key, value in os.environ.items() if key in _SAFE_ENV}
        env.update({"DEFI_RECON_FORK_RPC_URL": self.rpc_url,
                    "DEFI_RECON_FORK_ACCOUNTS": json.dumps(accounts, sort_keys=True)})
        return env

    def start_validator(self, accounts: list[str], *, cfg: dict[str, Any] | None = None,
                        env: dict[str, str] | None = None) -> subprocess.Popen[Any] | None:
        """Start a local validator with explicit clone accounts, if needed."""
        if not _is_local(self.rpc_url) or not accounts:
            return None
        binary = self.validator_bin
        if not shutil.which(binary) and not Path(binary).is_file():
            return None
        command = [binary, "--reset", "--url", self.fork_source]
        for address in accounts:
            command.extend(["--clone", address])
        timeout_s = _script_timeout(cfg or {}, env or {})
        memory_mb = _script_memory_mb(cfg or {}, env or {})
        kwargs: dict[str, Any] = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
                                  "env": self._child_env(accounts)}
        preexec = _resource_preexec(timeout_s, memory_mb)
        if preexec is not None:
            kwargs["preexec_fn"] = preexec
        try:
            return subprocess.Popen(command, **kwargs)
        except (OSError, subprocess.SubprocessError):
            return None

    @staticmethod
    def _stop(process: Any) -> None:
        if process is None:
            return
        try:
            process.terminate()
            process.wait(timeout=5)
        except (AttributeError, OSError, subprocess.SubprocessError):
            try:
                process.kill()
            except (AttributeError, OSError, subprocess.SubprocessError):
                pass

    def execute_many(self, plans: list[dict[str, Any]], *, accounts: list[str] | None = None,
                     case: dict[str, Any] | None = None, keypair: Any = None) -> ForkExecution:
        plans = [plan for plan in plans if isinstance(plan, dict) and plan.get("status") == "ready"]
        account_list = list(dict.fromkeys(accounts or []))
        for plan in plans:
            for address in _pubkeys_from_plan(plan):
                if address not in account_list:
                    account_list.append(address)
        missing = self.preflight(plans, account_list)
        if missing:
            return ForkExecution(error=missing[0], exploit_results=[
                {"status": "candidate", "fallback_used": "C", "error": reason}
                for reason in missing])
        wallet_audit: dict[str, Any] = {}
        if self.wallet_preflight is not None:
            estimated = 0
            for plan in plans:
                cost = plan.get("expected_cost") if isinstance(plan, dict) else None
                if isinstance(cost, dict):
                    estimated += sum(int(cost.get(key, 0)) for key in
                                     ("fees_lamports", "rent_lamports", "capital_lamports")
                                     if isinstance(cost.get(key, 0), (int, float)))
            wallet_audit = self.wallet_preflight.run(plans, estimated_cost_lamports=estimated)
            if not wallet_audit.get("ready"):
                return ForkExecution(error=(wallet_audit.get("blocking_reasons") or ["wallet_invalid"])[0],
                                     exploit_results=[{"status": "candidate", "fallback_used": "C",
                                                       "error": reason} for reason in wallet_audit.get("blocking_reasons", [])],
                                     wallet_audit=wallet_audit)
        if not self._local_validator_healthy():
            return ForkExecution(error="validator_missing", wallet_audit=wallet_audit)
        try:
            keypair = keypair if keypair is not None else self.keypair_factory()
        except Exception:
            return ForkExecution(error="signing_adapter_missing")
        results: list[dict[str, Any]] = []
        for index, plan in enumerate(plans):
            if index and not self.fork_reset(self.rpc_url, index, plan):
                results.append({"status": "candidate", "fallback_used": "C", "error": "reset_failed"})
                continue
            if not self.liquidity_provider(keypair, self.rpc_url, (case or {}).get("liquidity", {})):
                results.append({"status": "candidate", "fallback_used": "C", "error": "liquidity_missing"})
                continue
            before = self._snapshot(account_list)
            if not before:
                results.append({"status": "candidate", "fallback_used": "C", "error": "observed_state_missing"})
                continue
            try:
                built = self.instruction_builder(plan=plan, case=case or {}, keypair=keypair)
                signed = self.signer(built, keypair)
                sent = self.sender(signed, self.rpc_url)
            except Exception:
                sent = None
            if sent is None or sent is False:
                results.append({"status": "candidate", "fallback_used": "C", "error": "local_transaction_failed"})
                continue
            after = self._snapshot(account_list)
            if not after:
                results.append({"status": "candidate", "fallback_used": "C", "error": "observed_state_missing"})
                continue
            observed = executor_state_diff(before, after)
            evidence = [{"source": "executor_fork_rpc", "before": before, "after": after,
                         "executor_state_diff": observed, "transaction": sent}]
            independent = recalculate_independent_validation(
                before, after, evidence, invariant_checker=self.independent_validator, plan=plan)
            checker = independent.get("invariant") if isinstance(independent, dict) else {}
            invariant_violated = bool(checker.get("invariant_violated", True)) \
                if isinstance(checker, dict) and checker.get("passed") is True else False
            declared_economic = self.economic_calculator(before, after, plan) \
                if callable(self.economic_calculator) else {}
            economic = recalculate_economic_assessment(
                declared_economic, independent_validation=independent,
                observed_state=observed, evidence=evidence,
                invariant_violated=invariant_violated,
                artificial_conditions=(declared_economic.get("artificial_conditions", True)
                                       if isinstance(declared_economic, dict) else True),
                data_source=(case or {}).get("data_source") or "operator_script",
                reference_only=bool((case or {}).get("reference_only", False)))
            economic_confirmed = economic.get("state") == "economic_impact_confirmed"
            invariant_confirmed = economic.get("state") == "verified_invariant"
            results.append({"status": "verified" if economic_confirmed else ("verified_invariant" if invariant_confirmed else "candidate"),
                            "fallback_used": "B" if economic_confirmed else "C",
                            "verification_level": "real_verification" if economic_confirmed else "synthetic_simulation",
                            "error": None if (economic_confirmed or invariant_confirmed) else "independent_validation_or_economic_gate_failed",
                            "observed_state": observed, "simulation_evidence": evidence,
                            "independent_validation": independent,
                            "economic_assessment": economic,
                            "artificial_conditions": economic.get("artificial_conditions", True)})
        verified = [item for item in results if item.get("status") == "verified"]
        return ForkExecution(status="verified" if verified else "candidate",
                             fallback_used="B" if verified else "C",
                             verification_level="real_verification" if verified else "synthetic_simulation",
                             error=None if verified else "no_exploit_independently_verified",
                             observed_state=verified[0].get("observed_state", {}) if verified else {},
                             simulation_evidence=verified[0].get("simulation_evidence", []) if verified else [],
                             independent_validation=verified[0].get("independent_validation", {}) if verified else {},
                             economic_assessment={"validated_count": len(verified), "candidate_count": len(results)},
                             artificial_conditions=False if verified else True,
                             exploit_results=results, wallet_audit=wallet_audit)


__all__ = ["ForkExecution", "LocalForkAttackExecutor"]
