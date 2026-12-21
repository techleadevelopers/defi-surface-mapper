"""Local HTTP bridge for the frontend.

The browser is intentionally a thin client.  Every analysis is executed by
the existing CLI in a subprocess, so the CLI remains the runtime contract.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .report import finding_report
from .phase2.fork_sim import validator_available
from .phase2.token_contract_catalog import (
    ARCHITECTURES,
    build_architecture_catalog,
    execute_catalog_scenarios,
    techniques_applied,
)
from .rpc_client import configured_rpc_sources, provider_health, rpc_request
from .storage import append_jsonl
from . import fork_runs
from .visitor_security import (
    admin_login,
    admin_logout,
    audit_event,
    audit_record,
    authenticated_email,
    fork_token_valid,
    guard,
)


ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = ROOT / "frontend"
_RUNS: dict[str, dict[str, Any]] = {}
_RUNS_LOCK = threading.Lock()
_FORK_RUNS: dict[str, dict[str, Any]] = {}


def _reason_class(reason: Any) -> str:
    value = str(reason or "").lower()
    operational = ("fork_", "rpc_", "validator", "timeout", "handler_",
                   "no_real_fork_transaction", "receipt_not_verified")
    if value.startswith(operational) or "unavailable" in value or "transaction" in value:
        return "operational_failure"
    return "scenario_precondition"


def _persist_fork_state(run_id: str) -> None:
    with _RUNS_LOCK:
        state = dict(_FORK_RUNS[run_id])
    fork_runs.put(state)


def _stored_fork_state(run_id: str) -> dict[str, Any] | None:
    state = fork_runs.get(run_id)
    if state is not None:
        return state
    with _RUNS_LOCK:
        return dict(_FORK_RUNS[run_id]) if run_id in _FORK_RUNS else None


def _jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                records.append(value)
    return records


def _run_cli(args: list[str], cwd: Path, timeout: int = 180) -> dict[str, Any]:
    command = [sys.executable, "-m", "defi_recon.cli", *args]
    try:
        completed = subprocess.run(command, cwd=cwd, capture_output=True,
                                   text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "cli_timeout", "command": command}
    return {
        "ok": completed.returncode == 0,
        "returncode": completed.returncode,
        "stdout": completed.stdout[-4000:],
        "stderr": completed.stderr[-4000:],
        "command": command,
    }


def _stage_for_line(line: str) -> str:
    value = line.lower()
    for needle, stage in (
        ("starting defi", "starting"), ("mode=", "mode"), ("fetched", "discovery"),
        ("bytecode", "bytecode_intake"), ("source intake", "source_intake"),
        ("idl", "idl_intake"), ("control-surface", "static_analysis"),
        ("surfaces:", "static_analysis"), ("onchain observation", "onchain_observation"),
        ("ai analysis", "ai_analysis"), ("planner:", "planner"),
        ("fork validation", "fork_validation"), ("offensive", "offensive_analysis"),
        ("scan complete", "scan_complete"), ("analysis summary", "analysis_summary"),
        ("scan report", "scan_report"), ("persisted:", "persisted"),
    ):
        if needle in value:
            return stage
    return "runtime"


def _progress_event(line: str) -> dict[str, Any]:
    clean = line.rstrip("\r\n")
    icon = clean[0] if clean[:1] in {"⬢", "⚠", "⚡", "◇", "∙"} else None
    return {"type": "progress", "stage": _stage_for_line(clean),
            "icon": icon, "message": clean, "status": "complete"}


def _autonomous_args(payload: dict[str, Any]) -> tuple[list[str] | None, dict[str, Any] | None]:
    program_id = str(payload.get("program_id") or "").strip()
    architecture = str(payload.get("architecture") or "").strip()
    repo_url = str(payload.get("repo_url") or "").strip()
    if not program_id:
        return None, {"ok": False, "error": "program_id_required"}
    if not architecture:
        return None, {"ok": False, "error": "architecture_required"}
    if not repo_url:
        return None, {"ok": False, "error": "repo_url_required"}
    try:
        delay = max(0, min(int(payload.get("step_delay_ms", 1000)), 10000))
    except (TypeError, ValueError):
        return None, {"ok": False, "error": "step_delay_ms_invalid"}
    args = ["autonomous", "--program-id", program_id, "--architecture", architecture,
            "--repo-url", repo_url]
    protocol = str(payload.get("protocol") or "").strip()
    if protocol:
        args.extend(["--protocol", protocol])
    source_url = str(payload.get("source_url") or "").strip()
    if source_url:
        args.extend(["--source-url", source_url])
    args.append("--dry-run" if bool(payload.get("dry_run", False)) else "--no-dry-run")
    args.extend(["--step-delay-ms", str(delay)])
    library = str(payload.get("verify_library_name") or "").strip()
    if library:
        args.extend(["--verify-library-name", library])
    manifest = str(payload.get("verify_manifest_path") or "").strip()
    if manifest:
        args.extend(["--verify-manifest-path", manifest])
    return args, None


def _run_autonomous(run_id: str, args: list[str], input_payload: dict[str, Any]) -> None:
    command = [sys.executable, "-u", "-m", "defi_recon.cli", *args]
    with _RUNS_LOCK:
        state = _RUNS[run_id]
        state["command"] = command
        state["events"].append({"type": "started", "run_id": run_id})
    try:
        process_env = os.environ.copy()
        process_env["DEFI_RECON_PROGRESS_STREAM"] = "1"
        process_env["PYTHONUNBUFFERED"] = "1"
        process = subprocess.Popen(command, cwd=ROOT, env=process_env,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, bufsize=1)
        with _RUNS_LOCK:
            state["process"] = process
        assert process.stdout is not None
        for line in process.stdout:
            with _RUNS_LOCK:
                state["events"].append(_progress_event(line))
        returncode = process.wait()
        finding_path = ROOT / f"findings_{input_payload['program_id']}.jsonl"
        findings = _jsonl(finding_path)
        finding = findings[-1] if findings else {}
        event = {"type": "complete", "run_id": run_id, "returncode": returncode,
                 "ok": returncode == 0, "finding_path": str(finding_path.name),
                 "scan_state": finding.get("scan_state", "not_assessed"),
                 "severity": finding.get("severity", "INFO"),
                 "confirmed_exploits": finding.get("confirmed_exploits", 0),
                 "finding": finding,
                 "report": finding_report(finding) if finding else None}
        with _RUNS_LOCK:
            state["events"].append(event)
            state["done"] = True
            state["result"] = event
    except Exception as exc:  # preserve the failure for the browser and logs
        with _RUNS_LOCK:
            state["events"].append({"type": "error", "error": type(exc).__name__})
            state["done"] = True
            state["result"] = {"ok": False, "error": type(exc).__name__}


def start_autonomous(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    args, error = _autonomous_args(payload)
    if error:
        return 400, error
    run_id = f"run-{uuid.uuid4().hex}"
    with _RUNS_LOCK:
        _RUNS[run_id] = {"events": [], "done": False, "created_at": time.time()}
    threading.Thread(target=_run_autonomous, args=(run_id, args, payload), daemon=True).start()
    return 202, {"run_id": run_id, "status": "started"}


def analyze(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    program_id = str(payload.get("program_id") or "").strip()
    if not program_id:
        return 400, {"ok": False, "error": "program_id_required",
                      "message": "Informe o Program ID para iniciar a análise."}

    protocol = str(payload.get("protocol") or "").strip() or None
    architecture = str(payload.get("architecture") or "").strip() or None
    source_url = str(payload.get("source_url") or "").strip() or None
    repo_url = str(payload.get("repo_url") or "").strip() or None
    dry_run = bool(payload.get("dry_run", False))

    with tempfile.TemporaryDirectory(prefix="defi-recon-ui-") as directory:
        work = Path(directory)
        candidate = {
            "id": program_id,
            "kind": "program",
            "source": "frontend:program_id",
            "program_ids": [program_id],
            "programs": [{"program_id": program_id}],
            "protocol": protocol,
            "architecture": architecture or "unknown",
            "repo_url": repo_url,
            "idl_url": source_url,
            "search_evidence": ([{"source": "operator_source_url", "url": source_url}]
                                 if source_url else []),
            "resolution": "unresolved",
        }
        input_path = work / "input.jsonl"
        input_path.write_text(json.dumps(candidate, ensure_ascii=False) + "\n", encoding="utf-8")
        overrides = work / "manual_overrides.jsonl"
        # A form submission is an explicit operator override: it supplies the
        # identity, protocol, and architecture that the normal discovery queue
        # would otherwise leave in inventory.  Keep this temporary and let the
        # existing CLI apply/route it; the API must not invent a finding or a
        # real protocol sequence.
        overrides.write_text(json.dumps({
            "id": program_id,
            "protocol": protocol,
            "program_ids": [program_id],
            "architecture": architecture,
            "repo_url": repo_url,
            "idl_url": source_url,
        }, ensure_ascii=False) + "\n", encoding="utf-8")
        recon_path = work / "recon.jsonl"
        recon = _run_cli(["recon", "--input", str(input_path),
                          "--manual-overrides", str(overrides),
                          "--out", str(recon_path), "--json"], ROOT)
        if not recon["ok"]:
            return 502, {"ok": False, "stage": "recon", "runtime": recon}

        verify_path = work / "findings.jsonl"
        verify_args = ["verify", "--from-recon", str(recon_path),
                       "--manual-overrides", str(overrides),
                       "--out", str(verify_path), "--json"]
        verify_args.append("--dry-run" if dry_run else "--no-dry-run")
        verify = _run_cli(verify_args, ROOT)
        finding_records = _jsonl(verify_path)
        result = {
            "ok": verify["ok"],
            "stage": "verify" if verify["ok"] else "verify_failed",
            "input": {"program_id": program_id, "protocol": protocol,
                      "architecture": architecture, "dry_run": dry_run},
            "recon": _jsonl(recon_path),
            "findings": finding_records,
            "report": finding_report(finding_records[0]) if finding_records else None,
            "runtime": {"recon": recon, "verify": verify},
            "fallback_policy": "B -> A -> C",
        }
        return (200 if verify["ok"] else 502), result


def _fork_runtime() -> tuple[dict[str, Any], dict[str, str]]:
    """Load the same fork configuration used by the CLI without starting it."""
    try:
        from .cli import load_config, load_env
        config_path = os.environ.get("DEFI_RECON_CONFIG") or str(ROOT / "config.yaml")
        cfg = load_config(config_path) if Path(config_path).is_file() else {}
        return cfg, load_env()
    except Exception:
        return {}, dict(os.environ)


def _fork_health() -> dict[str, Any]:
    cfg, env = _fork_runtime()
    sources = configured_rpc_sources(env)
    checks = provider_health(env, sources=sources) if sources else {"sources": [], "checks": []}
    local_url = str(env.get("FORK_RPC_URL") or cfg.get("phase2", {}).get("fork", {}).get(
        "rpc_url") or "http://127.0.0.1:8899")
    local_probe = rpc_request({"url": local_url, "provider_id": "local_fork", "role": "fork"},
                              "getSlot", max_retries=0, timeout=2)
    local_slot = local_probe.get("result") if local_probe.get("ok") and isinstance(
        local_probe.get("result"), int) else None
    return {
        "ok": True,
        "fork": {"mode": "local", "available": validator_available(cfg, env),
                 "slot": local_slot},
        "rpc_primary": (checks.get("sources") or [{}])[0].get("provider_id", 0)
        if checks.get("sources") else 0,
        "rpc_checks": checks.get("checks", []),
    }


def _fork_failure(reason: str, *, fork: str = "local") -> dict[str, Any]:
    return {"fork": fork, "transaction_mounted": False,
            "transaction_executed": False, "tx_signature_or_hash": None,
            "slot": None, "logs": [], "state_before": None,
            "state_after": None, "state_diff": None, "invariants_verified": [],
            "reason": reason, "logs_findings_refs": []}


def _fork_test_worker(run_id: str, payload: dict[str, Any]) -> None:
    program_id = str(payload.get("program_id") or "").strip()
    architecture = str(payload.get("architecture") or "").strip().lower()
    scenario_id = str(payload.get("scenario_id") or "").strip()
    finding_path = ROOT / f"findings_{program_id}.jsonl"
    try:
        cfg, env = _fork_runtime()
        health = _fork_health()
        record = {
            "id": program_id, "program_id": program_id, "program_ids": [program_id],
            "architecture": architecture, "fork_local_available": health["fork"]["available"],
            "fork_accounts": [program_id], "rpc_url": payload.get("rpc_url"),
        }
        catalog = build_architecture_catalog(record)
        scenario = next((item for item in catalog.get("scenarios", [])
                         if str(item.get("id")) == scenario_id), None)
        if scenario is None:
            result = {"status": "not_executable", "reason": "scenario_not_found",
                      "techniques_applied": [], "evidence": _fork_failure("scenario_not_found")}
        elif not health["fork"]["available"]:
            result = {"status": "not_executable", "reason": "fork_local_unavailable",
                      "techniques_applied": [], "evidence": _fork_failure("fork_local_unavailable")}
        else:
            selected = dict(catalog)
            selected["scenarios"] = [scenario]
            results = execute_catalog_scenarios(selected, record, fork="local")
            item = results[0] if results else {"status": "not_executable", "reason": "scenario_not_executable"}
            evidence = item.get("fork_evidence") if isinstance(item.get("fork_evidence"), dict) else _fork_failure(
                str(item.get("reason") or "scenario_not_executable"))
            executed = evidence.get("transaction_executed") is True
            signature = evidence.get("tx_signature_or_hash")
            # A receipt is the only authority for a real fork transaction.
            if not executed or not isinstance(signature, str) or not signature or not isinstance(evidence.get("slot"), int):
                evidence = {**evidence, "transaction_executed": False,
                            "tx_signature_or_hash": None,
                            "reason": evidence.get("reason") or item.get("reason") or "no_real_fork_transaction"}
                if item.get("status") == "confirmed":
                    item = {**item, "status": "not_executable", "confirmed": False,
                            "reason": "no_real_fork_transaction"}
            result = {"status": item.get("status") if item.get("status") in
                      {"confirmed", "inconclusive", "rejected", "not_executable"}
                      else "not_executable",
                      "reason": item.get("reason") or evidence.get("reason"),
                      "techniques_applied": techniques_applied([item]),
                      "evidence": evidence, "scenario": item}
        evidence = result["evidence"]
        full_reason = result.get("reason") or evidence.get("reason") or "unspecified"
        result["reason"] = full_reason
        evidence["reason"] = evidence.get("reason") or full_reason
        evidence["reason_full"] = str(evidence["reason"])
        evidence["reason_type"] = _reason_class(evidence["reason"])
        evidence["logs_findings_refs"] = evidence.get("logs_findings_refs") or [finding_path.name]
        result["evidence"] = evidence
        result["evidence"]["tx_signature"] = evidence.get("tx_signature_or_hash")
        result["evidence"]["tx_hash"] = evidence.get("tx_signature_or_hash")
        result["evidence"]["before_hash"] = evidence.get("before_hash")
        result["evidence"]["after_hash"] = evidence.get("after_hash")
        result["evidence"]["invariants_checked"] = list(evidence.get("invariants_verified") or [])
        result["evidence"]["logs_ref"] = list(evidence.get("logs_findings_refs") or [])
        result["finding_path"] = finding_path.name
        result["architecture"] = architecture
        result["scenario_id"] = scenario_id
        result["program_id"] = program_id
        result["fork"] = "local"
        result["message"] = {
            "confirmed": "Execução confirmada no fork local.",
            "inconclusive": "A execução não permitiu uma conclusão.",
            "rejected": "A execução foi rejeitada pelo contrato ou pelo cenário.",
            "not_executable": "O cenário não pôde ser executado com evidência real.",
        }[result["status"]]
        append_jsonl(str(finding_path), result)
        audit_record("/api/fork/test", "fork_test_complete", subject=payload.get("_auth_subject", "anonymous"),
                     program_id=program_id, scenario_id=scenario_id,
                     result=result["status"], reason=result.get("reason"))
        with _RUNS_LOCK:
            state = _FORK_RUNS[run_id]
            state.update(done=True, status=result["status"], result=result, evidence=result["evidence"])
        _persist_fork_state(run_id)
    except Exception as exc:
        result = {"status": "not_executable", "reason": f"fork_test_error:{type(exc).__name__}",
                  "program_id": program_id, "architecture": architecture,
                  "scenario_id": scenario_id, "fork": "local",
                  "finding_path": finding_path.name, "techniques_applied": [],
                  "evidence": _fork_failure(f"fork_test_error:{type(exc).__name__}"),
                  "message": "O teste do fork não pôde ser concluído com evidência real."}
        with _RUNS_LOCK:
            _FORK_RUNS[run_id].update(done=True, status="not_executable", result=result,
                                      evidence=result["evidence"], error=type(exc).__name__)
        result["evidence"]["reason_full"] = result["evidence"].get("reason")
        result["evidence"]["reason_type"] = "operational_failure"
        _persist_fork_state(run_id)
        audit_record("/api/fork/test", "fork_test_complete", subject=payload.get("_auth_subject", "anonymous"),
                     program_id=program_id, scenario_id=scenario_id,
                     result="not_executable", reason=result["reason"])


def start_fork_test(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    program_id = str(payload.get("program_id") or "").strip()
    architecture = str(payload.get("architecture") or "").strip().lower()
    scenario_id = str(payload.get("scenario_id") or "").strip()
    if not program_id or not architecture or not scenario_id:
        return 400, {"ok": False, "error": "program_id_architecture_scenario_id_required"}
    if architecture not in ARCHITECTURES:
        return 400, {"ok": False, "error": "architecture_invalid"}
    if str(payload.get("fork") or "local").lower() != "local":
        return 400, {"ok": False, "error": "only_local_fork_is_allowed"}
    run_id = f"fork-{uuid.uuid4().hex}"
    with _RUNS_LOCK:
        _FORK_RUNS[run_id] = {"run_id": run_id, "done": False, "status": "queued",
                              "created_at": time.time(), "expires_at": time.time() + fork_runs.ttl_seconds(),
                              "program_id": program_id,
                              "architecture": architecture, "scenario_id": scenario_id}
    _persist_fork_state(run_id)
    threading.Thread(target=_fork_test_worker, args=(run_id, payload), daemon=True).start()
    return 202, {"ok": True, "run_id": run_id, "status": "queued"}


class Handler(BaseHTTPRequestHandler):
    server_version = "defi-recon-frontend/1.0"

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/health":
            self._send(200, b'{"ok":true}', "application/json; charset=utf-8")
            return
        if path.startswith("/api/"):
            allowed, status, result, _ = guard(self, path, fork=path.startswith("/api/fork/"))
            if path.startswith("/api/fork/") and not fork_token_valid(self):
                self._send(401, b'{"ok":false,"error":"fork_token_required","message":"Este teste exige um token de acesso."}',
                           "application/json; charset=utf-8")
                return
            if not allowed:
                self._send(status, json.dumps(result, ensure_ascii=False).encode("utf-8"),
                           "application/json; charset=utf-8")
                return
        if path == "/api/fork/health":
            body = json.dumps(_fork_health(), ensure_ascii=False).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
            return
        if path in {"/", "/index.html"}:
            body = (FRONTEND_DIR / "index.html").read_bytes()
            self._send(200, body, "text/html; charset=utf-8")
            return
        if path == "/app.js":
            self._send(200, (FRONTEND_DIR / "app.js").read_bytes(), "text/javascript; charset=utf-8")
            return
        if path == "/styles.css":
            self._send(200, (FRONTEND_DIR / "styles.css").read_bytes(), "text/css; charset=utf-8")
            return
        if path.startswith("/api/autonomous/runs/") and path.endswith("/events"):
            run_id = path.split("/")[4]
            self._send_events(run_id)
            return
        if path.startswith("/api/fork/status/"):
            run_id = path.split("/")[-1]
            state = _stored_fork_state(run_id)
            if state and fork_runs.is_expired(state):
                self._send(410, json.dumps({"ok": False, "error": "run_expired", "run_id": run_id,
                                            "message": "Este run expirou; execute /api/fork/test novamente."}, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
                return
            response = dict(state) if state else None
            if response is None:
                self._send(404, b'{"ok":false,"error":"run_not_found"}', "application/json; charset=utf-8")
            else:
                response.pop("result", None)
                response.pop("evidence", None)
                response["ok"] = True
                self._send(200, json.dumps(response, ensure_ascii=False).encode("utf-8"),
                           "application/json; charset=utf-8")
            return
        if path.startswith("/api/fork/evidence/"):
            run_id = path.split("/")[-1]
            state = _stored_fork_state(run_id)
            if state and fork_runs.is_expired(state):
                self._send(410, json.dumps({"ok": False, "error": "run_expired", "run_id": run_id,
                                            "message": "Este run expirou; execute /api/fork/test novamente."}, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")
                return
            response = {"ok": True, "run_id": run_id,
                        "status": state.get("status") if state else None,
                        "evidence": state.get("result") if state and state.get("done") else None}
            if state is None:
                self._send(404, b'{"ok":false,"error":"run_not_found"}', "application/json; charset=utf-8")
            else:
                self._send(200, json.dumps(response, ensure_ascii=False).encode("utf-8"),
                           "application/json; charset=utf-8")
            return
        if path == "/api/auth/me":
            email = authenticated_email(self)
            has_bearer = bool(self.headers.get("Authorization", "").lower().startswith("bearer "))
            if has_bearer and not email:
                self._send(401, b'{"ok":false,"authenticated":false,"error":"invalid_session"}',
                           "application/json; charset=utf-8")
                return
            self._send(200, json.dumps({"ok": True, "authenticated": bool(email),
                                       "email": email, "admin": bool(email)}, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")

    def _send_events(self, run_id: str) -> None:
        with _RUNS_LOCK:
            state = _RUNS.get(run_id)
            if state is None:
                self._send(404, b'{"error":"run_not_found"}', "application/json; charset=utf-8")
                return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        cursor = 0
        last_heartbeat = time.monotonic()
        while True:
            with _RUNS_LOCK:
                events = list(state["events"])
                done = bool(state.get("done"))
            for event in events[cursor:]:
                body = ("data: " + json.dumps(event, ensure_ascii=False) + "\n\n").encode("utf-8")
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    return
            cursor = len(events)
            if done and cursor >= len(events):
                break
            # The CLI performs discovery/build work before it can emit its
            # canonical milestones. Keep the SSE connection alive through
            # Fly's idle proxy timeout without adding a fake progress line to
            # the log. The frontend already owns the single loading indicator.
            now = time.monotonic()
            if now - last_heartbeat >= 10:
                heartbeat = {"type": "heartbeat"}
                body = ("data: " + json.dumps(heartbeat, ensure_ascii=False) + "\n\n").encode("utf-8")
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    return
                last_heartbeat = now
            time.sleep(0.1)

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path not in {"/api/analyze", "/api/autonomous/runs", "/api/fork/test",
                        "/api/admin/login", "/api/auth/login", "/api/auth/logout"}:
            self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 1_000_000:
                raise ValueError
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError
            if path in {"/api/admin/login", "/api/auth/login"}:
                identity = guard(self, path)[3]
                ok, token = admin_login(str(payload.get("email") or ""),
                                        str(payload.get("password") or ""), identity)
                if not ok:
                    status, result = 401, {"ok": False, "error": "invalid_credentials",
                                           "message": "E-mail ou senha inválidos."}
                else:
                    status, result = 200, {"ok": True, "token": token, "message": "Login realizado.",
                                           "user": {"email": str(payload.get("email")).strip().lower(), "admin": True}}
            else:
                allowed, status, result, _ = guard(self, path, fork=path.startswith("/api/fork/"))
                if path.startswith("/api/fork/") and not fork_token_valid(self):
                    self._send(401, b'{"ok":false,"error":"fork_token_required","message":"Este teste exige um token de acesso."}',
                               "application/json; charset=utf-8")
                    return
                if not allowed:
                    self._send(status, json.dumps(result, ensure_ascii=False).encode("utf-8"),
                               "application/json; charset=utf-8")
                    return
                if path == "/api/auth/logout":
                    identity = guard(self, path)[3]
                    ok = admin_logout(self, identity)
                    status, result = 200, {"ok": True, "logged_out": ok}
                elif path == "/api/autonomous/runs":
                    status, result = start_autonomous(payload)
                    if authenticated_email(self) == os.environ.get("ADMIN_EMAIL", "admin@example.com").strip().lower():
                        result["admin_bypass"] = True
                    audit_event(self, "scan_started", program_id=payload.get("program_id"),
                                architecture=payload.get("architecture"), result="started",
                                admin_bypass=bool(result.get("admin_bypass")))
                elif path == "/api/fork/test":
                    payload["_auth_subject"] = authenticated_email(self) or "fork-token-user"
                    status, result = start_fork_test(payload)
                    audit_event(self, "fork_test_started", program_id=payload.get("program_id"),
                                scenario_id=payload.get("scenario_id"), result=result.get("status", "queued"))
                else:
                    status, result = analyze(payload)
        except (ValueError, json.JSONDecodeError):
            status, result = 400, {"ok": False, "error": "invalid_json"}
        body = json.dumps(result, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("[frontend] " + (fmt % args) + "\n")


def serve(host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"[frontend] http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
