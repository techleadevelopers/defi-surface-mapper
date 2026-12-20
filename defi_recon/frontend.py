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


ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = ROOT / "frontend"
_RUNS: dict[str, dict[str, Any]] = {}
_RUNS_LOCK = threading.Lock()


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
            # canonical milestones.  Keep the SSE connection alive through
            # Fly's idle proxy timeout and show an honest running state; this
            # is deliberately not a completed scan stage.
            now = time.monotonic()
            if now - last_heartbeat >= 10:
                heartbeat = {
                    "type": "progress", "stage": "runtime", "status": "running",
                    "message": "Runtime calculando; aguardando a próxima etapa…",
                }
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
        if path not in {"/api/analyze", "/api/autonomous/runs"}:
            self._send(404, b'{"error":"not_found"}', "application/json; charset=utf-8")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise ValueError
            if path == "/api/autonomous/runs":
                status, result = start_autonomous(payload)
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
