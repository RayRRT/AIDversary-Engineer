"""Relay executor (phase 5).

The commercial path contemplates a lightweight *relay* (in Rust) deployed close
to the target: the orchestrator sends it the already-rendered order and the relay
runs it and returns the evidence. This is the orchestrator side: a
``RelayExecutor`` that implements the ``Executor`` interface and speaks a
line-based JSON PROTOCOL, independent of the relay's language.

The protocol (one request and one response per line, UTF-8):

  request   {"op":"run"|"cleanup","run_id","marker","user","host","executor","command"}
  response  {"exit_code":int,"stdout":str,"pid":int|null,"blocked":bool,
             "error":str,"started_at":iso8601,"ended_at":iso8601}

The marker and the parameters are substituted IN THE CORE (render_command) before
sending, just like in the other executors: the relay only runs what it receives.
The transport is injectable: by default it launches the relay as a subprocess (one
invocation per request); in tests an in-process transport is injected.

The reference relay in Python is in ``relay_reference.py``; the production relay
in Rust, in ``rust/aidv-relay`` (same protocol).
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from typing import Callable

from ..models import Procedure
from .base import ExecResult, Executor, render_command

Transport = Callable[[dict], dict]


def encode_request(op: str, proc: Procedure, host: str, marker: str, user: str,
                   command: str) -> dict:
    """Build the protocol request (command already rendered)."""
    return {
        "op": op, "run_id": marker, "marker": marker, "user": user,
        "host": host, "executor": proc.executor, "command": command,
    }


def _dt(value, default: datetime) -> datetime:
    if isinstance(value, str) and value:
        try:
            d = datetime.fromisoformat(value)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except ValueError:
            return default
    return default


def decode_response(resp: dict, *, run_id: str, command: str, user: str) -> ExecResult:
    """Convert the protocol response into an ExecResult, computing the hash
    of the output in the core (not trusted to the relay)."""
    now = datetime.now(timezone.utc)
    stdout = resp.get("stdout", "") or ""
    started = _dt(resp.get("started_at"), now)
    ended = _dt(resp.get("ended_at"), now)
    return ExecResult(
        run_id=run_id, command=command, user=user,
        pid=resp.get("pid"), exit_code=int(resp.get("exit_code", 0)),
        stdout=stdout, stdout_hash=hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        started_at=started, ended_at=ended,
        clock_offset_seconds=float(resp.get("clock_offset_seconds", 0.0)),
        blocked=bool(resp.get("blocked", False)),
        error=resp.get("error", "") or "",
    )


class SubprocessRelayTransport:
    """Default transport: launches the relay as a subprocess and passes it ONE
    request via stdin, reading ONE response via stdout. Stateless between
    calls (robust; a hung relay does not drag down the next one)."""

    def __init__(self, command: list[str], timeout: float = 120.0) -> None:
        self.command = command
        self.timeout = timeout

    def __call__(self, request: dict) -> dict:
        line = json.dumps(request, ensure_ascii=False) + "\n"
        proc = subprocess.run(
            self.command, input=line, capture_output=True, text=True,
            timeout=self.timeout, encoding="utf-8",
        )
        out = (proc.stdout or "").strip().splitlines()
        if not out:
            return {"exit_code": 1, "error": f"relay with no response: {proc.stderr[:200]}"}
        return json.loads(out[-1])


class RelayExecutor(Executor):
    """Executor that delegates to a relay via the JSON protocol."""

    name = "relay"

    def __init__(self, transport: Transport) -> None:
        self.transport = transport

    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        command = render_command(proc, marker)
        req = encode_request("run", proc, host, marker, user, command)
        try:
            resp = self.transport(req)
        except Exception as exc:  # transport/relay down -> error, not measured
            return self._error(marker, command, user, f"relay failure: {exc}")
        return decode_response(resp, run_id=marker, command=command, user=user)

    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        if not proc.cleanup:
            now = datetime.now(timezone.utc)
            return ExecResult(run_id=marker, command="", user=user, pid=None,
                              exit_code=0, stdout="", stdout_hash="",
                              started_at=now, ended_at=now)
        command = render_command(proc, marker, script=proc.cleanup)
        req = encode_request("cleanup", proc, host, marker, user, command)
        try:
            resp = self.transport(req)
        except Exception as exc:
            return self._error(marker, command, user, f"relay failure (cleanup): {exc}")
        return decode_response(resp, run_id=marker, command=command, user=user)

    @staticmethod
    def _error(marker: str, command: str, user: str, msg: str) -> ExecResult:
        now = datetime.now(timezone.utc)
        return ExecResult(run_id=marker, command=command, user=user, pid=None,
                          exit_code=1, stdout="", stdout_hash="",
                          started_at=now, ended_at=now, error=msg)
