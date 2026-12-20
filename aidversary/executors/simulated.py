"""Simulated executor for development and testing without a lab.

The proposal states it explicitly: "From here you can write the code and
test it against a simulated Splunk". This executor touches no host: it produces
deterministic results and, according to a per-procedure outcome profile,
"emits" the corresponding telemetry and alerts to a simulated SIEM. This way the
full loop (run -> measure -> score) is traversed end to end and
reproducibly.

The default outcome profile is designed so the demo shows the whole
range of the rubric with the five phase 1 techniques.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Protocol

from ..models import Procedure
from .base import ExecResult, Executor, render_command


class EventSink(Protocol):
    """What the simulated executor needs from the simulated SIEM to 'emit'."""

    def emit_telemetry(self, host: str, marker: str, logsource: str,
                       event_id: int | None, fields: dict, event_time: datetime) -> str: ...

    def emit_alert(self, host: str, marker: str, rule: str, severity: str,
                  event_time: datetime, alert_time: datetime) -> None: ...


# Outcome per technique: (runs_ok, telemetry_arrives, alert_fires, blocked).
# Designed so the demo traverses the whole range of results.
_DEFAULT_OUTCOMES: dict[str, dict] = {
    # Benign PowerShell: it is logged and also has a rule that alerts.
    "T1059.001": {"telemetry": True, "alert": True, "blocked": False,
                  "rule": "Suspicious PowerShell Download Cradle", "severity": "medium",
                  "detect_delay_s": 45},
    # Domain account enumeration: logged, but nobody alerts.
    "T1087.002": {"telemetry": True, "alert": False, "blocked": False},
    # Domain group enumeration: logged, but nobody alerts.
    "T1069.002": {"telemetry": True, "alert": False, "blocked": False},
    # Remote system discovery: NOT logged (blind spot).
    "T1018": {"telemetry": False, "alert": False, "blocked": False},
    # Kerberoasting: logged (EID 4769) and an alert fires.
    "T1558.003": {"telemetry": True, "alert": True, "blocked": False,
                  "rule": "Kerberoasting - Anomalous TGS Requests", "severity": "high",
                  "detect_delay_s": 120},
}


class SimulatedExecutor(Executor):
    name = "simulated"

    def __init__(self, sink: EventSink, outcomes: dict | None = None,
                 clock_offset_seconds: float = 1.5) -> None:
        self.sink = sink
        self.outcomes = outcomes or _DEFAULT_OUTCOMES
        self.clock_offset_seconds = clock_offset_seconds

    def _outcome(self, proc: Procedure) -> dict:
        return self.outcomes.get(proc.technique_id, {"telemetry": True, "alert": False, "blocked": False})

    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        outcome = self._outcome(proc)
        cmd = render_command(proc, marker)
        # Host clock = orchestrator clock minus the simulated offset.
        now = datetime.now(timezone.utc)
        started = now - timedelta(seconds=self.clock_offset_seconds)
        stdout = f"[sim] {proc.technique_id} executed on {host} with marker {marker}\n"
        ended = started + timedelta(milliseconds=250)

        if outcome.get("blocked"):
            return ExecResult(
                run_id=marker, command=cmd, user=user, pid=4242, exit_code=1,
                stdout="", stdout_hash=hashlib.sha256(b"").hexdigest(),
                started_at=started, ended_at=ended,
                clock_offset_seconds=self.clock_offset_seconds, blocked=True,
            )

        # Emit expected telemetry if applicable.
        if outcome.get("telemetry", True):
            for exp in proc.telemetry or ():
                self.sink.emit_telemetry(
                    host=host, marker=marker, logsource=exp.logsource,
                    event_id=exp.event_id,
                    fields={"indicators": list(exp.indicators), "command": cmd},
                    event_time=ended,
                )

        # Emit alert if applicable.
        if outcome.get("alert"):
            delay = outcome.get("detect_delay_s", 60)
            rule = outcome.get("rule") or (
                proc.expected_detections[0].rule_name if proc.expected_detections else "Generic rule"
            )
            self.sink.emit_alert(
                host=host, marker=marker, rule=rule,
                severity=outcome.get("severity", "medium"),
                event_time=ended, alert_time=ended + timedelta(seconds=delay),
            )

        return ExecResult(
            run_id=marker, command=cmd, user=user, pid=4242, exit_code=0,
            stdout=stdout, stdout_hash=hashlib.sha256(stdout.encode()).hexdigest(),
            started_at=started, ended_at=ended,
            clock_offset_seconds=self.clock_offset_seconds,
        )

    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        now = datetime.now(timezone.utc)
        # The simulated cleanup always succeeds (no residue).
        return ExecResult(
            run_id=marker,
            command=render_command(proc, marker, script=proc.cleanup) if proc.cleanup else "",
            user=user, pid=4243, exit_code=0, stdout="[sim] cleanup ok\n",
            stdout_hash="", started_at=now, ended_at=now,
        )
