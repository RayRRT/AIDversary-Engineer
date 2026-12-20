"""Executor interface.

Execution is entirely deterministic and there is no AI in this layer. The
executor launches the procedure and its cleanup on the host and records the
evidence: run_id, exact command, user, PID, exit code, hash of the output and
timestamps from the host itself.

Whenever the procedure allows it, the ``run_id`` is injected as a marker
(an innocuous argument, file name or environment variable) so it can be
searched for literally in the SIEM.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from ..models import Procedure


@dataclass
class ExecResult:
    run_id: str
    command: str              # effective command, already with marker and parameters
    user: str
    pid: int | None
    exit_code: int
    stdout: str
    stdout_hash: str
    started_at: datetime      # host clock
    ended_at: datetime        # host clock
    clock_offset_seconds: float = 0.0
    blocked: bool = False     # a control blocked execution (EDR/AppLocker)
    error: str = ""           # empty if all went well

    @property
    def failed(self) -> bool:
        return bool(self.error)


def render_command(
    proc: Procedure,
    marker: str,
    params: dict[str, str] | None = None,
    script: str | None = None,
) -> str:
    """Substitute {marker} and the {parameters} in a procedure script.

    By default it renders ``proc.command``; with ``script`` you can render
    another text from the same procedure (e.g. ``proc.cleanup``) with the same
    substitutions.
    """
    values = dict(proc.parameters)
    if params:
        values.update(params)
    values["marker"] = marker
    cmd = proc.command if script is None else script
    for key, val in values.items():
        cmd = cmd.replace("{" + key + "}", str(val))
    return cmd


class Executor(ABC):
    """Common contract for the three paths (agentless, own executor, cloud)."""

    name: str = "base"

    @abstractmethod
    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        """Run the procedure on the host and return the evidence."""

    @abstractmethod
    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        """Run the cleanup step. If it fails, the host is left 'dirty'."""
