"""WinRM executor, without installing anything on the hosts ("agentless" path,
phase 1). Speaks WinRM (5985/5986) from the orchestrator using pywinrm.

It is not an offensive C2: there is no EDR evasion or obfuscation. The goal is
to measure, and the client knows this is running.

Marker correlation
------------------
pywinrm encodes the script in ``-EncodedCommand <base64>``, so the marker does
NOT appear literally in the command line that Sysmon sees (it stays inside the
base64). Moreover, child processes (e.g. net.exe) never carry the marker in
their own line. So that the marker is correlatable by TEXT SEARCH
(without depending on the field extractions of the Sysmon TA, which are not
always present), the executor:

  1. Encodes an OUTER script (absorbs all the complex quoting) that
  2. relaunches the technique in a CHILD PowerShell with ``-Command "<technique>"``.

This way the real command line of the child process contains the literal marker
(``aidversary-run:<run_id>``), and Sysmon records it in ``CommandLine``; the
grandchildren (net.exe, etc.) inherit it in ``ParentCommandLine``. A full-term
search of the marker finds the whole run tree, without false
negatives from encoding or from missing field extractions.

pywinrm is imported lazily so that the simulated path and the tests
do not depend on it.
"""
from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone

from ..config import WinRMConfig
from ..models import Procedure
from .base import ExecResult, Executor, render_command


class WinRMExecutor(Executor):
    name = "winrm"

    def __init__(self, config: WinRMConfig) -> None:
        if not config.configured:
            raise ValueError(
                "WinRM not configured: set AIDVERSARY_WINRM_USER/PASSWORD in .env"
            )
        self.config = config

    def _session(self, host: str):
        try:
            import winrm  # type: ignore
        except ImportError as exc:  # pragma: no cover - depends on the real environment
            raise RuntimeError(
                "pywinrm is missing. Install the dependencies: pip install -r requirements.txt"
            ) from exc
        endpoint = f"{self.config.scheme}://{host}:{self.config.port}/wsman"
        return winrm.Session(
            endpoint,
            auth=(self.config.user, self.config.password),
            transport=self.config.transport,
        )

    @staticmethod
    def wrap_outer(run_id: str, script: str) -> str:
        """Outer script that relaunches ``script`` in a child PowerShell with the
        LITERAL marker in the command line, without breaking the script's
        quotes.

        The child receives a ``-Command`` that: (1) leaves the marker as a literal
        string (``aidversary-run:<run_id>``) -> Sysmon sees it in CommandLine and the
        children (net.exe) inherit it in ParentCommandLine; (2) runs the technique
        decoded from base64 as a scriptblock, so that the script's double quotes
        are preserved (PowerShell's native argument passing would
        destroy them if they were literal in the command line). The child's exit
        code is propagated.
        """
        import base64 as _b64
        enc = _b64.b64encode(script.encode("utf-16-le")).decode("ascii")
        pwsh = r'"$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"'
        # The inner command only uses SINGLE quotes (they survive native
        # argument passing); it goes in a single-quoted here-string in the
        # outer one, so it suffers no expansion or escaping.
        inner = (
            f"$null='aidversary-run:{run_id}'; "
            "& ([scriptblock]::Create("
            "[Text.Encoding]::Unicode.GetString("
            f"[Convert]::FromBase64String('{enc}'))))"
        )
        return (
            "$ErrorActionPreference='Continue'\n"
            f"$env:AIDVERSARY_MARKER='{run_id}'\n"
            "$inner=@'\n"
            f"{inner}\n"
            "'@\n"
            f"& {pwsh} -NoProfile -NonInteractive -ExecutionPolicy Bypass "
            "-Command $inner\n"
            "exit $LASTEXITCODE\n"
        )

    def _run_ps(self, host: str, run_id: str, script: str, user: str) -> ExecResult:
        session = self._session(host)
        started = datetime.now(timezone.utc)
        # Encoded outer script (absorbs the quoting); the marker stays
        # literal in the command line of the child PowerShell.
        outer = self.wrap_outer(run_id, script)
        b64 = base64.b64encode(outer.encode("utf-16-le")).decode("ascii")
        try:  # pragma: no cover - requires lab
            result = session.run_cmd(
                "powershell",
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", b64],
            )
        except Exception as exc:  # pragma: no cover
            ended = datetime.now(timezone.utc)
            # Transport failure: could not run; not measurable.
            return ExecResult(
                run_id=run_id, command=script, user=user, pid=None, exit_code=-1,
                stdout="", stdout_hash="", started_at=started, ended_at=ended,
                error=f"WinRM failure: {exc}",
            )
        ended = datetime.now(timezone.utc)
        stdout = result.std_out.decode("utf-8", "replace") if result.std_out else ""
        stderr = result.std_err.decode("utf-8", "replace") if result.std_err else ""
        # Blocking heuristic: typical AppLocker/EDR codes or clear messages.
        blocked = _looks_blocked(result.status_code, stderr)
        return ExecResult(
            run_id=run_id, command=script, user=user, pid=None,
            exit_code=result.status_code, stdout=stdout,
            stdout_hash=hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            started_at=started, ended_at=ended, blocked=blocked,
            error="" if result.status_code == 0 or blocked else stderr.strip()[:500],
        )

    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        cmd = render_command(proc, marker)
        return self._run_ps(host, marker, cmd, user)

    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        if not proc.cleanup:
            now = datetime.now(timezone.utc)
            return ExecResult(marker, "", user, None, 0, "", "", now, now)
        # Run the cleanup step (not the main command).
        cleanup_script = render_command(proc, marker, script=proc.cleanup)
        return self._run_ps(host, marker, cleanup_script, user)


def _looks_blocked(status_code: int, stderr: str) -> bool:
    text = (stderr or "").lower()
    hints = ("blocked by group policy", "applocker", "this program is blocked",
             "operation did not complete successfully because the file contains a virus")
    return any(h in text for h in hints)
