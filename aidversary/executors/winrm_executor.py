"""Ejecutor por WinRM, sin instalar nada en los hosts (camino "sin agente",
fase 1). Habla WinRM (5985/5986) desde el orquestador usando pywinrm.

No es un C2 ofensivo: no hay evasion de EDR ni ofuscacion. El objetivo es
medir, y el cliente sabe que esto corre. El marcador (run_id) se inyecta como
variable de entorno del proceso remoto para poder buscarlo literalmente en el
SIEM (p.ej. en la linea de comandos de Sysmon EID 1).

pywinrm se importa de forma perezosa para que el camino simulado y las pruebas
no dependan de el.
"""
from __future__ import annotations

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
                "WinRM no configurado: define AIDVERSARY_WINRM_USER/PASSWORD en .env"
            )
        self.config = config

    def _session(self, host: str):
        try:
            import winrm  # type: ignore
        except ImportError as exc:  # pragma: no cover - depende del entorno real
            raise RuntimeError(
                "Falta pywinrm. Instala las dependencias: pip install -r requirements.txt"
            ) from exc
        endpoint = f"{self.config.scheme}://{host}:{self.config.port}/wsman"
        return winrm.Session(
            endpoint,
            auth=(self.config.user, self.config.password),
            transport=self.config.transport,
        )

    def _run_ps(self, host: str, run_id: str, script: str, user: str) -> ExecResult:
        session = self._session(host)
        started = datetime.now(timezone.utc)
        # El marcador viaja como variable de entorno del proceso remoto.
        wrapped = f"$env:AIDVERSARY_MARKER = '{run_id}'\n{script}"
        try:
            result = session.run_ps(wrapped)  # pragma: no cover - requiere lab
        except Exception as exc:  # pragma: no cover
            ended = datetime.now(timezone.utc)
            return ExecResult(
                run_id=run_id, command=script, user=user, pid=None, exit_code=-1,
                stdout="", stdout_hash="", started_at=started, ended_at=ended,
                error=f"fallo WinRM: {exc}",
            )
        ended = datetime.now(timezone.utc)
        stdout = result.std_out.decode("utf-8", "replace") if result.std_out else ""
        stderr = result.std_err.decode("utf-8", "replace") if result.std_err else ""
        # Heuristica de bloqueo: codigos tipicos de AppLocker/EDR o mensajes claros.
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
        return self._run_ps(host, marker, render_command(proc, marker), user)


def _looks_blocked(status_code: int, stderr: str) -> bool:
    text = (stderr or "").lower()
    hints = ("blocked by group policy", "applocker", "this program is blocked",
             "operation did not complete successfully because the file contains a virus")
    return any(h in text for h in hints)
