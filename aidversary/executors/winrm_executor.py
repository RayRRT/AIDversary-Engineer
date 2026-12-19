"""Ejecutor por WinRM, sin instalar nada en los hosts (camino "sin agente",
fase 1). Habla WinRM (5985/5986) desde el orquestador usando pywinrm.

No es un C2 ofensivo: no hay evasion de EDR ni ofuscacion. El objetivo es
medir, y el cliente sabe que esto corre.

Correlacion del marcador
------------------------
pywinrm codifica el script en ``-EncodedCommand <base64>``, asi que el marcador
NO aparece literal en la linea de comandos que ve Sysmon (queda dentro del
base64). Ademas, los procesos hijo (p. ej. net.exe) nunca llevan el marcador en
su propia linea. Para que el marcador sea correlacionable por BUSQUEDA DE TEXTO
(sin depender de las extracciones de campo de la TA de Sysmon, que no siempre
estan), el ejecutor:

  1. Codifica un script EXTERNO (absorbe todo el quoting complejo) que
  2. relanza la tecnica en un PowerShell HIJO con ``-Command "<tecnica>"``.

Asi la linea de comandos real del proceso hijo contiene el marcador literal
(``aidversary-run:<run_id>``), y Sysmon lo registra en ``CommandLine``; los
nietos (net.exe, etc.) lo heredan en ``ParentCommandLine``. Una busqueda por
termino pleno del marcador encuentra todo el arbol del run, sin falsos
negativos por codificacion ni por falta de extracciones de campo.

pywinrm se importa de forma perezosa para que el camino simulado y las pruebas
no dependan de el.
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

    @staticmethod
    def wrap_outer(run_id: str, script: str) -> str:
        """Script externo que relanza ``script`` en un PowerShell hijo con el
        marcador LITERAL en la linea de comandos, sin romper las comillas del
        script.

        El hijo recibe un ``-Command`` que: (1) deja el marcador como cadena
        literal (``aidversary-run:<run_id>``) -> Sysmon lo ve en CommandLine y los
        hijos (net.exe) lo heredan en ParentCommandLine; (2) ejecuta la tecnica
        decodificada de base64 como scriptblock, de modo que las comillas dobles
        del script se conservan (el paso de argumentos nativo de PowerShell las
        destrozaria si fueran literales en la linea de comandos). El codigo de
        salida del hijo se propaga.
        """
        import base64 as _b64
        enc = _b64.b64encode(script.encode("utf-16-le")).decode("ascii")
        pwsh = r'"$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"'
        # El comando interno solo usa comillas SIMPLES (sobreviven al paso de
        # argumentos nativo); va en un here-string de comillas simples en el
        # externo, asi no sufre expansion ni escapado.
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
        # Script externo codificado (absorbe el quoting); el marcador queda
        # literal en la linea de comandos del PowerShell hijo.
        outer = self.wrap_outer(run_id, script)
        b64 = base64.b64encode(outer.encode("utf-16-le")).decode("ascii")
        try:  # pragma: no cover - requiere lab
            result = session.run_cmd(
                "powershell",
                ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                 "-EncodedCommand", b64],
            )
        except Exception as exc:  # pragma: no cover
            ended = datetime.now(timezone.utc)
            # Fallo de transporte: no se pudo ejecutar; no es medible.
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
        # Ejecuta el paso de limpieza (no el comando principal).
        cleanup_script = render_command(proc, marker, script=proc.cleanup)
        return self._run_ps(host, marker, cleanup_script, user)


def _looks_blocked(status_code: int, stderr: str) -> bool:
    text = (stderr or "").lower()
    hints = ("blocked by group policy", "applocker", "this program is blocked",
             "operation did not complete successfully because the file contains a virus")
    return any(h in text for h in hints)
