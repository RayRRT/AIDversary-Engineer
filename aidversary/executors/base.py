"""Interfaz del ejecutor.

La ejecucion es enteramente determinista y no hay IA en esta capa. El ejecutor
lanza el procedimiento y su limpieza en el host y registra la evidencia:
run_id, comando exacto, usuario, PID, codigo de salida, hash de la salida y
marcas de tiempo del propio host.

Siempre que el procedimiento lo admita se inyecta el ``run_id`` como marcador
(un argumento inocuo, nombre de fichero o variable de entorno) para buscarlo
literalmente en el SIEM.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime

from ..models import Procedure


@dataclass
class ExecResult:
    run_id: str
    command: str              # comando efectivo, ya con marcador y parametros
    user: str
    pid: int | None
    exit_code: int
    stdout: str
    stdout_hash: str
    started_at: datetime      # reloj del host
    ended_at: datetime        # reloj del host
    clock_offset_seconds: float = 0.0
    blocked: bool = False     # un control impidio la ejecucion (EDR/AppLocker)
    error: str = ""           # vacio si todo fue bien

    @property
    def failed(self) -> bool:
        return bool(self.error)


def render_command(
    proc: Procedure,
    marker: str,
    params: dict[str, str] | None = None,
    script: str | None = None,
) -> str:
    """Sustituye {marker} y los {parametros} en un script del procedimiento.

    Por defecto renderiza ``proc.command``; con ``script`` se puede renderizar
    otro texto del mismo procedimiento (p. ej. ``proc.cleanup``) con las mismas
    sustituciones.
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
    """Contrato comun de los tres caminos (sin agente, ejecutor propio, nube)."""

    name: str = "base"

    @abstractmethod
    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        """Ejecuta el procedimiento en el host y devuelve la evidencia."""

    @abstractmethod
    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        """Ejecuta el paso de limpieza. Si falla, el host queda 'sucio'."""
