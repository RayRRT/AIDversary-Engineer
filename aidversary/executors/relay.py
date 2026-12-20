"""Ejecutor por relay (fase 5).

El camino comercial contempla un *relay* ligero (en Rust) desplegado cerca del
objetivo: el orquestador le manda la orden ya renderizada y el relay la ejecuta y
devuelve la evidencia. Aqui va el lado del orquestador: un ``RelayExecutor`` que
implementa la interfaz ``Executor`` y habla un PROTOCOLO JSON por lineas,
independiente del lenguaje del relay.

El protocolo (una peticion y una respuesta por linea, UTF-8):

  peticion  {"op":"run"|"cleanup","run_id","marker","user","host","executor","command"}
  respuesta {"exit_code":int,"stdout":str,"pid":int|null,"blocked":bool,
             "error":str,"started_at":iso8601,"ended_at":iso8601}

El marcador y los parametros se sustituyen EN EL NUCLEO (render_command) antes de
enviar, igual que en los demas ejecutores: el relay solo ejecuta lo que recibe.
El transporte es inyectable: por defecto lanza el relay como subproceso (una
invocacion por peticion); en pruebas se inyecta un transporte en proceso.

El relay de referencia en Python esta en ``relay_reference.py``; el relay de
produccion en Rust, en ``rust/aidv-relay`` (mismo protocolo).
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
    """Construye la peticion del protocolo (comando ya renderizado)."""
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
    """Convierte la respuesta del protocolo en un ExecResult, calculando el hash
    de la salida en el nucleo (no se confia al relay)."""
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
    """Transporte por defecto: lanza el relay como subproceso y le pasa UNA
    peticion por stdin, leyendo UNA respuesta por stdout. Sin estado entre
    llamadas (robusto; un relay colgado no arrastra al siguiente)."""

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
            return {"exit_code": 1, "error": f"relay sin respuesta: {proc.stderr[:200]}"}
        return json.loads(out[-1])


class RelayExecutor(Executor):
    """Ejecutor que delega en un relay por el protocolo JSON."""

    name = "relay"

    def __init__(self, transport: Transport) -> None:
        self.transport = transport

    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        command = render_command(proc, marker)
        req = encode_request("run", proc, host, marker, user, command)
        try:
            resp = self.transport(req)
        except Exception as exc:  # transporte/relay caido -> error, no se mide
            return self._error(marker, command, user, f"fallo del relay: {exc}")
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
            return self._error(marker, command, user, f"fallo del relay (cleanup): {exc}")
        return decode_response(resp, run_id=marker, command=command, user=user)

    @staticmethod
    def _error(marker: str, command: str, user: str, msg: str) -> ExecResult:
        now = datetime.now(timezone.utc)
        return ExecResult(run_id=marker, command=command, user=user, pid=None,
                          exit_code=1, stdout="", stdout_hash="",
                          started_at=now, ended_at=now, error=msg)
