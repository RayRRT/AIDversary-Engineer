"""Relay de referencia en Python (fase 5).

Implementa el lado del relay del protocolo JSON por lineas: lee peticiones de
stdin y ejecuta el comando en la maquina local, devolviendo la evidencia. Es la
referencia ejecutable del protocolo (el relay de produccion en Rust habla el
mismo). Util para probar ``RelayExecutor`` de punta a punta sin el binario Rust.

AVISO: este relay EJECUTA lo que recibe. Pensado para el host objetivo en un
laboratorio autorizado. No lo expongas sin autenticacion.

Uso: ``python -m aidversary.executors.relay_reference`` (una peticion por linea).
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone


def handle(request: dict) -> dict:
    command = request.get("command", "")
    executor = (request.get("executor") or "cmd").lower()
    started = datetime.now(timezone.utc)
    try:
        if executor in ("powershell", "pwsh"):
            argv = ["powershell", "-NoProfile", "-NonInteractive", "-Command", command]
        elif executor in ("sh", "bash"):
            argv = ["bash", "-c", command]
        else:
            argv = ["cmd", "/c", command]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        ended = datetime.now(timezone.utc)
        return {
            "exit_code": proc.returncode,
            "stdout": (proc.stdout or "") + (proc.stderr or ""),
            "pid": None,
            "blocked": False,
            "error": "",
            "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
        }
    except Exception as exc:
        ended = datetime.now(timezone.utc)
        return {
            "exit_code": 1, "stdout": "", "pid": None, "blocked": False,
            "error": str(exc), "started_at": started.isoformat(),
            "ended_at": ended.isoformat(),
        }


def main() -> int:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            request = json.loads(raw)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps({"exit_code": 1, "error": "json invalido"}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle(request)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
