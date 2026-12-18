"""Traza de auditoria append-only, encadenada por hash.

Cada accion queda registrada, atada al ejercicio y al alcance, en un
almacenamiento al que solo se puede anadir (propuesta: seccion "Traza de
auditoria"). Cada entrada incluye el hash de la anterior, de modo que alterar o
borrar una entrada rompe la cadena y ``verify_chain`` lo detecta.

En fase 1 el almacen es un fichero JSON Lines. La copia WORM (S3 Object Lock) y
los sellos firmados periodicos llegan en el modo comercial. La interfaz no
expone metodos de update/delete a proposito.

Sin datos sensibles: ``redact`` borra claves que parezcan secretos antes de
escribir (la credencial se registra por id, nunca por valor).
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .canonical import canonical_json, sha256_hex

GENESIS = "0" * 64

_SECRET_HINTS = (
    "password", "passwd", "secret", "token", "apikey", "api_key",
    "credential_value", "private_key", "authorization", "cookie",
)


def redact(obj: Any) -> Any:
    """Redacta recursivamente valores cuyas claves parezcan secretos."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if any(hint in str(k).lower() for hint in _SECRET_HINTS):
                out[k] = "***REDACTED***"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


@dataclass
class TraceEntry:
    seq: int
    at: str
    exercise: str
    scope_hash: str
    actor: str          # agente/operador/sistema
    event: str          # tipo de evento
    data: dict[str, Any]
    prev_hash: str
    entry_hash: str
    priority: str = "normal"   # "high" para rechazos del guardarrail y kill switch

    def to_json(self) -> str:
        return canonical_json(
            {
                "seq": self.seq,
                "at": self.at,
                "exercise": self.exercise,
                "scope_hash": self.scope_hash,
                "actor": self.actor,
                "event": self.event,
                "priority": self.priority,
                "data": self.data,
                "prev_hash": self.prev_hash,
                "entry_hash": self.entry_hash,
            }
        )


def _compute_hash(payload: dict[str, Any], prev_hash: str) -> str:
    return sha256_hex(prev_hash + canonical_json(payload))


class AuditTrace:
    """Traza encadenada por hash sobre un fichero append-only (JSON Lines)."""

    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash, self._seq = self._tail_state()

    def _tail_state(self) -> tuple[str, int]:
        if not self.path.is_file():
            return GENESIS, 0
        last_hash, seq = GENESIS, 0
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                entry = __import__("json").loads(line)
                last_hash = entry["entry_hash"]
                seq = entry["seq"]
        return last_hash, seq

    def append(
        self,
        *,
        exercise: str,
        scope_hash: str,
        actor: str,
        event: str,
        data: dict[str, Any] | None = None,
        priority: str = "normal",
    ) -> TraceEntry:
        with self._lock:
            self._seq += 1
            payload = {
                "seq": self._seq,
                "at": datetime.now(timezone.utc).isoformat(),
                "exercise": exercise,
                "scope_hash": scope_hash,
                "actor": actor,
                "event": event,
                "priority": priority,
                "data": redact(data or {}),
                "prev_hash": self._last_hash,
            }
            entry_hash = _compute_hash(payload, self._last_hash)
            entry = TraceEntry(entry_hash=entry_hash, **payload)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(entry.to_json() + "\n")
            self._last_hash = entry_hash
            return entry

    def entries(self) -> Iterator[dict[str, Any]]:
        if not self.path.is_file():
            return
        import json

        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    yield json.loads(line)

    def verify_chain(self) -> tuple[bool, str]:
        """Recorre la cadena y comprueba que ningun eslabon fue alterado.

        Devuelve (ok, motivo). Recalcula cada hash a partir del contenido y del
        hash previo; cualquier modificacion, borrado o reordenacion lo rompe.
        """
        prev = GENESIS
        expected_seq = 0
        for entry in self.entries():
            expected_seq += 1
            if entry.get("seq") != expected_seq:
                return False, f"secuencia rota en seq={entry.get('seq')} (esperada {expected_seq})"
            if entry.get("prev_hash") != prev:
                return False, f"prev_hash no encadena en seq={entry.get('seq')}"
            payload = {
                "seq": entry["seq"],
                "at": entry["at"],
                "exercise": entry["exercise"],
                "scope_hash": entry["scope_hash"],
                "actor": entry["actor"],
                "event": entry["event"],
                "priority": entry.get("priority", "normal"),
                "data": entry["data"],
                "prev_hash": entry["prev_hash"],
            }
            recomputed = _compute_hash(payload, prev)
            if recomputed != entry.get("entry_hash"):
                return False, f"hash alterado en seq={entry['seq']}"
            prev = entry["entry_hash"]
        return True, f"cadena integra ({expected_seq} entradas)"
