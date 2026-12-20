"""Append-only audit trace, hash-chained.

Every action is recorded, tied to the exercise and the scope, in append-only
storage (proposal: "Audit trace" section). Each entry includes the hash of the
previous one, so altering or deleting an entry breaks the chain and
``verify_chain`` detects it.

In phase 1 the store is a JSON Lines file. The WORM copy (S3 Object Lock) and
periodic signed seals come in the commercial mode. The interface deliberately
does not expose update/delete methods.

No sensitive data: ``redact`` wipes keys that look like secrets before writing
(the credential is recorded by id, never by value).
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
    """Recursively redact values whose keys look like secrets."""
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
    actor: str          # agent/operator/system
    event: str          # event type
    data: dict[str, Any]
    prev_hash: str
    entry_hash: str
    priority: str = "normal"   # "high" for guardrail denials and kill switch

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
    """Hash-chained trace over an append-only file (JSON Lines)."""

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
        """Walk the chain and check that no link was altered.

        Returns (ok, reason). Recomputes each hash from the content and the
        previous hash; any modification, deletion or reordering breaks it.
        """
        prev = GENESIS
        expected_seq = 0
        for entry in self.entries():
            expected_seq += 1
            if entry.get("seq") != expected_seq:
                return False, f"sequence broken at seq={entry.get('seq')} (expected {expected_seq})"
            if entry.get("prev_hash") != prev:
                return False, f"prev_hash does not chain at seq={entry.get('seq')}"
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
                return False, f"hash altered at seq={entry['seq']}"
            prev = entry["entry_hash"]
        return True, f"chain intact ({expected_seq} entries)"
