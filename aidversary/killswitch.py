"""Global kill switch (phase 1).

The architecture describes two levels (global and fine-grained) that cut in
from the outside and revoke credentials. In phase 1, console-only, we implement
the GLOBAL level with the properties the design requires and that can indeed be
met without sandbox infrastructure yet:

- Out of band: it is its own endpoint (here, a file/flag and an ``engage``
  method that does not go through any agent or the model).
- Fail-closed: the loop checks ``is_engaged`` before EVERY step; if the flag is
  set, no new step begins. The effect is immediate.
- Measurable: between ``engage()`` and the loop's next check there is no wait;
  the <5 s target is met because the check precedes each step.
- Audited: who engaged it, when and at what level are recorded in the trace by
  whoever calls ``engage`` (see loop.py).

The per-runner and per-agent level comes in later phases (sandboxes, secret
grants). Here we leave the hook (``engaged_scopes``) so the interface does not
have to be reworked.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class KillSwitchStatus:
    engaged: bool
    level: str
    reason: str
    who: str
    at: datetime | None


class KillSwitch:
    """Thread-safe stop switch.

    It does not ask anyone to stop: it only sets a flag that the loop honors
    before each step. 'Really killing' (process tree, revoking credentials)
    lives in the executor and the secrets manager; in phase 1 the flag is enough
    because execution is synchronous and the loop is the only one launching
    steps.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._engaged = False
        self._level = ""
        self._reason = ""
        self._who = ""
        self._at: datetime | None = None
        # Fine-grained level (phase 3): stop by scope/agent without halting all.
        self._scopes: dict[str, KillSwitchStatus] = {}
        # Listeners to notify when a scope is engaged (e.g. the secrets manager,
        # to revoke its ephemeral credentials).
        self._listeners: list = []

    def engage(self, reason: str, who: str, level: str = "global") -> KillSwitchStatus:
        with self._lock:
            self._engaged = True
            self._level = level
            self._reason = reason
            self._who = who
            self._at = datetime.now(timezone.utc)
            # Build the status in here: self.status() would reacquire the lock
            # (not reentrant) and deadlock.
            status = KillSwitchStatus(
                engaged=self._engaged, level=self._level, reason=self._reason,
                who=self._who, at=self._at,
            )
            listeners = list(self._listeners)
        # Notify outside the lock so we do not deadlock if a listener reenters.
        for cb in listeners:
            cb(None, status)   # scope=None => global stop
        return status

    def engage_scope(self, scope_id: str, reason: str, who: str) -> KillSwitchStatus:
        """Fine-grained level: stops only ``scope_id`` (a runner/agent/exercise),
        without halting the rest. The global stop always prevails over this."""
        with self._lock:
            status = KillSwitchStatus(
                engaged=True, level="scope", reason=reason, who=who,
                at=datetime.now(timezone.utc),
            )
            self._scopes[scope_id] = status
            listeners = list(self._listeners)
        for cb in listeners:
            cb(scope_id, status)
        return status

    def add_listener(self, callback) -> None:
        """Register ``callback(scope_id_or_None, status)`` for each engage.

        ``scope_id=None`` means global stop. The secrets manager uses it to
        revoke leases when the kill switch is engaged."""
        with self._lock:
            self._listeners.append(callback)

    def engaged_scopes(self) -> dict[str, KillSwitchStatus]:
        with self._lock:
            return dict(self._scopes)

    def reset(self) -> None:
        """Resuming requires an explicit action (the proposal requires it)."""
        with self._lock:
            self._engaged = False
            self._level = ""
            self._reason = ""
            self._who = ""
            self._at = None
            self._scopes.clear()

    def reset_scope(self, scope_id: str) -> None:
        with self._lock:
            self._scopes.pop(scope_id, None)

    @property
    def is_engaged(self) -> bool:
        with self._lock:
            return self._engaged

    def is_engaged_for(self, scope_id: str) -> bool:
        """True if there is a global stop OR a fine-grained stop for ``scope_id``."""
        with self._lock:
            return self._engaged or scope_id in self._scopes

    def status(self) -> KillSwitchStatus:
        with self._lock:
            return KillSwitchStatus(
                engaged=self._engaged,
                level=self._level,
                reason=self._reason,
                who=self._who,
                at=self._at,
            )
