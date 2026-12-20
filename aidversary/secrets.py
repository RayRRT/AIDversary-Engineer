"""Ephemeral credentials (phase 3).

Each runner/agent receives short-lived credentials, tied to its scope, that are
revoked when it finishes or when the kill switch fires. In phase 1 the secret
came from an environment variable; here the *lease* is introduced: it is issued
with a TTL, can be renewed and is revoked.

``SecretsProvider`` is the interface. ``EphemeralSecretsProvider`` is an
in-memory implementation, complete and testable without infrastructure
(injectable clock). ``OpenBaoProvider`` is the production adapter: it talks to
an OpenBao/Vault server (dynamic secrets engine) and is documented as a seam; it
needs the server and is not validated here.

Integration with the kill switch: ``bind_kill_switch`` registers a listener that
revokes the leases of the stopped scope (or all of them, if the stop is global).
"""
from __future__ import annotations

import secrets as _pysecrets
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable


@dataclass(frozen=True)
class Lease:
    """A short-lived credential lease."""

    lease_id: str
    scope_id: str
    role: str
    secret_ref: str          # opaque reference to the secret (NEVER the cleartext value)
    issued_at: datetime
    expires_at: datetime
    revoked: bool = False

    def is_valid(self, now: datetime) -> bool:
        return (not self.revoked) and now < self.expires_at


class SecretsProvider(ABC):
    """Issues, queries and revokes ephemeral credentials by scope."""

    @abstractmethod
    def issue(self, scope_id: str, role: str, ttl_seconds: float) -> Lease:
        ...

    @abstractmethod
    def get(self, lease_id: str) -> Lease | None:
        ...

    @abstractmethod
    def revoke(self, lease_id: str) -> bool:
        ...

    @abstractmethod
    def revoke_scope(self, scope_id: str) -> int:
        """Revoke all leases of a scope. Returns how many were revoked."""

    @abstractmethod
    def revoke_all(self) -> int:
        ...

    def bind_kill_switch(self, kill_switch) -> None:
        """When the kill switch engages, revoke the affected leases."""
        def _on_kill(scope_id, status):
            if scope_id is None:
                self.revoke_all()
            else:
                self.revoke_scope(scope_id)
        kill_switch.add_listener(_on_kill)


class EphemeralSecretsProvider(SecretsProvider):
    """In-memory provider with TTL and revocation. Injectable clock for tests.

    It does not store cleartext credential values: it generates an opaque
    ``secret_ref``. The real value, in production, is delivered by OpenBao and
    never goes through the trace (see ``redact`` in trace.py)."""

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._leases: dict[str, Lease] = {}

    def issue(self, scope_id: str, role: str, ttl_seconds: float) -> Lease:
        now = self._clock()
        lease_id = _pysecrets.token_hex(8)
        lease = Lease(
            lease_id=lease_id, scope_id=scope_id, role=role,
            secret_ref=f"ephemeral:{role}:{_pysecrets.token_hex(6)}",
            issued_at=now, expires_at=now + timedelta(seconds=ttl_seconds),
        )
        self._leases[lease_id] = lease
        return lease

    def get(self, lease_id: str) -> Lease | None:
        return self._leases.get(lease_id)

    def valid(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        return bool(lease and lease.is_valid(self._clock()))

    def revoke(self, lease_id: str) -> bool:
        lease = self._leases.get(lease_id)
        if lease is None or lease.revoked:
            return False
        self._leases[lease_id] = Lease(**{**lease.__dict__, "revoked": True})
        return True

    def revoke_scope(self, scope_id: str) -> int:
        n = 0
        for lid, lease in list(self._leases.items()):
            if lease.scope_id == scope_id and not lease.revoked:
                self.revoke(lid)
                n += 1
        return n

    def revoke_all(self) -> int:
        n = 0
        for lid, lease in list(self._leases.items()):
            if not lease.revoked:
                self.revoke(lid)
                n += 1
        return n

    def active_leases(self) -> list[Lease]:
        now = self._clock()
        return [l for l in self._leases.values() if l.is_valid(now)]


class OpenBaoProvider(SecretsProvider):
    """Production adapter (seam). It would talk to an OpenBao/Vault server using
    its dynamic secrets engine: ``issue`` -> POST to a role path (e.g.
    ``/v1/ad/creds/<role>``) returning credential + lease_id + TTL; ``revoke``
    -> ``/v1/sys/leases/revoke``. Not instantiated without a server.

    The interface shape is kept so that plugging it in does not touch the core.
    """

    def __init__(self, address: str, token: str, verify: bool | str = True) -> None:
        self.address = address
        self.token = token
        self.verify = verify

    def _unavailable(self):
        raise NotImplementedError(
            "OpenBaoProvider is a seam: it requires a reachable OpenBao/Vault "
            "server and a token. Configure the address and re-enable it."
        )

    def issue(self, scope_id, role, ttl_seconds):  # pragma: no cover - seam
        self._unavailable()

    def get(self, lease_id):  # pragma: no cover - seam
        self._unavailable()

    def revoke(self, lease_id):  # pragma: no cover - seam
        self._unavailable()

    def revoke_scope(self, scope_id):  # pragma: no cover - seam
        self._unavailable()

    def revoke_all(self):  # pragma: no cover - seam
        self._unavailable()
