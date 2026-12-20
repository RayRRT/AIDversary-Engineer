"""Credenciales efimeras (fase 3).

Cada runner/agente recibe credenciales de corta vida, atadas a su alcance, que
se revocan al terminar o cuando salta el kill switch. En fase 1 el secreto venia
de una variable de entorno; aqui se introduce el *arrendamiento* (lease): se
emite con un TTL, se puede renovar y se revoca.

``SecretsProvider`` es la interfaz. ``EphemeralSecretsProvider`` es una
implementacion en memoria, completa y probable sin infraestructura (reloj
inyectable). ``OpenBaoProvider`` es el adaptador de produccion: habla con un
servidor OpenBao/Vault (motor de secretos dinamicos) y queda documentado como
seam; necesita el servidor y no se valida aqui.

Integracion con el kill switch: ``bind_kill_switch`` registra un oyente que
revoca los leases del alcance parado (o todos, si la parada es global).
"""
from __future__ import annotations

import secrets as _pysecrets
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable


@dataclass(frozen=True)
class Lease:
    """Un arrendamiento de credencial de corta vida."""

    lease_id: str
    scope_id: str
    role: str
    secret_ref: str          # referencia opaca al secreto (NUNCA el valor en claro)
    issued_at: datetime
    expires_at: datetime
    revoked: bool = False

    def is_valid(self, now: datetime) -> bool:
        return (not self.revoked) and now < self.expires_at


class SecretsProvider(ABC):
    """Emite, consulta y revoca credenciales efimeras por alcance."""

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
        """Revoca todos los leases de un alcance. Devuelve cuantos revoco."""

    @abstractmethod
    def revoke_all(self) -> int:
        ...

    def bind_kill_switch(self, kill_switch) -> None:
        """Al activarse el kill switch, revoca los leases afectados."""
        def _on_kill(scope_id, status):
            if scope_id is None:
                self.revoke_all()
            else:
                self.revoke_scope(scope_id)
        kill_switch.add_listener(_on_kill)


class EphemeralSecretsProvider(SecretsProvider):
    """Proveedor en memoria con TTL y revocacion. Reloj inyectable para pruebas.

    No guarda valores de credencial en claro: genera una ``secret_ref`` opaca.
    El valor real, en produccion, lo entrega OpenBao y nunca pasa por la traza
    (ver ``redact`` en trace.py)."""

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
    """Adaptador de produccion (seam). Hablaria con un servidor OpenBao/Vault
    usando su motor de secretos dinamicos: ``issue`` -> POST a una ruta de rol
    (p. ej. ``/v1/ad/creds/<role>``) devolviendo credencial + lease_id + TTL;
    ``revoke`` -> ``/v1/sys/leases/revoke``. No se instancia sin servidor.

    Se deja la forma de la interfaz para que enchufarlo no toque el nucleo.
    """

    def __init__(self, address: str, token: str, verify: bool | str = True) -> None:
        self.address = address
        self.token = token
        self.verify = verify

    def _unavailable(self):
        raise NotImplementedError(
            "OpenBaoProvider es un seam: requiere un servidor OpenBao/Vault "
            "accesible y un token. Configura la direccion y vuelve a habilitarlo."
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
