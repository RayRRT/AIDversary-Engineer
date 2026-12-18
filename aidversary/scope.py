"""Alcance autorizado del ejercicio.

El alcance es un objeto estructurado, firmado e inmutable, no texto libre
(propuesta: seccion "Alcance autorizado del ejercicio"). Los agentes lo leen,
nunca lo escriben. Cada run y cada decision del guardarrail guardan el hash del
alcance vigente. El alcance caduca al cerrarse su ventana.

La firma usa HMAC sobre la forma canonica de todo menos la propia firma. Un
cambio en cualquier campo invalida la firma: el guardarrail rechaza un alcance
no firmado o manipulado.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any

import yaml

from .canonical import canonical_json, hash_object, hmac_sign, hmac_verify
from .models import Fact, RiskLevel


class ScopeError(Exception):
    """Alcance invalido, caducado o con firma incorrecta."""


@dataclass(frozen=True)
class Scope:
    """Alcance firmado e inmutable de un ejercicio."""

    client: str
    exercise: str
    allowed_cidrs: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    excluded_hosts: tuple[str, ...]          # prevalece sobre lo permitido
    allowed_ports: tuple[int, ...]
    window_start: datetime
    window_end: datetime
    allowed_techniques: tuple[str, ...]      # ids ATT&CK; vacio = cualquiera del catalogo del ejercicio
    allowed_procedures: tuple[str, ...]       # ids de procedimiento; vacio = sin restriccion extra
    max_risk: RiskLevel
    siem_sources: tuple[str, ...]
    kill_switch_authority: tuple[str, ...]   # quien puede usar el kill switch
    seeded_facts: tuple[Fact, ...] = ()       # hechos iniciales (brecha asumida)
    approved_by: str = ""
    approved_at: datetime | None = None
    signature: str = ""

    # ---- hash y firma ----------------------------------------------------

    def _payload(self) -> dict[str, Any]:
        """Representacion canonica de todo menos la firma, para hash y firma."""
        return {
            "client": self.client,
            "exercise": self.exercise,
            "allowed_cidrs": sorted(self.allowed_cidrs),
            "allowed_hosts": sorted(self.allowed_hosts),
            "excluded_hosts": sorted(self.excluded_hosts),
            "allowed_ports": sorted(self.allowed_ports),
            "window_start": self.window_start.astimezone(timezone.utc).isoformat(),
            "window_end": self.window_end.astimezone(timezone.utc).isoformat(),
            "allowed_techniques": sorted(self.allowed_techniques),
            "allowed_procedures": sorted(self.allowed_procedures),
            "max_risk": int(self.max_risk),
            "siem_sources": sorted(self.siem_sources),
            "kill_switch_authority": sorted(self.kill_switch_authority),
            "seeded_facts": sorted(str(f) for f in self.seeded_facts),
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.astimezone(timezone.utc).isoformat()
            if self.approved_at
            else None,
        }

    @property
    def hash(self) -> str:
        """Hash del alcance (sin la firma). Es el que guardan runs y trazas."""
        return hash_object(self._payload())

    def sign(self, key: str) -> "Scope":
        """Devuelve una copia firmada con HMAC. El alcance es inmutable, asi que
        firmar crea una version nueva."""
        if not key:
            raise ScopeError("No hay clave de firma (AIDVERSARY_SCOPE_SIGNING_KEY).")
        sig = hmac_sign(key, canonical_json(self._payload()))
        return replace(self, signature=sig)

    def verify(self, key: str) -> bool:
        """True si la firma corresponde al contenido actual del alcance."""
        if not key or not self.signature:
            return False
        return hmac_verify(key, canonical_json(self._payload()), self.signature)

    def require_valid(self, key: str, now: datetime | None = None) -> None:
        """Lanza ScopeError si el alcance no esta bien firmado o esta caducado/
        fuera de ventana. El guardarrail llama a esto antes de nada."""
        if not self.verify(key):
            raise ScopeError(
                f"Firma del alcance invalida para el ejercicio {self.exercise!r}."
            )
        now = now or datetime.now(timezone.utc)
        if now < self.window_start:
            raise ScopeError("La ventana del alcance aun no ha comenzado.")
        if now > self.window_end:
            raise ScopeError("El alcance ha caducado (ventana cerrada).")

    # ---- consultas de politica ------------------------------------------

    def is_host_allowed(self, host_ip: str) -> bool:
        """True si la IP esta en algun rango permitido y no esta excluida.

        Las exclusiones prevalecen sobre lo permitido. Un nombre de host que no
        es IP se valida por ``allowed_hosts`` (ver ``is_target_allowed``).
        """
        try:
            ip = ipaddress.ip_address(host_ip)
        except ValueError:
            return False
        if host_ip in self.excluded_hosts:
            return False
        for cidr in self.allowed_cidrs:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def is_target_allowed(self, host: str, host_ip: str | None) -> bool:
        """Valida un objetivo por nombre y/o IP contra permitidos y exclusiones."""
        if host in self.excluded_hosts:
            return False
        if host_ip and host_ip in self.excluded_hosts:
            return False
        name_ok = host in self.allowed_hosts
        ip_ok = bool(host_ip) and self.is_host_allowed(host_ip)
        # Si no hay IP, basta con el nombre; si hay IP, debe ser coherente.
        if host_ip:
            return ip_ok or (name_ok and host_ip not in self.excluded_hosts)
        return name_ok

    def allows_technique(self, technique_id: str) -> bool:
        return not self.allowed_techniques or technique_id in self.allowed_techniques

    def allows_procedure(self, procedure_id: str) -> bool:
        return not self.allowed_procedures or procedure_id in self.allowed_procedures

    def allows_risk(self, risk: RiskLevel) -> bool:
        return int(risk) <= int(self.max_risk)

    def allows_port(self, port: int | None) -> bool:
        if port is None:
            return True
        return port in self.allowed_ports

    def is_in_window(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return self.window_start <= now <= self.window_end

    # ---- carga / guardado ------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Scope":
        def dt(value: Any) -> datetime:
            if isinstance(value, datetime):
                d = value
            else:
                d = datetime.fromisoformat(str(value))
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)

        approved_at = data.get("approved_at")
        return cls(
            client=data["client"],
            exercise=data["exercise"],
            allowed_cidrs=tuple(data.get("allowed_cidrs", [])),
            allowed_hosts=tuple(data.get("allowed_hosts", [])),
            excluded_hosts=tuple(data.get("excluded_hosts", [])),
            allowed_ports=tuple(int(p) for p in data.get("allowed_ports", [])),
            window_start=dt(data["window_start"]),
            window_end=dt(data["window_end"]),
            allowed_techniques=tuple(data.get("allowed_techniques", [])),
            allowed_procedures=tuple(data.get("allowed_procedures", [])),
            max_risk=RiskLevel.parse(data.get("max_risk", "R2")),
            siem_sources=tuple(data.get("siem_sources", [])),
            kill_switch_authority=tuple(data.get("kill_switch_authority", [])),
            seeded_facts=tuple(Fact.parse(f) for f in data.get("seeded_facts", [])),
            approved_by=data.get("approved_by", ""),
            approved_at=dt(approved_at) if approved_at else None,
            signature=data.get("signature", ""),
        )

    def to_dict(self) -> dict[str, Any]:
        d = self._payload()
        d["signature"] = self.signature
        return d

    @classmethod
    def load_yaml(cls, path: str) -> "Scope":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh))

    def dump_yaml(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            yaml.safe_dump(self.to_dict(), fh, sort_keys=True, allow_unicode=True)
