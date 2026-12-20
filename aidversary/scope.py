"""Authorized exercise scope.

The scope is a structured, signed, immutable object, not free text (proposal:
"Authorized exercise scope" section). Agents read it, never write it. Every run
and every guardrail decision store the hash of the in-force scope. The scope
expires when its window closes.

The signature uses HMAC over the canonical form of everything but the signature
itself. A change to any field invalidates the signature: the guardrail rejects
an unsigned or tampered scope.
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
    """Invalid, expired, or wrongly signed scope."""


@dataclass(frozen=True)
class Scope:
    """Signed, immutable scope of an exercise."""

    client: str
    exercise: str
    allowed_cidrs: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    excluded_hosts: tuple[str, ...]          # prevails over what is allowed
    allowed_ports: tuple[int, ...]
    window_start: datetime
    window_end: datetime
    allowed_techniques: tuple[str, ...]      # ATT&CK ids; empty = any in the exercise catalog
    allowed_procedures: tuple[str, ...]       # procedure ids; empty = no extra restriction
    max_risk: RiskLevel
    siem_sources: tuple[str, ...]
    kill_switch_authority: tuple[str, ...]   # who may use the kill switch
    seeded_facts: tuple[Fact, ...] = ()       # initial facts (assumed breach)
    approved_by: str = ""
    approved_at: datetime | None = None
    signature: str = ""

    # ---- hash and signature ----------------------------------------------

    def _payload(self) -> dict[str, Any]:
        """Canonical representation of everything but the signature, for hash and signing."""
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
        """Scope hash (without the signature). The one runs and traces store."""
        return hash_object(self._payload())

    def sign(self, key: str) -> "Scope":
        """Return an HMAC-signed copy. The scope is immutable, so signing creates
        a new version."""
        if not key:
            raise ScopeError("No signing key (AIDVERSARY_SCOPE_SIGNING_KEY).")
        sig = hmac_sign(key, canonical_json(self._payload()))
        return replace(self, signature=sig)

    def verify(self, key: str) -> bool:
        """True if the signature matches the scope's current content."""
        if not key or not self.signature:
            return False
        return hmac_verify(key, canonical_json(self._payload()), self.signature)

    def require_valid(self, key: str, now: datetime | None = None) -> None:
        """Raise ScopeError if the scope is not properly signed or is expired/
        out of window. The guardrail calls this before anything else."""
        if not self.verify(key):
            raise ScopeError(
                f"Invalid scope signature for exercise {self.exercise!r}."
            )
        now = now or datetime.now(timezone.utc)
        if now < self.window_start:
            raise ScopeError("The scope window has not started yet.")
        if now > self.window_end:
            raise ScopeError("The scope has expired (window closed).")

    # ---- policy queries --------------------------------------------------

    def is_host_allowed(self, host_ip: str) -> bool:
        """True if the IP is in some allowed range and is not excluded.

        Exclusions prevail over what is allowed. A host name that is not an IP
        is validated by ``allowed_hosts`` (see ``is_target_allowed``).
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
        """Validate a target by name and/or IP against allowed and exclusions."""
        if host in self.excluded_hosts:
            return False
        if host_ip and host_ip in self.excluded_hosts:
            return False
        name_ok = host in self.allowed_hosts
        ip_ok = bool(host_ip) and self.is_host_allowed(host_ip)
        # If there is no IP, the name suffices; if there is an IP, it must be consistent.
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

    # ---- load / save -----------------------------------------------------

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
