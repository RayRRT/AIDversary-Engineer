"""Carga del catalogo de procedimientos desde YAML.

Los procedimientos viven en git como fuente de verdad (compatibles en espiritu
con Atomic Red Team mas los campos propios de la arquitectura). Cada run guarda
el hash del procedimiento que corrio, calculado sobre su contenido canonico, de
modo que al comparar rondas se pueda distinguir un cambio del cliente de un
cambio de la tecnica.

La carga valida lo minimo imprescindible (esquema, limpieza presente segun
riesgo, coherencia de riesgo). La revision humana y la prueba en laboratorio del
proceso de gobierno llegan en fases posteriores; aqui queda el gancho de
validacion automatica.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ..canonical import hash_object
from ..models import (
    ExpectedDetection,
    Fact,
    Procedure,
    RiskLevel,
    TelemetryExpectation,
)


class CatalogError(Exception):
    """Procedimiento mal formado o que no pasa la validacion automatica."""


_REQUIRED = {"id", "version", "technique_id", "name", "platform", "executor", "command"}


def procedure_hash(data: dict[str, Any]) -> str:
    """Hash estable del contenido de un procedimiento (sin metadatos volatiles)."""
    relevant = {k: v for k, v in data.items() if k not in {"authors", "reviewers", "status"}}
    return hash_object(relevant)


def _facts(items: Any) -> tuple[Fact, ...]:
    return tuple(Fact.parse(str(x)) for x in (items or []))


def _telemetry(items: Any) -> tuple[TelemetryExpectation, ...]:
    out = []
    for t in items or []:
        out.append(TelemetryExpectation(
            description=t.get("description", ""),
            logsource=t.get("logsource", ""),
            event_id=t.get("event_id"),
            indicators=tuple(t.get("indicators", [])),
            native_query=dict(t.get("native_query", {})),
        ))
    return tuple(out)


def _detections(items: Any) -> tuple[ExpectedDetection, ...]:
    out = []
    for d in items or []:
        out.append(ExpectedDetection(
            rule_name=d.get("rule_name", ""),
            technique_id=d.get("technique_id", ""),
            description=d.get("description", ""),
        ))
    return tuple(out)


def load_procedure(data: dict[str, Any]) -> tuple[Procedure, str]:
    """Valida y construye un Procedure. Devuelve (procedimiento, hash)."""
    missing = _REQUIRED - set(data)
    if missing:
        raise CatalogError(f"faltan campos obligatorios: {sorted(missing)}")

    risk = RiskLevel.parse(data.get("risk", "R1"))

    # Validacion automatica minima: a partir de R2, exigir paso de limpieza.
    if int(risk) >= int(RiskLevel.R2) and not data.get("cleanup"):
        raise CatalogError(
            f"{data['id']}: riesgo R{int(risk)} exige un paso de limpieza"
        )

    proc = Procedure(
        id=data["id"],
        version=str(data["version"]),
        technique_id=data["technique_id"],
        tactics=tuple(data.get("tactics", [])),
        name=data["name"],
        description=data.get("description", ""),
        platform=data["platform"],
        executor=data["executor"],
        command=data["command"],
        cleanup=data.get("cleanup", ""),
        cleanup_verify=data.get("cleanup_verify", ""),
        risk=risk,
        requires=_facts(data.get("requires")),
        provides=_facts(data.get("provides")),
        parameters=dict(data.get("parameters", {})),
        telemetry=_telemetry(data.get("telemetry")),
        expected_detections=_detections(data.get("expected_detections")),
        source=data.get("source", ""),
        license=data.get("license", ""),
        port=data.get("port"),
    )
    return proc, procedure_hash(data)


def load_catalog(directory: str | Path) -> dict[str, tuple[Procedure, str]]:
    """Carga todos los *.yaml de un directorio. Devuelve {ref: (proc, hash)}."""
    directory = Path(directory)
    if not directory.is_dir():
        raise CatalogError(f"directorio de catalogo no encontrado: {directory}")
    catalog: dict[str, tuple[Procedure, str]] = {}
    for path in sorted(directory.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            raise CatalogError(f"{path.name}: el YAML debe ser un mapa")
        proc, phash = load_procedure(data)
        if proc.ref in catalog:
            raise CatalogError(f"procedimiento duplicado: {proc.ref}")
        catalog[proc.ref] = (proc, phash)
    return catalog
