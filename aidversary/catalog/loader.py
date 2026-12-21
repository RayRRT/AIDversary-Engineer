"""Loading the procedure catalog from YAML.

Procedures live in git as the source of truth (compatible in spirit with Atomic
Red Team plus the architecture's own fields). Each run stores the hash of the
procedure it ran, computed over its canonical content, so that when comparing
rounds a client change can be distinguished from a technique change.

Loading validates the bare minimum (schema, cleanup present according to risk,
risk consistency). Human review and the lab test of the governance process come
in later phases; here the automatic validation hook is left in place.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ..canonical import hash_object
from ..models import (
    Condition,
    ExpectedDetection,
    Fact,
    Procedure,
    RiskLevel,
    TelemetryExpectation,
)


class CatalogError(Exception):
    """Malformed procedure or one that fails automatic validation."""


_REQUIRED = {"id", "version", "technique_id", "name", "platform", "executor", "command"}


def procedure_hash(data: dict[str, Any]) -> str:
    """Stable hash of a procedure's content (without volatile metadata)."""
    relevant = {k: v for k, v in data.items() if k not in {"authors", "reviewers", "status"}}
    return hash_object(relevant)


def _facts(items: Any) -> tuple[Fact, ...]:
    return tuple(Fact.parse(str(x)) for x in (items or []))


_CONDITION_KINDS = {"alerted", "not_alerted"}


def _conditions(items: Any) -> tuple[Condition, ...]:
    """Parse conditional gates. Each item is a one-key mapping
    ``{alerted: T####}`` or ``{not_alerted: T####}`` (or the explicit
    ``{kind: ..., technique_id: ...}``)."""
    out = []
    for item in items or []:
        if not isinstance(item, dict):
            raise CatalogError(f"condition must be a mapping, got {item!r}")
        if "kind" in item and "technique_id" in item:
            kind, tid = str(item["kind"]), str(item["technique_id"])
        else:
            keys = [k for k in item if k in _CONDITION_KINDS]
            if len(keys) != 1:
                raise CatalogError(f"condition must have exactly one of {sorted(_CONDITION_KINDS)}: {item!r}")
            kind, tid = keys[0], str(item[keys[0]])
        if kind not in _CONDITION_KINDS:
            raise CatalogError(f"unknown condition kind {kind!r} (use {sorted(_CONDITION_KINDS)})")
        out.append(Condition(kind=kind, technique_id=tid))
    return tuple(out)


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
    """Validate and build a Procedure. Returns (procedure, hash)."""
    missing = _REQUIRED - set(data)
    if missing:
        raise CatalogError(f"missing required fields: {sorted(missing)}")

    risk = RiskLevel.parse(data.get("risk", "R1"))

    # Minimum automatic validation: from R2 up, require a cleanup step.
    if int(risk) >= int(RiskLevel.R2) and not data.get("cleanup"):
        raise CatalogError(
            f"{data['id']}: risk R{int(risk)} requires a cleanup step"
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
        conditions=_conditions(data.get("conditions")),
        parameters=dict(data.get("parameters", {})),
        telemetry=_telemetry(data.get("telemetry")),
        expected_detections=_detections(data.get("expected_detections")),
        source=data.get("source", ""),
        license=data.get("license", ""),
        port=data.get("port"),
    )
    return proc, procedure_hash(data)


def load_catalog(directory: str | Path) -> dict[str, tuple[Procedure, str]]:
    """Load all *.yaml in a directory. Returns {ref: (proc, hash)}."""
    directory = Path(directory)
    if not directory.is_dir():
        raise CatalogError(f"catalog directory not found: {directory}")
    catalog: dict[str, tuple[Procedure, str]] = {}
    for path in sorted(directory.glob("*.yaml")):
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        if not isinstance(data, dict):
            raise CatalogError(f"{path.name}: the YAML must be a mapping")
        proc, phash = load_procedure(data)
        if proc.ref in catalog:
            raise CatalogError(f"duplicate procedure: {proc.ref}")
        catalog[proc.ref] = (proc, phash)
    return catalog
