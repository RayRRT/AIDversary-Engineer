"""Parser de un subconjunto bien definido de Sigma.

No pretende cubrir todo Sigma: cubre lo que aparece en la gran mayoria de reglas
de proceso/Windows y lo hace de forma honesta, fallando claro ante lo que no
soporta (ver ``convert.py``) en lugar de convertir mal en silencio.

Campos que se leen: ``title``, ``id``, ``description``, ``status``, ``level``,
``logsource`` (``category``/``product``/``service``), ``detection`` (bloques de
seleccion mas ``condition``), ``tags`` (de donde salen las tecnicas ATT&CK) y
``falsepositives``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml


# Un tag de ATT&CK en Sigma luce "attack.t1558.003" o "attack.t1057".
_ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def technique_from_tag(tag: str) -> str | None:
    """Devuelve el id de tecnica ATT&CK en mayusculas (T1558.003) o None.

    Solo reconoce tags de tecnica; ignora ``attack.execution``, ``attack.g0016``,
    etc., que no son tecnicas.
    """
    m = _ATTACK_TAG.match(str(tag).strip())
    if not m:
        return None
    return m.group(1).upper()


@dataclass(frozen=True)
class SigmaRule:
    """Una regla Sigma ya parseada (subconjunto soportado)."""

    title: str
    id: str
    detection: dict[str, Any]          # incluye la clave 'condition'
    logsource: dict[str, str] = field(default_factory=dict)
    description: str = ""
    status: str = ""
    level: str = ""
    tags: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    source: str = ""                   # procedencia (fichero, "sigma", "escu"...)

    @property
    def condition(self) -> str:
        cond = self.detection.get("condition", "")
        if not isinstance(cond, str):
            # Sigma permite lista de condiciones; tomamos la primera de forma
            # explicita y honesta (no inventamos una combinacion).
            cond = str(cond[0]) if cond else ""
        return cond

    @property
    def selection_blocks(self) -> dict[str, Any]:
        """Bloques de deteccion (todo menos 'condition')."""
        return {k: v for k, v in self.detection.items() if k != "condition"}

    @property
    def techniques(self) -> tuple[str, ...]:
        """Tecnicas ATT&CK del campo ``tags``, normalizadas y sin duplicados."""
        out: list[str] = []
        for t in self.tags:
            tech = technique_from_tag(t)
            if tech and tech not in out:
                out.append(tech)
        return tuple(out)


class SigmaParseError(Exception):
    """El YAML no es una regla Sigma minimamente valida."""


def parse_sigma(text: str, source: str = "") -> SigmaRule:
    """Parsea el texto YAML de una regla Sigma. No la convierte todavia."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SigmaParseError("la regla Sigma debe ser un mapa YAML")
    detection = data.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaParseError("falta 'detection' con su 'condition'")
    tags = data.get("tags") or []
    fps = data.get("falsepositives") or []
    if isinstance(fps, str):
        fps = [fps]
    return SigmaRule(
        title=str(data.get("title", "")).strip(),
        id=str(data.get("id", "")).strip(),
        detection=detection,
        logsource=dict(data.get("logsource", {}) or {}),
        description=str(data.get("description", "")).strip(),
        status=str(data.get("status", "")).strip(),
        level=str(data.get("level", "")).strip(),
        tags=tuple(str(t) for t in tags),
        falsepositives=tuple(str(x) for x in fps),
        source=source,
    )
