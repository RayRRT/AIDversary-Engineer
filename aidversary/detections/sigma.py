"""Parser for a well-defined subset of Sigma.

It does not aim to cover all of Sigma: it covers what appears in the vast
majority of process/Windows rules and does so honestly, failing clearly on what
it does not support (see ``convert.py``) instead of converting badly in silence.

Fields that are read: ``title``, ``id``, ``description``, ``status``, ``level``,
``logsource`` (``category``/``product``/``service``), ``detection`` (selection
blocks plus ``condition``), ``tags`` (where the ATT&CK techniques come from) and
``falsepositives``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

import yaml


# An ATT&CK tag in Sigma looks like "attack.t1558.003" or "attack.t1057".
_ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def technique_from_tag(tag: str) -> str | None:
    """Returns the ATT&CK technique id in uppercase (T1558.003) or None.

    Only recognizes technique tags; ignores ``attack.execution``,
    ``attack.g0016``, etc., which are not techniques.
    """
    m = _ATTACK_TAG.match(str(tag).strip())
    if not m:
        return None
    return m.group(1).upper()


@dataclass(frozen=True)
class SigmaRule:
    """A Sigma rule already parsed (supported subset)."""

    title: str
    id: str
    detection: dict[str, Any]          # includes the 'condition' key
    logsource: dict[str, str] = field(default_factory=dict)
    description: str = ""
    status: str = ""
    level: str = ""
    tags: tuple[str, ...] = ()
    falsepositives: tuple[str, ...] = ()
    source: str = ""                   # provenance (file, "sigma", "escu"...)

    @property
    def condition(self) -> str:
        cond = self.detection.get("condition", "")
        if not isinstance(cond, str):
            # Sigma allows a list of conditions; we take the first one
            # explicitly and honestly (we do not invent a combination).
            cond = str(cond[0]) if cond else ""
        return cond

    @property
    def selection_blocks(self) -> dict[str, Any]:
        """Detection blocks (everything except 'condition')."""
        return {k: v for k, v in self.detection.items() if k != "condition"}

    @property
    def techniques(self) -> tuple[str, ...]:
        """ATT&CK techniques from the ``tags`` field, normalized and deduplicated."""
        out: list[str] = []
        for t in self.tags:
            tech = technique_from_tag(t)
            if tech and tech not in out:
                out.append(tech)
        return tuple(out)


class SigmaParseError(Exception):
    """The YAML is not a minimally valid Sigma rule."""


def parse_sigma(text: str, source: str = "") -> SigmaRule:
    """Parses the YAML text of a Sigma rule. Does not convert it yet."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise SigmaParseError("the Sigma rule must be a YAML map")
    detection = data.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise SigmaParseError("missing 'detection' with its 'condition'")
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
