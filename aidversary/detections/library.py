"""Biblioteca de detecciones importadas e indexadas por tecnica ATT&CK.

Carga un directorio de reglas Sigma (las tuyas de ESCU/Sigma, bajo sus
licencias, mas los ejemplos sinteticos del repo), las convierte con un perfil de
campos y permite:

- buscar reglas por tecnica (``for_technique``),
- exponerlas como ``DetectionRule`` (desplegable) o ``ExpectedDetection``
  (cobertura teorica del catalogo),
- cruzar que tecnicas de un catalogo de procedimientos tienen ya regla publica y
  cuales son gaps reales (``coverage``).

Todo determinista. Las reglas que no convierten (fuera del subconjunto) se
registran como ``errors`` con su motivo, no se descartan en silencio.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import ExpectedDetection, Procedure
from ..siem.base import DetectionRule
from .convert import SigmaConversionError, to_splunk
from .fieldmap import FieldProfile
from .sigma import SigmaParseError, SigmaRule, parse_sigma


@dataclass(frozen=True)
class ImportedRule:
    """Una regla Sigma ya convertida a SPL bajo un perfil."""

    rule: SigmaRule
    spl: str
    profile: str

    @property
    def techniques(self) -> tuple[str, ...]:
        return self.rule.techniques

    def as_detection_rule(self) -> DetectionRule:
        return DetectionRule(
            name=self.rule.title or self.rule.id,
            techniques=self.rule.techniques,
            query=self.spl,
        )

    def as_expected_detection(self, technique_id: str) -> ExpectedDetection:
        return ExpectedDetection(
            rule_name=self.rule.title or self.rule.id,
            technique_id=technique_id,
            description=self.rule.description,
        )


@dataclass(frozen=True)
class LibraryCoverage:
    """Cruce entre las tecnicas del catalogo y las reglas importadas."""

    covered: tuple[str, ...]         # tecnicas del catalogo con >=1 regla publica
    uncovered: tuple[str, ...]       # tecnicas del catalogo sin regla publica
    unused: tuple[str, ...]          # tecnicas con regla pero ausentes del catalogo

    @property
    def ratio(self) -> float:
        total = len(self.covered) + len(self.uncovered)
        return (len(self.covered) / total) if total else 0.0


class DetectionLibrary:
    """Reglas importadas, indexadas por tecnica."""

    def __init__(self, profile: FieldProfile) -> None:
        self.profile = profile
        self._by_technique: dict[str, list[ImportedRule]] = {}
        self._rules: list[ImportedRule] = []
        self.errors: list[tuple[str, str]] = []   # (fuente, motivo)

    def add_rule(self, rule: SigmaRule) -> None:
        try:
            spl = to_splunk(rule, self.profile)
        except SigmaConversionError as exc:
            self.errors.append((rule.source or rule.id or rule.title, str(exc)))
            return
        imported = ImportedRule(rule=rule, spl=spl, profile=self.profile.name)
        self._rules.append(imported)
        techs = rule.techniques
        if not techs:
            self.errors.append(
                (rule.source or rule.title, "sin tag attack.* de tecnica")
            )
        for tech in techs:
            self._by_technique.setdefault(tech, []).append(imported)

    @classmethod
    def from_dir(cls, directory: str | Path, profile: FieldProfile) -> "DetectionLibrary":
        directory = Path(directory)
        lib = cls(profile)
        if not directory.is_dir():
            return lib
        for path in sorted(directory.glob("*.yml")) + sorted(directory.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            try:
                rule = parse_sigma(text, source=path.name)
            except SigmaParseError as exc:
                lib.errors.append((path.name, f"parse: {exc}"))
                continue
            lib.add_rule(rule)
        return lib

    # ---- consultas -------------------------------------------------------

    def for_technique(self, technique_id: str) -> list[ImportedRule]:
        return list(self._by_technique.get(technique_id.upper(), ()))

    def techniques(self) -> set[str]:
        return set(self._by_technique)

    @property
    def rules(self) -> list[ImportedRule]:
        return list(self._rules)

    def coverage(self, procedures: list[Procedure]) -> LibraryCoverage:
        catalog_techs = {p.technique_id for p in procedures if p.technique_id}
        lib_techs = self.techniques()
        covered = sorted(catalog_techs & lib_techs)
        uncovered = sorted(catalog_techs - lib_techs)
        unused = sorted(lib_techs - catalog_techs)
        return LibraryCoverage(
            covered=tuple(covered),
            uncovered=tuple(uncovered),
            unused=tuple(unused),
        )
