"""Library of imported detections indexed by ATT&CK technique.

Loads a directory of Sigma rules (your ESCU/Sigma ones, under their licenses,
plus the synthetic examples in the repo), converts them with a field profile and
lets you:

- look up rules by technique (``for_technique``),
- expose them as ``DetectionRule`` (deployable) or ``ExpectedDetection``
  (theoretical catalog coverage),
- cross-reference which techniques of a procedure catalog already have a public
  rule and which are real gaps (``coverage``).

All deterministic. Rules that do not convert (outside the subset) are recorded
as ``errors`` with their reason; they are not discarded silently.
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
    """A Sigma rule already converted to SPL under a profile."""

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
    """Cross-reference between the catalog techniques and the imported rules."""

    covered: tuple[str, ...]         # catalog techniques with >=1 public rule
    uncovered: tuple[str, ...]       # catalog techniques without a public rule
    unused: tuple[str, ...]          # techniques with a rule but absent from the catalog

    @property
    def ratio(self) -> float:
        total = len(self.covered) + len(self.uncovered)
        return (len(self.covered) / total) if total else 0.0


class DetectionLibrary:
    """Imported rules, indexed by technique."""

    def __init__(self, profile: FieldProfile) -> None:
        self.profile = profile
        self._by_technique: dict[str, list[ImportedRule]] = {}
        self._rules: list[ImportedRule] = []
        self.errors: list[tuple[str, str]] = []   # (source, reason)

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
                (rule.source or rule.title, "no attack.* technique tag")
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

    # ---- queries ---------------------------------------------------------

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
