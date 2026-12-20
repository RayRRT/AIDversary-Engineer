"""Deterministic reuse of public detection content (Sigma / ESCU).

The architecture already anticipated that expectations are written in Sigma.
This package closes the loop: it imports public rules (Sigma format), maps them
to the techniques in our catalog and converts them to SPL *fit for the real
deployment*, not to the ideal field-based SPL.

Why the field profile matters
------------------------------
In the lab, Sysmon is indexed as a generic ``XmlWinEventLog`` (without the
Sysmon TA), so there are NO field extractions (``Image``, ``CommandLine``,
...). A public Sigma rule is written against those fields; converted as-is with
a standard Splunk backend, it would match nothing. That is why the converter
applies a PROFILE: ``rawtext`` degrades each field selector to a full-text term
(what actually matches here); ``cim`` emits field-based SPL for the day the
TA/CIM exists. The profile is the seam toward pySigma.

None of this uses AI: it is deterministic, reproducible translation. The LLM,
if ever plugged in, would only refine a rule to the real field name; it is not
necessary for the main path.
"""
from __future__ import annotations

from .convert import SigmaConversionError, to_splunk
from .fieldmap import CIM_SPLUNK, RAWTEXT_WINEVENTLOG, FieldProfile
from .library import DetectionLibrary, ImportedRule, LibraryCoverage
from .sigma import SigmaRule, parse_sigma, technique_from_tag

__all__ = [
    "SigmaRule",
    "parse_sigma",
    "technique_from_tag",
    "FieldProfile",
    "RAWTEXT_WINEVENTLOG",
    "CIM_SPLUNK",
    "to_splunk",
    "SigmaConversionError",
    "DetectionLibrary",
    "ImportedRule",
    "LibraryCoverage",
]
