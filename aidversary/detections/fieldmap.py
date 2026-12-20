"""Field profiles: adapt a Sigma rule to the REALITY of a deployment.

The same Sigma produces different SPL depending on whether the SIEM extracts
fields or not:

- ``rawtext``: the deployment does NOT normalize (the lab case: generic
  ``XmlWinEventLog`` in ``wineventlog``, without the Sysmon TA). Each field
  selector degrades to a full-text TERM, which is the only thing that matches
  here. It is the default and honest profile for this environment.
- ``cim``: the deployment DOES normalize to CIM (the TA exists). Field-based SPL
  with wildcards is emitted. It is the seam toward pySigma / native ESCU.

The profile also decides the destination index (by logsource) and, in CIM mode,
the mapping of Sigma field name -> SIEM field.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FieldProfile:
    name: str
    index: str                                      # default index
    field_extraction: bool                          # True=CIM, False=full text
    # Sigma category/service -> index (otherwise ``index`` is used).
    logsource_index: dict[str, str] = field(default_factory=dict)
    # Sigma field -> SIEM field (only in CIM mode).
    field_map: dict[str, str] = field(default_factory=dict)

    def index_for(self, logsource: dict[str, str]) -> str:
        for key in ("service", "category", "product"):
            val = (logsource or {}).get(key)
            if val and val in self.logsource_index:
                return self.logsource_index[val]
        return self.index

    def map_field(self, sigma_field: str) -> str:
        return self.field_map.get(sigma_field, sigma_field)


# Lab profile: Sysmon as generic XmlWinEventLog, without field extraction.
# Everything falls into the ``wineventlog`` index; correlation is by full text.
RAWTEXT_WINEVENTLOG = FieldProfile(
    name="rawtext",
    index="wineventlog",
    field_extraction=False,
    logsource_index={
        "sysmon": "wineventlog",
        "security": "wineventlog",
        "windows": "wineventlog",
        "process_creation": "wineventlog",
    },
)


# Profile for a Splunk with the Sysmon TA / CIM (seam; not the lab's today).
CIM_SPLUNK = FieldProfile(
    name="cim",
    index="sysmon",
    field_extraction=True,
    logsource_index={
        "sysmon": "sysmon",
        "process_creation": "sysmon",
        "security": "wineventlog",
    },
    field_map={
        "Image": "process",
        "OriginalFileName": "process",
        "CommandLine": "process",
        "ParentImage": "parent_process",
        "ParentCommandLine": "parent_process",
        "User": "user",
        "TargetFilename": "file_path",
        "DestinationHostname": "dest",
        "DestinationIp": "dest_ip",
    },
)


_PROFILES = {p.name: p for p in (RAWTEXT_WINEVENTLOG, CIM_SPLUNK)}


def get_profile(name: str) -> FieldProfile:
    try:
        return _PROFILES[name]
    except KeyError:
        raise ValueError(
            f"unknown field profile: {name!r} (use {sorted(_PROFILES)})"
        )
