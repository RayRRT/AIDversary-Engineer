"""Perfiles de campo: adaptan una regla Sigma a la REALIDAD de un despliegue.

El mismo Sigma produce SPL distinta segun si el SIEM extrae campos o no:

- ``rawtext``: el deployment NO normaliza (caso del lab: ``XmlWinEventLog``
  generico en ``wineventlog``, sin TA de Sysmon). Cada selector de campo se
  degrada a un TERMINO de texto pleno, que es lo unico que casa aqui. Es el
  perfil por defecto y honesto para este entorno.
- ``cim``: el deployment SI normaliza al CIM (existe la TA). Se emite SPL basada
  en campos con comodines. Es el seam hacia pySigma / ESCU nativo.

El perfil tambien decide el indice destino (por logsource) y, en modo CIM, el
mapeo de nombre de campo Sigma -> campo del SIEM.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FieldProfile:
    name: str
    index: str                                      # indice por defecto
    field_extraction: bool                          # True=CIM, False=texto pleno
    # category/service de Sigma -> indice (si no, se usa ``index``).
    logsource_index: dict[str, str] = field(default_factory=dict)
    # Campo Sigma -> campo del SIEM (solo en modo CIM).
    field_map: dict[str, str] = field(default_factory=dict)

    def index_for(self, logsource: dict[str, str]) -> str:
        for key in ("service", "category", "product"):
            val = (logsource or {}).get(key)
            if val and val in self.logsource_index:
                return self.logsource_index[val]
        return self.index

    def map_field(self, sigma_field: str) -> str:
        return self.field_map.get(sigma_field, sigma_field)


# Perfil del lab: Sysmon como XmlWinEventLog generico, sin extraccion de campos.
# Todo cae en el indice ``wineventlog``; la correlacion es por texto pleno.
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


# Perfil para un Splunk con la TA de Sysmon / CIM (seam; hoy no es el del lab).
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
            f"perfil de campo desconocido: {name!r} (usa {sorted(_PROFILES)})"
        )
