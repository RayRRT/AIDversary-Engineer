"""Reutilizacion de deteccion publica (Sigma / ESCU) de forma determinista.

La arquitectura ya preveia que las expectativas se escriben en Sigma. Este
paquete cierra el circulo: importa reglas publicas (formato Sigma), las mapea a
las tecnicas de nuestro catalogo y las convierte a SPL *apto para el despliegue
real*, no a la SPL ideal basada en campos.

Por que importa el perfil de campos
------------------------------------
En el lab, Sysmon se indexa como ``XmlWinEventLog`` generico (sin la TA de
Sysmon), asi que NO existen extracciones de campo (``Image``, ``CommandLine``,
...). Una regla Sigma publica esta escrita contra esos campos; convertida tal
cual con un backend Splunk estandar, no casaria nada. Por eso el conversor
aplica un PERFIL: ``rawtext`` degrada cada selector de campo a un termino de
texto pleno (lo que si casa aqui); ``cim`` emite SPL basada en campos para el
dia que exista la TA/CIM. El perfil es el seam hacia pySigma.

Nada de esto usa IA: es traduccion deterministica y reproducible. El LLM, si se
enchufa algun dia, solo reafinaria una regla al nombre de campo real; no es
necesario para el camino principal.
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
