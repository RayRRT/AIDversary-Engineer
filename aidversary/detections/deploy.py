"""Convierte una regla de deteccion en una saved search programada de Splunk.

Funcion pura (sin red): toma la SPL de COINCIDENCIA (la que produce el conversor
Sigma->SPL o el agente) y la envuelve en el formato exacto que ya usan tus reglas
AIDV en el lab, para que escriba sus aciertos en el indice resumen
``aidversary_alerts`` que ``SplunkConnector.fetch_alerts`` lee:

- extrae ``aidv_marker`` (el marcador de 32 hex) y ``src_ip`` del evento crudo con
  ``rex`` (sin la TA de Sysmon no hay campos; se saca del texto),
- fija ``rule_name``, ``severity`` y ``technique`` con ``eval``,
- deja las columnas que espera el conector con ``table``,
- se programa cada minuto con una ventana corta y accion ``summary_index``.

Asi el bucle cerrado es honesto: la regla desplegada se correlaciona por el MISMO
marcador que el run, no por una heuristica aparte.
"""
from __future__ import annotations

import re

from .library import ImportedRule

# Plantilla de pipeline tomada de las reglas AIDV existentes (misma extraccion y
# mismas columnas que fetch_alerts espera).
_REX_MARKER = r'rex field=_raw "aidversary-run:(?<aidv_marker>[0-9a-f]{32})"'
_REX_SRCIP = (r'rex field=_raw "IpAddress[^0-9]*'
              r'(?<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"')


def _strip_search_prefix(spl: str) -> str:
    s = spl.strip()
    return s[len("search "):].strip() if s.lower().startswith("search ") else s


def build_saved_search(match_spl: str, rule_name: str, technique: str,
                       severity: str = "low") -> dict[str, str]:
    """Devuelve los parametros POST de una saved search de Splunk.

    ``match_spl`` es la SPL base (p. ej. la del perfil rawtext). El resto del
    pipeline (rex + eval + table) y la programacion se anaden aqui, iguales a las
    reglas AIDV ya desplegadas.
    """
    base = _strip_search_prefix(match_spl)
    rn = rule_name.replace('"', r'\"')
    eval_fields = (f'eval rule_name="{rn}", severity="{severity}", '
                   f'technique="{technique}"')
    search = (f"{base} | {_REX_MARKER} | {_REX_SRCIP} | {eval_fields} "
              f"| table _time host aidv_marker src_ip rule_name severity technique")
    search = re.sub(r"\s{2,}", " ", search).strip()
    return {
        "name": rule_name,
        "search": search,
        "is_scheduled": "1",
        "cron_schedule": "*/1 * * * *",
        "dispatch.earliest_time": "-6m@m",
        "dispatch.latest_time": "now",
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "alert.track": "1",
        "actions": "summary_index",
        "action.summary_index": "1",
        "action.summary_index._name": "aidversary_alerts",
    }


def saved_search_from_rule(imported: ImportedRule, technique: str,
                           severity: str | None = None) -> dict[str, str]:
    """Como ``build_saved_search`` pero a partir de una regla importada."""
    return build_saved_search(
        match_spl=imported.spl,
        rule_name=imported.rule.title or imported.rule.id,
        technique=technique,
        severity=severity or imported.rule.level or "low",
    )
