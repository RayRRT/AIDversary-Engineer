"""Turns a detection rule into a scheduled Splunk saved search.

Pure function (no network): it takes the MATCH SPL (the one produced by the
Sigma->SPL converter or by the agent) and wraps it in the exact format your AIDV
rules already use in the lab, so it writes its hits to the ``aidversary_alerts``
summary index that ``SplunkConnector.fetch_alerts`` reads:

- extracts ``aidv_marker`` (the 32-hex marker) and ``src_ip`` from the raw event
  with ``rex`` (without the Sysmon TA there are no fields; it is pulled from the
  text),
- sets ``rule_name``, ``severity`` and ``technique`` with ``eval``,
- leaves the columns the connector expects with ``table``,
- is scheduled every minute with a short window and a ``summary_index`` action.

This way the closed loop is honest: the deployed rule is correlated by the SAME
marker as the run, not by a separate heuristic.
"""
from __future__ import annotations

import re

from .library import ImportedRule

# Pipeline template taken from the existing AIDV rules (same extraction and
# same columns that fetch_alerts expects).
_REX_MARKER = r'rex field=_raw "aidversary-run:(?<aidv_marker>[0-9a-f]{32})"'
_REX_SRCIP = (r'rex field=_raw "IpAddress[^0-9]*'
              r'(?<src_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"')


def _strip_search_prefix(spl: str) -> str:
    s = spl.strip()
    return s[len("search "):].strip() if s.lower().startswith("search ") else s


def build_saved_search(match_spl: str, rule_name: str, technique: str,
                       severity: str = "low") -> dict[str, str]:
    """Returns the POST parameters of a Splunk saved search.

    ``match_spl`` is the base SPL (e.g. the one from the rawtext profile). The
    rest of the pipeline (rex + eval + table) and the scheduling are added here,
    identical to the AIDV rules already deployed.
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
    """Like ``build_saved_search`` but starting from an imported rule."""
    return build_saved_search(
        match_spl=imported.spl,
        rule_name=imported.rule.title or imported.rule.id,
        technique=technique,
        severity=severity or imported.rule.level or "low",
    )
