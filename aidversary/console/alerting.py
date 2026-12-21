"""Optional outbound alerting (Slack-compatible or generic JSON webhook).

Sends the regression alerts the core already computes to an operator-configured
webhook. It is **disabled unless a URL is configured**, and the console never
sends anything on its own: every send is an explicit operator action (a button
or endpoint call), to the operator's own endpoint. This keeps project/lab data
inside the environment by default.

No new dependencies: it speaks HTTP over the standard library. The transport is
injectable so tests exercise the formatting and control flow with no network.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Callable

from ..config import Config

# transport(url, headers, body, timeout) -> (status_code, response_text). Injectable.
Transport = Callable[[str, dict, bytes, float], "tuple[int, str]"]


class AlertingError(Exception):
    """Any failure sending an alert (including: not configured)."""


class AlertingNotConfigured(AlertingError):
    """No webhook URL set: nothing is sent."""


def _urllib_post(url: str, headers: dict, body: bytes, timeout: float) -> "tuple[int, str]":
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")[:500]
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise AlertingError(f"HTTP {exc.code}: {detail}")
    except urllib.error.URLError as exc:
        raise AlertingError(f"network error: {exc.reason}")
    except Exception as exc:  # pragma: no cover - defensive
        raise AlertingError(str(exc))


def masked_target(config: Config) -> str:
    """Host of the webhook (never the full URL / any token in the path)."""
    url = config.alerting.webhook_url
    if not url:
        return ""
    try:
        from urllib.parse import urlparse
        return urlparse(url).hostname or "(configured)"
    except Exception:
        return "(configured)"


def alerting_state(config: Config) -> dict:
    return {
        "configured": config.alerting.configured,
        "format": config.alerting.fmt,
        "target": masked_target(config),
    }


def format_regressions(alerts: list[dict]) -> str:
    """Human-readable summary of regression alerts (Slack `text` body)."""
    if not alerts:
        return "AIDversary: no coverage regressions to report."
    lines = [f"*AIDversary — {len(alerts)} coverage regression(s) to review*"]
    for a in alerts[:20]:
        lines.append(
            f"• `{a.get('technique_id', '?')}` {a.get('before', '?')} → {a.get('after', '?')}"
            f"  ({a.get('exercise', '?')})"
        )
    if len(alerts) > 20:
        lines.append(f"…and {len(alerts) - 20} more.")
    return "\n".join(lines)


def _payload(config: Config, text: str, alerts: list[dict] | None) -> bytes:
    if config.alerting.fmt == "generic":
        body = {"text": text, "alerts": alerts or [], "source": "aidversary"}
    else:  # slack-compatible
        body = {"text": text}
    return json.dumps(body).encode("utf-8")


def send(config: Config, text: str, *, alerts: list[dict] | None = None,
         transport: Transport | None = None) -> dict:
    """POST one message to the configured webhook. Raises if not configured."""
    if not config.alerting.configured:
        raise AlertingNotConfigured(
            "no webhook configured — set AIDVERSARY_ALERT_WEBHOOK_URL to enable alerting")
    tx = transport or _urllib_post
    status, resp = tx(
        config.alerting.webhook_url,
        {"content-type": "application/json"},
        _payload(config, text, alerts),
        config.alerting.timeout,
    )
    ok = 200 <= int(status) < 300
    if not ok:
        raise AlertingError(f"webhook returned HTTP {status}: {resp[:200]}")
    return {"ok": True, "status": int(status), "target": masked_target(config)}


def notify_regressions(config: Config, alerts: list[dict],
                       transport: Transport | None = None) -> dict:
    """Send the current regression alerts. Explicit operator action only."""
    out = send(config, format_regressions(alerts), alerts=alerts, transport=transport)
    out["count"] = len(alerts)
    return out


def send_test(config: Config, transport: Transport | None = None) -> dict:
    """Send a harmless connectivity test to the configured webhook."""
    return send(config, "AIDversary: test alert — webhook is reachable.", transport=transport)
