"""Configuration via environment variables. No secrets in the code.

Lazily loads a .env file if it exists (no dependencies: a minimal in-house
parser), so python-dotenv is not required. Variables already present in the
environment take precedence over the file.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(path: str | os.PathLike = ".env") -> None:
    """Load KEY=value pairs from a .env into the environment, without overriding what is already defined."""
    p = Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class SplunkConfig:
    host: str
    port: int
    token: str
    verify: bool | str
    hec_url: str
    hec_token: str
    hec_index: str
    # Mapping logsource (from the catalog) -> real Splunk index (from the deployment).
    # They are kept separate to port between environments: in many labs Sysmon and Security
    # land in the same index (e.g. "wineventlog"); in others they are separate.
    index_sysmon: str = "wineventlog"
    index_security: str = "wineventlog"
    # Summary index where the scheduled rules write their hits (live alerts
    # that the connector reads in fetch_alerts).
    index_alerts: str = "aidversary_alerts"
    # ADMIN credentials (optional), only to deploy rules. The normal token
    # is read-only on purpose; deploying requires write access, so it
    # goes through a separate credential that the operator provides when needed.
    admin_token: str = ""
    admin_user: str = ""
    admin_password: str = ""

    @property
    def can_deploy(self) -> bool:
        return bool(self.admin_token or (self.admin_user and self.admin_password))

    @property
    def configured(self) -> bool:
        return bool(self.host and self.token)

    def index_for(self, logsource: str) -> str:
        """Resolve the Splunk index for a catalog logsource."""
        ls = (logsource or "").strip().lower()
        if ls in {"security", "wineventlog:security", "windows-security",
                  "xmlwineventlog:security"}:
            return self.index_security
        if ls in {"sysmon", "microsoft-windows-sysmon/operational",
                  "xmlwineventlog:microsoft-windows-sysmon/operational"}:
            return self.index_sysmon
        # Unknown: default to the deployment's Windows (Sysmon) index.
        return self.index_sysmon


@dataclass(frozen=True)
class WinRMConfig:
    user: str
    password: str
    transport: str
    port: int
    scheme: str

    @property
    def configured(self) -> bool:
        return bool(self.user and self.password)


@dataclass(frozen=True)
class LLMConfig:
    """Optional Claude backing for the propose-only agent layer.

    The deterministic core never reads this. Empty ``api_key`` => the console
    simply uses the deterministic agents. Cost guards live here so an unattended
    run cannot overspend.
    """

    api_key: str = ""
    model: str = "claude-haiku-5-5"   # cheap default; the operator may pick a bigger one
    max_tokens: int = 800
    max_calls: int = 40               # per server process
    base_url: str = "https://api.anthropic.com/v1/messages"
    # Optional price estimate for the usage dashboard. We never guess rates: cost
    # is shown only when the operator sets these (per 1M tokens, in `currency`).
    # Token counts are always exact; this just turns them into money.
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0
    currency: str = "EUR"

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    @property
    def has_pricing(self) -> bool:
        return self.price_in_per_mtok > 0 or self.price_out_per_mtok > 0


@dataclass(frozen=True)
class AlertingConfig:
    """Optional outbound webhook (Slack-compatible or generic JSON) for
    regression / kill-switch notifications.

    Disabled unless ``webhook_url`` is set — the console never sends anything
    outside the environment on its own. Sending is always an explicit operator
    action, to the operator's own endpoint.
    """

    webhook_url: str = ""
    fmt: str = "slack"          # "slack" ({"text": ...}) or "generic" (full JSON)
    timeout: float = 10.0

    @property
    def configured(self) -> bool:
        return bool(self.webhook_url)


@dataclass(frozen=True)
class ConsoleUser:
    """A console login. ``tenant`` is the tenant this user is scoped to, or ``"*"``
    for an admin who sees every tenant."""

    name: str
    password_sha256: str
    tenant: str = "*"

    @property
    def is_admin(self) -> bool:
        return self.tenant == "*"


@dataclass(frozen=True)
class ConsoleAuthConfig:
    """Operator-console login + RBAC. Disabled unless at least one user is
    configured; then every request needs a signed session cookie and each user
    only sees their tenant (admins see all). The console must not be exposed to a
    network without this set."""

    users: tuple = ()          # tuple[ConsoleUser]
    secret: str = ""           # signs session cookies; falls back to the scope key
    session_hours: int = 12
    # Per-runner bearer tokens for the cloud ingest/pull API, each mapped to the
    # tenant the cloud will tag that runner's data with. ((token, tenant), ...).
    # The cloud decides the tenant from the token — never from the runner's claim.
    runner_tokens: tuple = ()

    @property
    def enabled(self) -> bool:
        return bool(self.users)

    def user(self, name: str) -> "ConsoleUser | None":
        for u in self.users:
            if u.name == name:
                return u
        return None

    def tenant_for_token(self, token: str) -> str | None:
        if not token:
            return None
        for tok, tenant in self.runner_tokens:
            if hmac.compare_digest(tok, token):
                return tenant
        return None


@dataclass(frozen=True)
class Config:
    scope_signing_key: str
    db_path: str
    trace_path: str
    splunk: SplunkConfig
    winrm: WinRMConfig
    llm: LLMConfig = LLMConfig()
    alerting: AlertingConfig = AlertingConfig()
    console: ConsoleAuthConfig = ConsoleAuthConfig()


def load_config(dotenv_path: str | os.PathLike = ".env") -> Config:
    load_dotenv(dotenv_path)
    env = os.environ.get
    verify_raw = env("AIDVERSARY_SPLUNK_VERIFY", "true")
    verify: bool | str
    # Allow a path to a CA bundle, in addition to true/false.
    if verify_raw.lower() in {"true", "false", "1", "0", "yes", "no"}:
        verify = _bool(verify_raw, True)
    else:
        verify = verify_raw
    return Config(
        scope_signing_key=env("AIDVERSARY_SCOPE_SIGNING_KEY", ""),
        db_path=env("AIDVERSARY_DB_PATH", "aidversary.sqlite"),
        trace_path=env("AIDVERSARY_TRACE_PATH", "traces/audit.trace.jsonl"),
        splunk=SplunkConfig(
            host=env("AIDVERSARY_SPLUNK_HOST", ""),
            port=int(env("AIDVERSARY_SPLUNK_PORT", "8089")),
            token=env("AIDVERSARY_SPLUNK_TOKEN", ""),
            verify=verify,
            hec_url=env("AIDVERSARY_SPLUNK_HEC_URL", ""),
            hec_token=env("AIDVERSARY_SPLUNK_HEC_TOKEN", ""),
            hec_index=env("AIDVERSARY_SPLUNK_HEC_INDEX", "aidversary"),
            index_sysmon=env("AIDVERSARY_SPLUNK_INDEX_SYSMON", "wineventlog"),
            index_security=env("AIDVERSARY_SPLUNK_INDEX_SECURITY", "wineventlog"),
            index_alerts=env("AIDVERSARY_SPLUNK_INDEX_ALERTS", "aidversary_alerts"),
            admin_token=env("AIDVERSARY_SPLUNK_ADMIN_TOKEN", ""),
            admin_user=env("AIDVERSARY_SPLUNK_ADMIN_USER", ""),
            admin_password=env("AIDVERSARY_SPLUNK_ADMIN_PASSWORD", ""),
        ),
        winrm=WinRMConfig(
            user=env("AIDVERSARY_WINRM_USER", ""),
            password=env("AIDVERSARY_WINRM_PASSWORD", ""),
            transport=env("AIDVERSARY_WINRM_TRANSPORT", "ntlm"),
            port=int(env("AIDVERSARY_WINRM_PORT", "5985")),
            scheme=env("AIDVERSARY_WINRM_SCHEME", "http"),
        ),
        llm=LLMConfig(
            api_key=env("ANTHROPIC_API_KEY", ""),
            model=env("AIDVERSARY_LLM_MODEL", "claude-haiku-5-5"),
            max_tokens=int(env("AIDVERSARY_LLM_MAX_TOKENS", "800")),
            max_calls=int(env("AIDVERSARY_LLM_MAX_CALLS", "40")),
            base_url=env("AIDVERSARY_LLM_BASE_URL", "https://api.anthropic.com/v1/messages"),
            price_in_per_mtok=float(env("AIDVERSARY_LLM_PRICE_IN", "0") or "0"),
            price_out_per_mtok=float(env("AIDVERSARY_LLM_PRICE_OUT", "0") or "0"),
            currency=env("AIDVERSARY_LLM_CURRENCY", "EUR"),
        ),
        alerting=AlertingConfig(
            webhook_url=env("AIDVERSARY_ALERT_WEBHOOK_URL", ""),
            fmt=env("AIDVERSARY_ALERT_FORMAT", "slack"),
            timeout=float(env("AIDVERSARY_ALERT_TIMEOUT", "10") or "10"),
        ),
        console=_console_auth(env),
    )


def _console_auth(env) -> ConsoleAuthConfig:
    users: list[ConsoleUser] = []
    # Single-user convenience: AIDVERSARY_CONSOLE_USER + PASSWORD (plaintext,
    # hashed here) or PASSWORD_SHA256. Tenant from AIDVERSARY_CONSOLE_TENANT (default admin).
    u = env("AIDVERSARY_CONSOLE_USER", "")
    pw = env("AIDVERSARY_CONSOLE_PASSWORD", "")
    pwh = env("AIDVERSARY_CONSOLE_PASSWORD_SHA256", "")
    if pw and not pwh:
        pwh = hashlib.sha256(pw.encode("utf-8")).hexdigest()
    if u and pwh:
        users.append(ConsoleUser(u, pwh.lower(), env("AIDVERSARY_CONSOLE_TENANT", "*") or "*"))
    # Multi-user: AIDVERSARY_CONSOLE_USERS="name:sha256hex:tenant,..." ("*" = admin)
    for item in env("AIDVERSARY_CONSOLE_USERS", "").split(","):
        item = item.strip()
        if not item or item.count(":") < 2:
            continue
        name, rest = item.split(":", 1)
        pwhash, _, tenant = rest.partition(":")
        name, pwhash, tenant = name.strip(), pwhash.strip().lower(), (tenant.strip() or "*")
        if name and pwhash and not any(x.name == name for x in users):
            users.append(ConsoleUser(name, pwhash, tenant))
    return ConsoleAuthConfig(
        users=tuple(users),
        secret=env("AIDVERSARY_CONSOLE_SECRET", "") or env("AIDVERSARY_SCOPE_SIGNING_KEY", ""),
        session_hours=int(env("AIDVERSARY_CONSOLE_SESSION_HOURS", "12")),
        runner_tokens=_parse_runner_tokens(env("AIDVERSARY_RUNNER_TOKENS", "")),
    )


def _parse_runner_tokens(raw: str) -> tuple:
    """Parse 'token1:tenantA,token2:tenantB' into ((token, tenant), ...)."""
    out = []
    for item in (raw or "").split(","):
        item = item.strip()
        if not item or ":" not in item:
            continue
        tok, _, tenant = item.partition(":")
        tok, tenant = tok.strip(), tenant.strip()
        if tok and tenant:
            out.append((tok, tenant))
    return tuple(out)
