"""Configuracion por variables de entorno. Nada de secretos en el codigo.

Carga perezosa de un fichero .env si existe (sin dependencias: parser propio
minimo), para no obligar a python-dotenv. Las variables ya presentes en el
entorno tienen prioridad sobre el fichero.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def load_dotenv(path: str | os.PathLike = ".env") -> None:
    """Carga pares CLAVE=valor de un .env al entorno, sin pisar lo ya definido."""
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
    # Mapeo logsource (del catalogo) -> indice real de Splunk (del despliegue).
    # Se separan para portar entre entornos: en muchos labs Sysmon y Security
    # caen en el mismo indice (p. ej. "wineventlog"); en otros van separados.
    index_sysmon: str = "wineventlog"
    index_security: str = "wineventlog"
    # Indice resumen donde las reglas programadas escriben sus aciertos (alertas
    # en vivo que el conector lee en fetch_alerts).
    index_alerts: str = "aidversary_alerts"
    # Credenciales de ADMIN (opcionales), solo para desplegar reglas. El token
    # normal es de solo lectura a proposito; desplegar exige escritura, asi que
    # va por una credencial aparte que el operador provee cuando toca.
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
        """Resuelve el indice de Splunk para un logsource del catalogo."""
        ls = (logsource or "").strip().lower()
        if ls in {"security", "wineventlog:security", "windows-security",
                  "xmlwineventlog:security"}:
            return self.index_security
        if ls in {"sysmon", "microsoft-windows-sysmon/operational",
                  "xmlwineventlog:microsoft-windows-sysmon/operational"}:
            return self.index_sysmon
        # Desconocido: por defecto el indice de Windows (Sysmon) del despliegue.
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
class Config:
    scope_signing_key: str
    db_path: str
    trace_path: str
    splunk: SplunkConfig
    winrm: WinRMConfig


def load_config(dotenv_path: str | os.PathLike = ".env") -> Config:
    load_dotenv(dotenv_path)
    env = os.environ.get
    verify_raw = env("AIDVERSARY_SPLUNK_VERIFY", "true")
    verify: bool | str
    # Permitir una ruta a un bundle CA, ademas de true/false.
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
    )
