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

    @property
    def configured(self) -> bool:
        return bool(self.host and self.token)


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
        ),
        winrm=WinRMConfig(
            user=env("AIDVERSARY_WINRM_USER", ""),
            password=env("AIDVERSARY_WINRM_PASSWORD", ""),
            transport=env("AIDVERSARY_WINRM_TRANSPORT", "ntlm"),
            port=int(env("AIDVERSARY_WINRM_PORT", "5985")),
            scheme=env("AIDVERSARY_WINRM_SCHEME", "http"),
        ),
    )
