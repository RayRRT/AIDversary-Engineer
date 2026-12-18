from datetime import datetime, timedelta, timezone

import pytest

from aidversary.models import Fact, RiskLevel
from aidversary.scope import Scope

KEY = "clave-de-prueba-solo-para-tests"


@pytest.fixture
def signing_key() -> str:
    return KEY


@pytest.fixture
def scope(signing_key) -> Scope:
    now = datetime.now(timezone.utc)
    s = Scope(
        client="evilcorp",
        exercise="test-fase1",
        allowed_cidrs=("192.168.1.0/24",),
        allowed_hosts=("evildev", "evildc1"),
        excluded_hosts=(),
        allowed_ports=(5985, 5986, 22, 8089, 389, 88),
        window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=30),
        allowed_techniques=("T1059.001", "T1087.002", "T1069.002", "T1018", "T1558.003"),
        allowed_procedures=(),
        max_risk=RiskLevel.R3,
        siem_sources=("splunk",),
        kill_switch_authority=("ray",),
        seeded_facts=(Fact.parse("acceso_inicial(evildev)"),
                      Fact.parse("credencial(evilcorp, jdoe)")),
        approved_by="ray",
        approved_at=now - timedelta(days=1),
    )
    return s.sign(signing_key)
