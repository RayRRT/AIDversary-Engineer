from datetime import datetime, timedelta, timezone

import pytest

from aidversary.models import RiskLevel
from aidversary.scope import Scope, ScopeError


def test_signature_valid(scope, signing_key):
    assert scope.verify(signing_key)


def test_signature_invalid_with_wrong_key(scope):
    assert not scope.verify("another-key")


def test_tampering_breaks_signature(scope, signing_key):
    # A scope is immutable; "tampering" = creating a copy with a different field.
    import dataclasses
    tampered = dataclasses.replace(scope, max_risk=RiskLevel.R4)
    assert not tampered.verify(signing_key)


def test_hash_changes_with_content(scope):
    import dataclasses
    other = dataclasses.replace(scope, exercise="other", signature="")
    assert other.hash != scope.hash


def test_require_valid_rejects_expired(scope, signing_key):
    past = datetime.now(timezone.utc) + timedelta(days=100)
    with pytest.raises(ScopeError):
        scope.require_valid(signing_key, now=past)


def test_host_allowed_and_excluded(signing_key):
    now = datetime.now(timezone.utc)
    s = Scope(
        client="c", exercise="e", allowed_cidrs=("192.168.1.0/24",),
        allowed_hosts=("evildev",), excluded_hosts=("192.168.1.10",),
        allowed_ports=(5985,), window_start=now - timedelta(days=1),
        window_end=now + timedelta(days=1), allowed_techniques=(),
        allowed_procedures=(), max_risk=RiskLevel.R2, siem_sources=(),
        kill_switch_authority=(),
    ).sign(signing_key)
    assert s.is_host_allowed("192.168.1.5")
    assert not s.is_host_allowed("192.168.1.10")   # excluded
    assert not s.is_host_allowed("10.0.0.1")        # out of range


def test_roundtrip_yaml(tmp_path, scope, signing_key):
    path = tmp_path / "scope.yaml"
    scope.dump_yaml(str(path))
    loaded = Scope.load_yaml(str(path))
    assert loaded.verify(signing_key)
    assert loaded.hash == scope.hash
