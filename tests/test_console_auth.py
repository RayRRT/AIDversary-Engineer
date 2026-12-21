"""Tests for operator-console authentication (aidversary/console/auth.py).

Pure/offline: token signing+expiry, password check, cookie parsing. No HTTP.
"""
from __future__ import annotations

import dataclasses

import hashlib

from aidversary.config import (
    Config,
    ConsoleAuthConfig,
    ConsoleUser,
    LLMConfig,
    SplunkConfig,
    WinRMConfig,
    load_config,
)
from aidversary.console import auth


def _cfg(user="admin", password="s3cret", secret="cookie-secret", hours=12, tenant="*"):
    users = ()
    if user and password:
        users = (ConsoleUser(user, hashlib.sha256(password.encode()).hexdigest(), tenant),)
    return Config(
        scope_signing_key="k", db_path=":memory:", trace_path="t.jsonl",
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
        console=ConsoleAuthConfig(users=users, secret=secret, session_hours=hours),
    )


def test_disabled_without_credentials():
    cfg = _cfg(user="", password="")
    assert auth.enabled(cfg) is False


def test_enabled_with_credentials():
    assert auth.enabled(_cfg()) is True


def test_credentials_check():
    cfg = _cfg(user="admin", password="s3cret")
    assert auth.credentials_ok(cfg, "admin", "s3cret") is True
    assert auth.credentials_ok(cfg, "admin", "wrong") is False
    assert auth.credentials_ok(cfg, "root", "s3cret") is False


def test_token_roundtrip_and_cookie():
    cfg = _cfg()
    tok = auth.make_token(cfg, "admin")
    assert auth.verify_token(cfg, tok) == "admin"
    assert auth.user_from_cookie(cfg, f"foo=bar; aidv_session={tok}; x=y") == "admin"
    assert auth.user_from_cookie(cfg, "nothing=here") is None


def test_token_expired():
    cfg = _cfg(hours=1)
    past = auth.make_token(cfg, "admin", now=0)          # issued at epoch
    assert auth.verify_token(cfg, past, now=10_000) is None  # long after expiry


def test_token_tampered_or_wrong_secret():
    cfg = _cfg(secret="secret-A")
    tok = auth.make_token(cfg, "admin")
    assert auth.verify_token(cfg, tok + "x") is None
    other = _cfg(secret="secret-B")
    assert auth.verify_token(other, tok) is None          # different signing secret


def test_runner_token_to_tenant():
    cfg = dataclasses.replace(
        _cfg(), console=dataclasses.replace(
            _cfg().console, runner_tokens=(("tok-A", "client-A"), ("tok-B", "client-B"))))
    assert auth.runner_tenant(cfg, "Bearer tok-A") == "client-A"
    assert auth.runner_tenant(cfg, "tok-B") == "client-B"           # bare token too
    assert auth.runner_tenant(cfg, "Bearer nope") is None
    assert auth.runner_tenant(cfg, None) is None


def test_load_config_parses_runner_tokens(monkeypatch, tmp_path):
    monkeypatch.setenv("AIDVERSARY_RUNNER_TOKENS", "t1:tenantA, t2:tenantB")
    cfg = load_config(str(tmp_path / "nope.env"))
    assert cfg.console.tenant_for_token("t1") == "tenantA"
    assert cfg.console.tenant_for_token("t2") == "tenantB"
    assert cfg.console.tenant_for_token("x") is None


def test_load_config_hashes_plaintext_password(monkeypatch, tmp_path):
    monkeypatch.setenv("AIDVERSARY_CONSOLE_USER", "op")
    monkeypatch.setenv("AIDVERSARY_CONSOLE_PASSWORD", "hunter2")
    cfg = load_config(str(tmp_path / "nope.env"))
    assert cfg.console.enabled is True
    assert auth.credentials_ok(cfg, "op", "hunter2") is True
    assert auth.password_ok(cfg, "op", "nope") is False
    assert auth.is_admin(cfg, "op") is True          # single user defaults to admin


def test_multi_user_rbac(monkeypatch, tmp_path):
    h = hashlib.sha256(b"pw").hexdigest()
    monkeypatch.setenv("AIDVERSARY_CONSOLE_USERS", f"boss:{h}:*, acme:{h}:acme-corp")
    cfg = load_config(str(tmp_path / "nope.env"))
    assert cfg.console.enabled is True
    assert auth.credentials_ok(cfg, "boss", "pw") and auth.credentials_ok(cfg, "acme", "pw")
    assert auth.is_admin(cfg, "boss") is True
    assert auth.is_admin(cfg, "acme") is False
    assert auth.tenant_of(cfg, "acme") == "acme-corp"
    assert auth.tenant_of(cfg, "ghost") is None
