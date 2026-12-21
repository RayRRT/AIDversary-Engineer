"""Tests for the operator console package (aidversary/console/*) and LLM seam.

Pure/offline: the LLM client is exercised with an injected fake transport, so no
network call and no API spend ever happen in the suite. Path-dependent helpers
patch ``console.settings.SCOPES_DIR`` (the single source of truth).
"""
from __future__ import annotations

import json

import pytest

from aidversary.config import Config, LLMConfig, SplunkConfig, WinRMConfig
from aidversary.console import (
    activity,
    agent_api,
    attack,
    authoring,
    history_views,
    runner,
    settings,
    state,
    usage,
)
from aidversary.llm import (
    ClaudeClient,
    Completion,
    LLMBudgetExceeded,
    LLMNotConfigured,
)
from aidversary.scope import Scope
from aidversary.trace import AuditTrace


# ---- helpers ------------------------------------------------------------

def _cfg(api_key=""):
    return Config(
        scope_signing_key="k", db_path=":memory:", trace_path="t.jsonl",
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(api_key=api_key, model="claude-haiku-5-5"),
    )


def _tmp_cfg(tmp_path):
    return Config(
        scope_signing_key="k", db_path=str(tmp_path / "p.sqlite"),
        trace_path=str(tmp_path / "a.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )


def _draft(exercise, techniques, ports=(5985,), client="c", extra=None):
    payload = {
        "client": client, "exercise": exercise,
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": list(techniques), "allowed_hosts": ["evildev"],
        "allowed_cidrs": ["192.168.1.0/24"], "allowed_ports": list(ports), "max_risk": "R1",
        "siem_sources": ["splunk"], "kill_switch_authority": ["ray"],
        "seeded_facts": ["initial_access(evildev)", "credential(evilcorp, jdoe)"],
    }
    payload.update(extra or {})
    return authoring.write_draft_scope(payload)


_FULL_PORTS = (5985, 5986, 22, 8089, 389, 88)


# ---- LLM client ---------------------------------------------------------

def _fake_transport(reply_text="hello from claude", usage=None):
    calls = []

    def transport(url, headers, body, timeout):
        calls.append({"url": url, "headers": headers, "body": json.loads(body.decode())})
        return {
            "model": json.loads(body.decode())["model"],
            "content": [{"type": "text", "text": reply_text}],
            "usage": usage or {"input_tokens": 11, "output_tokens": 7},
        }

    transport.calls = calls
    return transport


def test_claude_client_requires_key():
    with pytest.raises(LLMNotConfigured):
        ClaudeClient("", "claude-haiku-5-5")


def test_claude_client_completes_with_fake_transport():
    t = _fake_transport("proposed summary")
    client = ClaudeClient("sk-test", "claude-haiku-5-5", transport=t, max_tokens=50)
    out = client.complete("hi", system="be brief")
    assert isinstance(out, Completion)
    assert out.text == "proposed summary"
    assert out.output_tokens == 7
    sent = t.calls[0]
    assert sent["headers"]["x-api-key"] == "sk-test"
    assert sent["headers"]["anthropic-version"]
    assert sent["body"]["system"] == "be brief"
    assert sent["body"]["max_tokens"] == 50


def test_claude_client_max_tokens_ceiling():
    client = ClaudeClient("sk-test", "m", transport=_fake_transport(), max_tokens=999999)
    assert client.max_tokens <= 2048


def test_claude_client_budget_cap():
    ClaudeClient._calls = 0
    client = ClaudeClient("sk-test", "m", transport=_fake_transport(), max_calls=2)
    client.complete("one")
    client.complete("two")
    with pytest.raises(LLMBudgetExceeded):
        client.complete("three")
    ClaudeClient._calls = 0


# ---- activity feed ------------------------------------------------------

def test_activity_reads_trace_newest_first(tmp_path):
    tp = tmp_path / "audit.trace.jsonl"
    trace = AuditTrace(tp)
    trace.append(exercise="e1", scope_hash="h", actor="system", event="exercise_start",
                 data={"catalog_size": 3})
    trace.append(exercise="e1", scope_hash="h", actor="guardrail", event="guardrail_decision",
                 data={"verdict": "deny", "reason": "port 389 not in scope",
                       "technique": "T1087.002", "host": "evildev"}, priority="high")
    rows = activity.activity(str(tp))
    assert len(rows) == 2
    assert rows[0]["event"] == "guardrail_decision"      # newest first
    assert rows[0]["priority"] == "high"
    assert rows[0]["technique"] == "T1087.002"
    assert rows[0]["host"] == "evildev"
    assert "verdict=deny" in rows[0]["detail"]


# ---- draft engagement (unsigned scope writing) --------------------------

def test_write_draft_scope_is_unsigned(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    res = _draft("unit_demo", ["T1059.001", "T1018"], client="evilcorp")
    assert res["ok"] and res["signed"] is False
    sc = Scope.load_yaml(str(tmp_path / "unit_demo.yaml"))
    assert sc.client == "evilcorp"
    assert sc.exercise == "unit_demo"
    assert set(sc.allowed_techniques) == {"T1059.001", "T1018"}
    assert sc.signature == ""              # unsigned: cannot run
    assert sc.verify("any-key") is False


def test_write_draft_scope_requires_client_and_exercise(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        authoring.write_draft_scope({"client": "", "exercise": "",
                                     "window_start": "x", "window_end": "y"})


def test_write_draft_scope_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    res = authoring.write_draft_scope({
        "client": "c", "exercise": "x", "filename": "../../etc/evil",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
    })
    name = res["path"].split("/")[-1]
    assert "/" not in name and "\\" not in name and ".." not in name
    assert (tmp_path / name).is_file()
    assert list(tmp_path.glob("*.yaml")) == [tmp_path / name]


# ---- llm state / agent factory -----------------------------------------

def test_llm_state_reports_availability():
    assert agent_api.llm_state(_cfg())["available"] is False
    st = agent_api.llm_state(_cfg("sk-xxx"))
    assert st["available"] is True
    assert "claude-haiku-5-5" in st["models"]


def test_agent_llm_without_key_raises_not_configured():
    with pytest.raises(LLMNotConfigured):
        agent_api.agent_llm(_cfg(), "whatever", "narrative", "claude-haiku-5-5")


# ---- simulated end-to-end run (no lab, isolated store) ------------------

def test_run_simulated_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("e2e", ["T1059.001", "T1087.002", "T1069.002", "T1018"],
           ports=_FULL_PORTS, client="simtest")
    cfg = _tmp_cfg(tmp_path)
    res = runner.run_simulated(cfg, "e2e.yaml")
    assert res["ok"] and res["mode"] == "simulated"
    assert res["runs"] >= 1
    assert {r["technique_id"] for r in res["reports"]} >= {"T1059.001"}
    assert (tmp_path / "p.console-sim.sqlite").is_file()
    st = state.build_state(cfg, settings.sim_db_path(cfg))
    assert st["source"] == "simulation"
    assert any(c["id"] == "simtest" for c in st["clients"])


def test_run_simulated_campaign_records_cycles(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("camp", ["T1059.001", "T1018"], ports=_FULL_PORTS, client="simcamp")
    cfg = _tmp_cfg(tmp_path)
    res = runner.run_simulated_campaign(cfg, "camp.yaml", 3)
    assert res["ok"] and res["cycles_done"] == 3
    st = state.build_state(cfg, settings.sim_db_path(cfg))
    assert any(c["campaign_id"] == "sim-camp" for c in st["campaigns"])
    cl = [c for c in st["clients"] if c["id"] == "simcamp"]
    assert cl and len(cl[0]["exercises"][0]["snapshots"]) >= 2


def test_matrix_and_technique_detail(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("mtx1", ["T1059.001"], client="mtx")
    cfg = _tmp_cfg(tmp_path)
    runner.run_simulated(cfg, "mtx1.yaml")
    sim = settings.sim_db_path(cfg)
    st = state.build_state(cfg, sim)
    mtx = st["matrix"]
    assert mtx and sum(len(c["techniques"]) for c in mtx) >= 1
    allt = {t["technique_id"]: t for c in mtx for t in c["techniques"]}
    assert allt["T1059.001"]["measured"] is True
    det = attack.technique_detail(sim, "T1059.001")
    assert det["technique_id"] == "T1059.001"
    assert len(det["runs"]) >= 1


def test_agent_nextscope_is_deterministic_proposal(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("ns1", ["T1059.001", "T1018"], ports=_FULL_PORTS, client="ns")
    cfg = _tmp_cfg(tmp_path)
    runner.run_simulated(cfg, "ns1.yaml")
    text = agent_api.agent_nextscope(cfg, "ns1", settings.sim_db_path(cfg))
    assert "Proposed next engagement" in text
    assert isinstance(text, str) and text.strip()


def test_alerts_empty_store(tmp_path):
    from aidversary.store import Store
    cfg = _tmp_cfg(tmp_path)
    store = Store(cfg.db_path)
    try:
        assert history_views.alerts(cfg.db_path, store) == []
    finally:
        store.close()


def test_run_simulated_campaign_caps_cycles(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("capcap", ["T1059.001"], client="c")
    cfg = _tmp_cfg(tmp_path)
    res = runner.run_simulated_campaign(cfg, "capcap.yaml", 9999)
    assert res["cycles_done"] <= runner.MAX_SIM_CYCLES


# ---- Claude usage ledger ------------------------------------------------

def _cfg_priced(tmp_path, api_key="", price_in=0.0, price_out=0.0):
    return Config(
        scope_signing_key="k", db_path=str(tmp_path / "p.sqlite"),
        trace_path=str(tmp_path / "a.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(api_key=api_key, model="claude-haiku-5-5",
                      price_in_per_mtok=price_in, price_out_per_mtok=price_out),
    )


def test_usage_empty_without_ledger(tmp_path):
    summ = usage.usage_summary(_cfg_priced(tmp_path))
    assert summ["calls"] == 0 and summ["total_tokens"] == 0
    assert summ["cost"] is None and summ["pricing"]["configured"] is False


def test_usage_records_and_aggregates(tmp_path):
    cfg = _cfg_priced(tmp_path)
    usage.record_call(cfg, exercise="lab", kind="narrative",
                      model="claude-haiku-5-5", input_tokens=100, output_tokens=40)
    usage.record_call(cfg, exercise="lab-phase2", kind="detect",
                      model="claude-sonnet-5-5", input_tokens=200, output_tokens=60)
    summ = usage.usage_summary(cfg)
    assert summ["calls"] == 2
    assert summ["input_tokens"] == 300 and summ["output_tokens"] == 100
    assert summ["total_tokens"] == 400
    assert summ["cost"] is None  # no pricing configured
    assert {b["key"] for b in summ["by_model"]} == {"claude-haiku-5-5", "claude-sonnet-5-5"}
    assert {b["key"] for b in summ["by_kind"]} == {"narrative", "detect"}
    assert summ["recent"][0]["kind"] == "detect"  # newest first


def test_usage_cost_when_pricing_set(tmp_path):
    cfg = _cfg_priced(tmp_path, price_in=3.0, price_out=15.0)
    usage.record_call(cfg, exercise="lab", kind="narrative",
                      model="m", input_tokens=1_000_000, output_tokens=1_000_000)
    summ = usage.usage_summary(cfg)
    assert summ["pricing"]["configured"] is True
    assert summ["cost"] == 18.0  # 1M*3 + 1M*15 per MTok


def test_agent_llm_records_usage(tmp_path, monkeypatch):
    import aidversary.llm as llm_mod
    monkeypatch.setattr(llm_mod, "_urllib_transport", _fake_transport("ok"))
    cfg = _cfg_priced(tmp_path, api_key="sk-test")
    out = agent_api.agent_llm(cfg, "lab", "narrative", "claude-haiku-5-5")
    assert out["engine"] == "claude"
    summ = usage.usage_summary(cfg)
    assert summ["calls"] == 1
    assert summ["input_tokens"] == 11 and summ["output_tokens"] == 7


def test_build_state_includes_usage(tmp_path):
    st = state.build_state(_cfg_priced(tmp_path))
    assert "usage" in st and st["usage"]["calls"] == 0


# ---- campaign pause / resume / schedule ---------------------------------

def test_schedule_campaign_is_pending_and_does_not_run(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("sched", ["T1059.001"], client="c")
    cfg = _tmp_cfg(tmp_path)
    res = runner.schedule_campaign(cfg, "sched.yaml", 5, interval_seconds=120)
    assert res["status"] == "pending"
    assert res["cycles_done"] == 0 and res["max_cycles"] == 5
    # a pending campaign has run no cycles: the sim campaign store shows it pending
    from aidversary.console.campaigns import campaigns
    rows = campaigns(settings.sim_db_path(cfg))
    assert any(r["campaign_id"] == res["campaign_id"] and r["status"] == "pending"
               and r["cycles_done"] == 0 for r in rows)


def test_advance_campaign_pauses_then_completes(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("adv", ["T1059.001"], client="c")
    cfg = _tmp_cfg(tmp_path)
    sched = runner.schedule_campaign(cfg, "adv.yaml", 5)
    cid = sched["campaign_id"]
    # advance a batch of 2 -> paused at 2/5
    r1 = runner.advance_campaign(cfg, cid, batch=2)
    assert r1["cycles_done"] == 2 and r1["status"] == "paused" and r1["ran"] == 2
    # resume with a big batch -> completes at 5/5 (bounded by target)
    r2 = runner.advance_campaign(cfg, cid, batch=99)
    assert r2["cycles_done"] == 5 and r2["status"] == "completed" and r2["ran"] == 3
    # advancing a finished campaign is a no-op with a note
    r3 = runner.advance_campaign(cfg, cid, batch=1)
    assert r3["status"] == "completed" and r3.get("ran", 0) == 0 and "note" in r3


def test_reset_campaign_returns_to_pending(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("rst", ["T1059.001"], client="c")
    cfg = _tmp_cfg(tmp_path)
    cid = runner.schedule_campaign(cfg, "rst.yaml", 3)["campaign_id"]
    runner.advance_campaign(cfg, cid, batch=99)   # complete it
    res = runner.reset_campaign(cfg, cid)
    assert res["status"] == "pending" and res["cycles_done"] == 0 and res["max_cycles"] == 3


def test_alerting_disabled_by_default(tmp_path):
    from aidversary.console import alerting
    cfg = _tmp_cfg(tmp_path)   # no webhook configured
    assert alerting.alerting_state(cfg)["configured"] is False
    with pytest.raises(alerting.AlertingNotConfigured):
        alerting.send_test(cfg, transport=lambda *a: (200, "ok"))


def test_alerting_sends_with_fake_transport(tmp_path):
    from aidversary.config import AlertingConfig
    from aidversary.console import alerting
    import dataclasses

    sent = {}

    def fake(url, headers, body, timeout):
        sent["url"] = url
        sent["body"] = json.loads(body.decode())
        return 200, "ok"

    cfg = dataclasses.replace(
        _tmp_cfg(tmp_path),
        alerting=AlertingConfig(webhook_url="https://hooks.example/test", fmt="slack"),
    )
    state_ = alerting.alerting_state(cfg)
    assert state_["configured"] is True and state_["target"] == "hooks.example"

    alerts = [{"technique_id": "T1003", "before": "alerted", "after": "not_logged",
               "exercise": "lab-phase1"}]
    res = alerting.notify_regressions(cfg, alerts, transport=fake)
    assert res["ok"] is True and res["status"] == 200 and res["count"] == 1
    assert sent["url"] == "https://hooks.example/test"
    assert "T1003" in sent["body"]["text"]       # slack body carries the summary
    assert "alerts" not in sent["body"]          # slack format = text only


def test_alerting_generic_format_includes_alerts(tmp_path):
    from aidversary.config import AlertingConfig
    from aidversary.console import alerting
    import dataclasses
    cfg = dataclasses.replace(
        _tmp_cfg(tmp_path),
        alerting=AlertingConfig(webhook_url="https://hooks.example/x", fmt="generic"),
    )
    captured = {}

    def fake(url, headers, body, timeout):
        captured.update(json.loads(body.decode()))
        return 204, ""

    alerting.notify_regressions(cfg, [{"technique_id": "T1005"}], transport=fake)
    assert captured["source"] == "aidversary"
    assert captured["alerts"][0]["technique_id"] == "T1005"


def test_alerting_raises_on_http_error(tmp_path):
    from aidversary.config import AlertingConfig
    from aidversary.console import alerting
    import dataclasses
    cfg = dataclasses.replace(
        _tmp_cfg(tmp_path),
        alerting=AlertingConfig(webhook_url="https://hooks.example/x"),
    )
    with pytest.raises(alerting.AlertingError):
        alerting.send_test(cfg, transport=lambda *a: (500, "boom"))


def test_build_state_includes_alerting(tmp_path):
    st = state.build_state(_tmp_cfg(tmp_path))
    assert st["alerting"]["configured"] is False


def test_build_state_viewer_admin_default(tmp_path):
    st = state.build_state(_tmp_cfg(tmp_path))
    assert st["viewer"]["is_admin"] is True and st["viewer"]["tenant"] == "*"


def test_build_state_rbac_non_admin_is_scoped(tmp_path):
    st = state.build_state(_tmp_cfg(tmp_path), tenant="acme-corp", is_admin=False, viewer="acme")
    assert st["viewer"] == {"user": "acme", "tenant": "acme-corp", "is_admin": False}
    # no cross-tenant aggregates leak to a tenant-scoped user
    assert st["matrix"] == [] and st["adversaries"] == [] and st["activity"] == []
    assert st["scopes"] == [] and st["campaigns"] == [] and st["usage"] == {}
    assert st["clients"] == []   # this tenant has no data in an empty store


# ---- REAL-run preflight (never fires) -----------------------------------

def test_preflight_unsigned_draft_not_authorized(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("pf", ["T1059.001"], ports=_FULL_PORTS, client="c")   # unsigned draft
    cfg = _tmp_cfg(tmp_path)   # no splunk/winrm configured either
    res = runner.preflight_real(cfg, "pf.yaml")
    assert res["fired"] is False
    assert res["authorized"] is False
    assert res["signed"] is False
    # blockers name the real reasons (unsigned + lab not ready)
    joined = " ".join(res["blockers"]).lower()
    assert "signed" in joined and "splunk" in joined and "winrm" in joined


def test_preflight_authorized_when_signed_and_lab_ready(tmp_path, monkeypatch):
    import dataclasses
    from aidversary.scope import Scope
    monkeypatch.setattr(settings, "SCOPES_DIR", str(tmp_path))
    _draft("pfok", ["T1059.001"], ports=_FULL_PORTS, client="c")
    # sign the draft on disk with the configured key, and widen the window
    from datetime import datetime, timezone
    key = "signing-key"
    path = tmp_path / "pfok.yaml"
    scope = Scope.load_yaml(str(path))
    scope = dataclasses.replace(
        scope,
        window_start=datetime(2020, 1, 1, tzinfo=timezone.utc),
        window_end=datetime(2099, 1, 1, tzinfo=timezone.utc),
    ).sign(key)
    scope.dump_yaml(str(path))   # signed scope on disk

    cfg = dataclasses.replace(
        _tmp_cfg(tmp_path),
        scope_signing_key=key,
        splunk=SplunkConfig(host="h", port=8089, token="t", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="u", password="p", transport="ntlm", port=5985, scheme="http"),
    )
    res = runner.preflight_real(cfg, "pfok.yaml")
    assert res["fired"] is False          # NEVER fires
    assert res["signed"] is True and res["window_ok"] is True
    assert res["authorized"] is True and res["blockers"] == []
    assert res["in_scope_count"] >= 1
    assert res["command"].endswith("--real --wait-min 75")


def test_campaign_store_delete(tmp_path):
    from aidversary.orchestrator import CampaignStore, CampaignState
    from datetime import datetime, timezone
    cs = CampaignStore(str(tmp_path / "c.sqlite"))
    try:
        st = CampaignState(campaign_id="x", exercise="e", scope_hash="h",
                           interval_seconds=0.0, max_cycles=2, cycles_done=0, status="pending")
        cs.upsert(st, datetime.now(timezone.utc))
        assert cs.load("x") is not None
        cs.delete("x")
        assert cs.load("x") is None
    finally:
        cs.close()
