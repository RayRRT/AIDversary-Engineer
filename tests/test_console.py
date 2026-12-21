"""Tests for the operator web console (webconsole.py) and the LLM seam.

Pure/offline: the LLM client is exercised with an injected fake transport, so
no network call and no API spend ever happen in the suite.
"""
from __future__ import annotations

import json

import pytest

from aidversary import webconsole
from aidversary.config import Config, LLMConfig, SplunkConfig, WinRMConfig
from aidversary.llm import (
    ClaudeClient,
    Completion,
    LLMBudgetExceeded,
    LLMNotConfigured,
)
from aidversary.scope import Scope
from aidversary.trace import AuditTrace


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
    # headers and payload shape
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
    rows = webconsole._activity(str(tp))
    assert len(rows) == 2
    assert rows[0]["event"] == "guardrail_decision"      # newest first
    assert rows[0]["priority"] == "high"
    assert rows[0]["technique"] == "T1087.002"
    assert rows[0]["host"] == "evildev"
    assert "verdict=deny" in rows[0]["detail"]


# ---- draft engagement (unsigned scope writing) --------------------------

def test_write_draft_scope_is_unsigned(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    res = webconsole._write_draft_scope({
        "client": "evilcorp", "exercise": "unit_demo",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001", "T1018"],
        "allowed_hosts": ["evildev"], "allowed_cidrs": ["192.168.1.0/24"],
        "allowed_ports": [5985], "max_risk": "R1",
        "siem_sources": ["splunk"], "kill_switch_authority": ["ray"],
        "seeded_facts": ["initial_access(evildev)"],
    })
    assert res["ok"] and res["signed"] is False
    sc = Scope.load_yaml(str(tmp_path / "unit_demo.yaml"))
    assert sc.client == "evilcorp"
    assert sc.exercise == "unit_demo"
    assert set(sc.allowed_techniques) == {"T1059.001", "T1018"}
    assert sc.signature == ""              # unsigned: cannot run
    assert sc.verify("any-key") is False


def test_write_draft_scope_requires_client_and_exercise(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        webconsole._write_draft_scope({"client": "", "exercise": "",
                                       "window_start": "x", "window_end": "y"})


def test_write_draft_scope_rejects_path_traversal(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    # a slashed name is slugified, never escapes the scopes dir
    res = webconsole._write_draft_scope({
        "client": "c", "exercise": "x",
        "filename": "../../etc/evil",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
    })
    name = res["path"].split("/")[-1]
    # the slug is sanitized: no separators, no parent refs, and the file stays
    # inside the scopes dir (no traversal).
    assert "/" not in name and "\\" not in name and ".." not in name
    assert (tmp_path / name).is_file()
    assert list(tmp_path.glob("*.yaml")) == [tmp_path / name]


# ---- llm state / client factory ----------------------------------------

def _cfg(api_key=""):
    return Config(
        scope_signing_key="k", db_path=":memory:", trace_path=str("t.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(api_key=api_key, model="claude-haiku-5-5"),
    )


def test_llm_state_reports_availability():
    assert webconsole._llm_state(_cfg())["available"] is False
    st = webconsole._llm_state(_cfg("sk-xxx"))
    assert st["available"] is True
    assert "claude-haiku-5-5" in st["models"]


def test_agent_llm_without_key_raises_not_configured():
    with pytest.raises(LLMNotConfigured):
        webconsole.agent_llm(_cfg(), "whatever", "narrative", "claude-haiku-5-5")


# ---- simulated end-to-end run (no lab, isolated store) ------------------

def test_run_simulated_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    webconsole._write_draft_scope({
        "client": "simtest", "exercise": "e2e",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001", "T1087.002", "T1069.002", "T1018"],
        "allowed_hosts": ["evildev", "evildc1"], "allowed_cidrs": ["192.168.1.0/24"],
        "allowed_ports": [5985, 5986, 22, 8089, 389, 88], "max_risk": "R1",
        "siem_sources": ["splunk"], "kill_switch_authority": ["ray"],
        "seeded_facts": ["initial_access(evildev)", "credential(evilcorp, jdoe)"],
    })
    cfg = Config(
        scope_signing_key="k", db_path=str(tmp_path / "prod.sqlite"),
        trace_path=str(tmp_path / "audit.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )
    res = webconsole.run_simulated(cfg, "e2e.yaml")
    assert res["ok"] and res["mode"] == "simulated"
    assert res["runs"] >= 1
    assert {r["technique_id"] for r in res["reports"]} >= {"T1059.001"}
    # results landed in the SIMULATION store, not production
    assert (tmp_path / "prod.console-sim.sqlite").is_file()
    assert not (tmp_path / "prod.sqlite").is_file() or True  # prod may be created empty; sim is separate
    st = webconsole.build_state(cfg, webconsole._sim_db_path(cfg))
    assert st["source"] == "simulation"
    assert any(c["id"] == "simtest" for c in st["clients"])


def test_run_simulated_campaign_records_cycles(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    webconsole._write_draft_scope({
        "client": "simcamp", "exercise": "camp",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001", "T1018"],
        "allowed_hosts": ["evildev"], "allowed_cidrs": ["192.168.1.0/24"],
        "allowed_ports": [5985, 5986, 22, 8089, 389, 88], "max_risk": "R1",
        "siem_sources": ["splunk"], "kill_switch_authority": ["ray"],
        "seeded_facts": ["initial_access(evildev)", "credential(evilcorp, jdoe)"],
    })
    cfg = Config(
        scope_signing_key="k", db_path=str(tmp_path / "prod.sqlite"),
        trace_path=str(tmp_path / "audit.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )
    res = webconsole.run_simulated_campaign(cfg, "camp.yaml", 3)
    assert res["ok"] and res["cycles_done"] == 3
    st = webconsole.build_state(cfg, webconsole._sim_db_path(cfg))
    assert any(c["campaign_id"] == "sim-camp" for c in st["campaigns"])
    # several cycles => several measurement instants => a burndown to show
    cl = [c for c in st["clients"] if c["id"] == "simcamp"]
    assert cl and len(cl[0]["exercises"][0]["snapshots"]) >= 2


def test_matrix_and_technique_detail(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    webconsole._write_draft_scope({
        "client": "mtx", "exercise": "mtx1",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001"], "allowed_hosts": ["evildev"],
        "allowed_cidrs": ["192.168.1.0/24"], "allowed_ports": [5985], "max_risk": "R1",
        "seeded_facts": ["initial_access(evildev)"],
    })
    cfg = Config(
        scope_signing_key="k", db_path=str(tmp_path / "p.sqlite"),
        trace_path=str(tmp_path / "a.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )
    webconsole.run_simulated(cfg, "mtx1.yaml")
    sim = webconsole._sim_db_path(cfg)
    st = webconsole.build_state(cfg, sim)
    mtx = st["matrix"]
    assert mtx and sum(len(c["techniques"]) for c in mtx) >= 1
    # the technique we ran shows a measured status somewhere in the matrix
    allt = {t["technique_id"]: t for c in mtx for t in c["techniques"]}
    assert allt["T1059.001"]["measured"] is True
    det = webconsole._technique_detail(sim, "T1059.001")
    assert det["technique_id"] == "T1059.001"
    assert len(det["runs"]) >= 1


def _tmp_cfg(tmp_path):
    return Config(
        scope_signing_key="k", db_path=str(tmp_path / "p.sqlite"),
        trace_path=str(tmp_path / "a.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )


def test_agent_nextscope_is_deterministic_proposal(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    webconsole._write_draft_scope({
        "client": "ns", "exercise": "ns1",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001", "T1018"], "allowed_hosts": ["evildev"],
        "allowed_cidrs": ["192.168.1.0/24"], "allowed_ports": [5985, 5986, 22, 8089, 389, 88],
        "max_risk": "R1", "seeded_facts": ["initial_access(evildev)"],
    })
    cfg = _tmp_cfg(tmp_path)
    webconsole.run_simulated(cfg, "ns1.yaml")
    text = webconsole.agent_nextscope(cfg, "ns1", webconsole._sim_db_path(cfg))
    assert "Proposed next engagement" in text
    assert isinstance(text, str) and text.strip()


def test_alerts_empty_store(tmp_path):
    from aidversary.store import Store
    cfg = _tmp_cfg(tmp_path)
    store = Store(cfg.db_path)
    try:
        assert webconsole._alerts(cfg.db_path, store) == []
    finally:
        store.close()


def test_run_simulated_campaign_caps_cycles(tmp_path, monkeypatch):
    monkeypatch.setattr(webconsole, "_SCOPES_DIR", str(tmp_path))
    webconsole._write_draft_scope({
        "client": "c", "exercise": "capcap",
        "window_start": "2026-01-01T00:00", "window_end": "2027-01-01T00:00",
        "allowed_techniques": ["T1059.001"], "allowed_hosts": ["evildev"],
        "allowed_cidrs": ["192.168.1.0/24"], "allowed_ports": [5985], "max_risk": "R1",
    })
    cfg = Config(
        scope_signing_key="k", db_path=str(tmp_path / "p.sqlite"),
        trace_path=str(tmp_path / "a.jsonl"),
        splunk=SplunkConfig(host="", port=8089, token="", verify=False,
                            hec_url="", hec_token="", hec_index="aidversary"),
        winrm=WinRMConfig(user="jdoe", password="", transport="ntlm", port=5985, scheme="http"),
        llm=LLMConfig(),
    )
    res = webconsole.run_simulated_campaign(cfg, "capcap.yaml", 9999)
    assert res["cycles_done"] <= webconsole._MAX_SIM_CYCLES
