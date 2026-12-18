import json

from aidversary.trace import AuditTrace


def test_append_and_verify(tmp_path):
    trace = AuditTrace(tmp_path / "t.jsonl")
    for i in range(5):
        trace.append(exercise="e", scope_hash="h", actor="sistema",
                     event="paso", data={"i": i})
    ok, detail = trace.verify_chain()
    assert ok, detail


def test_tamper_detected(tmp_path):
    path = tmp_path / "t.jsonl"
    trace = AuditTrace(path)
    trace.append(exercise="e", scope_hash="h", actor="a", event="x", data={"v": 1})
    trace.append(exercise="e", scope_hash="h", actor="a", event="y", data={"v": 2})

    # Alterar el contenido de la primera entrada sin recalcular hashes.
    lines = path.read_text().splitlines()
    first = json.loads(lines[0])
    first["data"]["v"] = 999
    lines[0] = json.dumps(first)
    path.write_text("\n".join(lines) + "\n")

    ok, detail = AuditTrace(path).verify_chain()
    assert not ok


def test_secrets_are_redacted(tmp_path):
    path = tmp_path / "t.jsonl"
    trace = AuditTrace(path)
    trace.append(exercise="e", scope_hash="h", actor="a", event="x",
                 data={"password": "supersecreto", "user": "jdoe"})
    content = path.read_text()
    assert "supersecreto" not in content
    assert "REDACTED" in content
    assert "jdoe" in content


def test_chain_survives_reopen(tmp_path):
    path = tmp_path / "t.jsonl"
    AuditTrace(path).append(exercise="e", scope_hash="h", actor="a", event="x", data={})
    # Reabrir y seguir anadiendo: la cadena debe continuar.
    t2 = AuditTrace(path)
    t2.append(exercise="e", scope_hash="h", actor="a", event="y", data={})
    ok, _ = t2.verify_chain()
    assert ok
