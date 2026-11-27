"""Bảng quan sát tác tử và phản hồi của chuyên viên."""
from app import telemetry
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def test_every_model_call_is_recorded_per_agent_and_workspace(client):
    _, h, ws = trial(client)
    _, h2, _ = trial(client)
    simulator.run_scenario(ws, "brute_force")
    _wait_incident(client, h, "brute_force")
    d = client.get("/api/agents/activity", headers=h).json()
    names = {a["agent"] for a in d["agents"]}
    assert "Log Anomaly" in names
    la = next(a for a in d["agents"] if a["agent"] == "Log Anomaly")
    assert la["calls"] >= 1 and la["ok"] >= 1 and la["p50_ms"] is not None
    assert la["prompt_tokens"] > 0 and la["tokens_estimated"]          # LLM giả không trả số token: phải ghi là ước lượng
    assert d["price_configured"] is False and la["cost_usd"] is None    # chưa cấu hình giá thì không bịa chi phí
    assert d["recent"] and all({"agent", "status", "latency_ms", "ref"} <= set(r) for r in d["recent"])
    # workspace khác không thấy lượt gọi của workspace này
    other = client.get("/api/agents/activity", headers=h2).json()
    assert not any(r["ref"].startswith(("incident:", "finding:")) for r in other["recent"])
    assert client.get("/api/agents/activity").status_code == 401


def test_recording_failure_never_breaks_the_caller(monkeypatch):
    def boom():
        raise RuntimeError("db down")

    monkeypatch.setattr(telemetry, "_now", boom)
    telemetry.record(kind="llm", task="triage", status="ok", latency_ms=1.0)   # không được ném lỗi


def test_feedback_counts_analyst_decisions_against_agent_verdicts(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    inc = _wait_incident(client, h, "brute_force")
    assert client.get("/api/agents/feedback", headers=h).json()["decided"] == 0
    props = [p for p in client.get("/api/proposals", headers=h).json() if p["incident_id"] == inc["id"]]
    assert props
    for p in props:
        r = client.post(f"/api/proposals/{p['id']}/dismiss", headers=h, json={"reason": "IP văn phòng thử mật khẩu"})
        assert r.status_code == 200, r.text
    d = client.get("/api/agents/feedback", headers=h).json()
    assert d["decided"] == 1
    a = d["agents"][0]
    assert a["overturned"] + d["agents"][1]["overturned"] == 1
    assert any(x["rule"] == "R-BRUTE" and x["benign"] == 1 for x in d["rules"])
    assert d["top_reasons"][0]["reason"] == "IP văn phòng thử mật khẩu"
