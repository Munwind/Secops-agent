"""Luồng phát hiện không chờ mô hình quá mốc DETECT_LLM_DEADLINE: quá mốc thì lưu kết quả playbook/rule (pending)."""
import time

from app.config import settings
from app.llm.client import llm
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def test_slow_model_does_not_delay_incident(client, monkeypatch):
    calls = {"triage": 0, "review": 0}

    def slow(task, *a, **k):
        if task in calls:
            calls[task] += 1
        time.sleep(0.6)       # mô hình chậm và không trả kết quả dùng được
        return None

    monkeypatch.setattr(llm, "complete_json", slow)
    monkeypatch.setattr(settings, "detect_llm_deadline", 0.5)
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    inc = _wait_incident(client, h, "brute_force")
    assert inc  # sự cố vẫn được tạo từ rule và playbook
    # quá mốc thì không gửi thêm lô nào: mỗi lượt phát hiện tối đa 1 lô phân loại, không gọi phản biện
    assert calls["review"] == 0
    d = client.get(f"/api/incidents/{inc['id']}", headers=h).json()
    assert any(f.get("ai_status") == "pending" for f in d["findings"])


def test_deadline_zero_means_wait_for_model(monkeypatch):
    from app.agents import log_anomaly

    seen = {}

    def fake(task, system, user, schema, **k):
        seen["max_wait"] = k.get("max_wait")
        return None

    monkeypatch.setattr(llm, "complete_json", fake)
    from app.agents.detect import Signal

    from datetime import datetime

    now = datetime(2026, 11, 25, 12, 0)
    s = Signal(rule="R-BRUTE", entity_type="ip", entity="1.2.3.4", first_ts=now, last_ts=now, evidence_ids=[], features={}, entities={})
    out = log_anomaly.triage([s], {}, deadline=None)
    assert seen["max_wait"] is None and out[s.sid][1] == "pending"
    out = log_anomaly.triage([s], {}, deadline=time.time() - 1)
    assert out[s.sid][1] == "pending"
