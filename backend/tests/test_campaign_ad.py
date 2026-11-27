"""Chiến dịch nhiều bước qua ví mẫu, AD mẫu và EDR mẫu: gộp thành một sự cố, đề xuất và thực thi trên môi trường mô phỏng."""
from __future__ import annotations

import httpx
from sqlalchemy import select

from app.target import simulator
from conftest import trial


def _incidents(client, h):
    return [client.get(f"/api/incidents/{i['id']}", headers=h).json() for i in client.get("/api/incidents", headers=h).json()]


def _infra_incident(client, h, rule: str):
    for inc in _incidents(client, h):
        if any(f.get("rule_id") == rule for f in inc.get("findings", [])):
            return inc
    raise AssertionError(f"Không có sự cố chứa {rule}")


def test_campaign_correlates_into_one_high_risk_incident(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "campaign")
    inc = _infra_incident(client, h, "R-RANSOM")
    rules = {f["rule_id"] for f in inc["findings"]}
    assert {"R-EXPLOIT", "R-KERBEROAST", "R-DCSYNC", "R-TICKET", "R-RANSOM"} <= rules, rules
    assert inc["title"].startswith("Mã hóa máy chủ SRV-FILE01") and "Business" in inc["title"]
    assert inc["risk"] >= 90
    assert {"T1190", "T1558.003", "T1003.006", "T1558.001", "T1486", "T1490"} <= set(inc["techniques"])
    assert inc["attack_chain"].split(" → ")[0] == "Dò khai thác lỗ hổng" and "Mã hóa dữ liệu đòi tiền" in inc["attack_chain"]
    ents = inc["entities"]
    assert "203.0.113.66" in ents["ips"] and {"WS-07", "SRV-FILE01"} <= set(ents["hosts"])
    assert {"an.nguyen", "svc_backup", "adm.quantri"} <= set(ents["ad_accounts"])
    assert not set(ents["hosts"]) & {"DC01", "DC02"}  # không bao giờ đề xuất cô lập DC
    props = {(p["action"], p["target"]) for p in inc["proposals"]}
    assert {("isolate_host", "SRV-FILE01"), ("reset_krbtgt", "krbtgt"), ("disable_ad_account", "an.nguyen"),
            ("block_ip", "203.0.113.66")} <= props, props
    assert all(p["status"] == "pending" for p in inc["proposals"])  # không hành động nào tự chạy
    opts = client.get(f"/api/incidents/{inc['id']}/options", headers=h)
    assert opts.status_code == 200 and "isolate_host" in {o["key"] for o in opts.json()["options"]}


def test_approved_infra_actions_change_simulated_environment(client):
    from app.db import session_scope
    from app.models import LogRow

    _, h, ws = trial(client)
    simulator.run_scenario(ws, "ransomware")
    inc = _infra_incident(client, h, "R-RANSOM")
    p = next(p for p in inc["proposals"] if p["action"] == "isolate_host")
    assert p["target"] == "SRV-FILE02"
    r = client.post(f"/api/proposals/{p['id']}/approve", headers=h)
    assert r.status_code == 200 and r.json()["ok"], r.text
    # máy đã cô lập: lệnh mã hóa tiếp theo bị EDR mẫu chặn
    r = client.post(f"/momo/{ws}/lab/endpoint/encrypt", json={"host": "SRV-FILE02", "account": "adm.tuan", "count": 10})
    assert r.status_code == 409
    p2 = next(p for p in inc["proposals"] if p["action"] == "disable_ad_account" and p["target"] == "adm.tuan")
    assert client.post(f"/api/proposals/{p2['id']}/approve", headers=h).json()["ok"]
    r = client.post(f"/momo/{ws}/lab/kerberos/tgs", json={"account": "adm.tuan", "host": "PAW-01", "services": ["svc_sql"]})
    assert r.status_code == 403
    with session_scope() as db:
        rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.event_type.in_(("ad_tgt", "edr_isolation", "ad_account")))))
    assert any(x.extra.get("status_code") == "0x12" and x.user == "adm.tuan" for x in rows)  # DC mẫu từ chối: tài khoản bị vô hiệu
    assert any(x.event_type == "edr_isolation" and x.device == "SRV-FILE02" for x in rows)
    assert any(x.extra.get("event_id") == 4725 and x.extra.get("target_account") == "adm.tuan" for x in rows)


def test_reset_demo_restores_lab_state(client):
    from app.db import session_scope
    from app.target import lab_state

    _, h, ws = trial(client)
    with session_scope() as db:
        lab_state.record(db, ws, "host_isolated", "SRV-APP01", "test")
    assert client.post(f"/momo/{ws}/lab/endpoint/exec", json={"host": "SRV-APP01", "account": "adm.tuan", "command": "whoami"}).status_code == 409
    assert client.post("/api/reset", headers=h).status_code == 200
    assert client.post(f"/momo/{ws}/lab/endpoint/exec", json={"host": "SRV-APP01", "account": "adm.tuan", "command": "whoami"}).status_code == 200


def test_concurrent_scenario_creates_separate_incidents(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "concurrent")
    incs = _incidents(client, h)
    types = [{f["attack_type"] for f in i.get("findings", [])} for i in incs]
    flat = set().union(*types)
    assert {"brute_force", "ipn_forgery", "exploit_attempt", "kerberoasting"} <= flat, types
    kerb = next(i for i in incs if any(f["rule_id"] == "R-KERBEROAST" for f in i["findings"]))
    assert {f["rule_id"] for f in kerb["findings"]} == {"R-KERBEROAST"}  # không bị nối nhầm với vụ khác chạy cùng lúc
    assert ("disable_ad_account", "lan.bui") in {(p["action"], p["target"]) for p in kerb["proposals"]}


def test_lab_is_not_logged_as_wallet_traffic_and_validates_inventory(client):
    from app.db import session_scope
    from app.models import LogRow

    _, h, ws = trial(client)
    assert client.post(f"/momo/{ws}/lab/kerberos/tgs", json={"account": "khong.co", "host": "WS-01"}).status_code == 404
    assert client.post(f"/momo/{ws}/lab/endpoint/exec", json={"host": "WS-01", "account": "chau.le", "command": "rm -rf /"}).status_code == 422
    assert client.post(f"/momo/{ws}/lab/endpoint/encrypt", json={"host": "WS-01", "account": "chau.le", "count": 5000}).status_code == 422
    assert client.post(f"/momo/{ws}/lab/drsuapi/getncchanges", json={"account": "chau.le", "host": "WS-01"}).status_code == 403
    with session_scope() as db:
        web = db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.endpoint.like("/lab%"))).all()
    assert web == []


def test_lab_scenarios_never_leave_process(client, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("Bộ mô phỏng định gửi request ra mạng!")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", boom)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", boom)
    _, h, ws = trial(client)
    for sc in ("kerberoasting", "dcsync", "ticket_abuse"):
        assert simulator.run_scenario(ws, sc, analyze=False)["requests"] > 0


def test_infra_title_and_targets_survive_trimmed_finding_entities(client):
    """Ở luồng live, phát hiện được cập nhật ở lượt sau chỉ giữ IP / tài khoản ví / merchant trong entities;
    tiêu đề và đề xuất hạ tầng phải lấy đối tượng từ khóa tín hiệu và đặc trưng."""
    from app.agents.orchestrator import analyze
    from app.db import session_scope
    from app.models import ActionProposal, Finding, Incident

    _, h, ws = trial(client)
    simulator.run_scenario(ws, "ransomware")
    with session_scope() as db:
        f = db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.rule_id == "R-RANSOM")).first()
        f.entities = {"ips": [], "users": [], "merchants": []}
        db.execute(ActionProposal.__table__.delete().where(ActionProposal.incident_id == f.incident_id))
        inc = db.get(Incident, f.incident_id)
        analyze(db, inc, use_llm=False)
        db.flush()
        assert inc.title.startswith("Mã hóa máy chủ SRV-FILE02")
        props = {(p.action, p.target) for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id == inc.id))}
    assert {("isolate_host", "SRV-FILE02"), ("disable_ad_account", "adm.tuan")} <= props
