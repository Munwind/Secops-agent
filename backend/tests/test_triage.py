"""Quy trình hai bước: chuyên viên giám sát xác minh rồi mới chuyển trưởng nhóm duyệt."""
from sqlalchemy import select

from app.db import session_scope
from app.models import Account
from app.security import hash_password
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def _analyst(client, ws):
    with session_scope() as db:
        if not db.scalar(select(Account).where(Account.username == f"tri-{ws}")):
            db.add(Account(workspace_id=ws, username=f"tri-{ws}", display_name="Chuyên viên Trực", password_hash=hash_password("Cv@12345678"), role="analyst"))
    r = client.post("/api/auth/login", json={"username": f"tri-{ws}", "password": "Cv@12345678"})
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _setup(client):
    _, lead, ws = trial(client)
    simulator.run_scenario(ws, "account_takeover")
    inc = _wait_incident(client, lead, "account_takeover")
    return lead, _analyst(client, ws), inc


def test_lead_queue_only_has_what_analyst_confirmed(client):
    lead, cv, inc = _setup(client)
    new = client.get("/api/proposals?status=pending&stage=new", headers=cv).json()
    assert len(new) >= 2 and all(p["stage"] == "new" for p in new)
    # trước khi chuyên viên xác minh: trưởng nhóm không có gì chờ duyệt, không bị báo
    ov = client.get("/api/overview", headers=lead).json()
    assert ov["pending_proposals"] == 0 and ov["to_approve"] == 0 and ov["to_triage"] == len(new)
    assert client.get("/api/overview", headers=cv).json()["pending_proposals"] == len(new)
    assert client.get("/api/proposals?status=pending&stage=escalated", headers=lead).json() == []
    assert next(i for i in client.get("/api/incidents", headers=lead).json() if i["id"] == inc["id"])["escalated_pending"] == 0
    # chuyên viên xác minh một đề xuất
    pid = new[0]["id"]
    r = client.post(f"/api/proposals/{pid}/escalate", headers=cv, json={"note": "Đã gọi khách, khách không thực hiện giao dịch"})
    assert r.status_code == 200 and r.json()["proposal"]["stage"] == "escalated" and r.json()["proposal"]["escalated_by"] == "Chuyên viên Trực"
    assert client.post(f"/api/proposals/{pid}/escalate", headers=cv, json={}).status_code == 409
    q = client.get("/api/proposals?status=pending&stage=escalated", headers=lead).json()
    assert [p["id"] for p in q] == [pid] and "gọi khách" in q[0]["triage_note"]
    ov = client.get("/api/overview", headers=lead).json()
    assert ov["pending_proposals"] == 1 and ov["to_triage"] == len(new) - 1
    row = next(i for i in client.get("/api/incidents", headers=lead).json() if i["id"] == inc["id"])
    assert row["escalated_pending"] == 1 and row["escalated_by"] == "Chuyên viên Trực"
    # Đội giám sát không tự duyệt việc vượt thẩm quyền ở sự cố rủi ro cao; trưởng nhóm duyệt cái đã chuyển
    assert client.post(f"/api/proposals/{pid}/approve", headers=cv).status_code == 403
    assert client.post(f"/api/proposals/{pid}/approve", headers=lead).status_code == 200
    acts = [a["action"] for a in client.get("/api/audit", headers=lead).json()]
    assert "escalate" in acts and "approve" in acts


def test_analyst_dismisses_false_positive_with_reason(client):
    lead, cv, _ = _setup(client)
    new = client.get("/api/proposals?status=pending&stage=new", headers=cv).json()
    a, b = new[0]["id"], new[1]["id"]
    assert client.post(f"/api/proposals/{a}/dismiss", headers=cv, json={"reason": ""}).status_code == 422
    r = client.post(f"/api/proposals/{a}/dismiss", headers=cv, json={"reason": "Khách xác nhận tự chuyển"})
    assert r.status_code == 200 and r.json()["proposal"]["status"] == "dismissed"
    assert all(p["id"] != a for p in client.get("/api/proposals?status=pending", headers=lead).json())  # không tới tay trưởng nhóm
    assert client.post(f"/api/proposals/{a}/approve", headers=lead).status_code == 409                  # đã loại thì không duyệt được nữa
    # đã chuyển cho trưởng nhóm thì chuyên viên không tự loại được
    client.post(f"/api/proposals/{b}/escalate", headers=cv, json={})
    assert client.post(f"/api/proposals/{b}/dismiss", headers=cv, json={"reason": "đổi ý"}).status_code == 403
    assert "dismiss" in [x["action"] for x in client.get("/api/audit", headers=lead).json()]


def test_escalate_whole_incident_and_lead_direct_approve(client):
    lead, cv, inc = _setup(client)
    n = len(client.get("/api/proposals?status=pending&stage=new", headers=cv).json())
    r = client.post(f"/api/incidents/{inc['id']}/escalate", headers=cv, json={"note": "xác minh cả vụ"})
    assert r.status_code == 200 and r.json()["escalated"] == n
    assert client.post(f"/api/incidents/{inc['id']}/escalate", headers=cv, json={}).status_code == 409
    assert client.get("/api/overview", headers=lead).json()["to_approve"] == n
    # đội một người: trưởng nhóm duyệt thẳng đề xuất chưa qua chuyên viên, nhật ký ghi rõ là tự xác minh
    lead2, _, ws2 = None, None, None
    _, lead2, ws2 = trial(client)
    simulator.run_scenario(ws2, "account_takeover")
    _wait_incident(client, lead2, "account_takeover")
    p = client.get("/api/proposals?status=pending&stage=new", headers=lead2).json()[0]
    r = client.post(f"/api/proposals/{p['id']}/approve", headers=lead2)
    assert r.status_code == 200
    done = next(x for x in client.get("/api/proposals?status=", headers=lead2).json() if x["id"] == p["id"])
    assert done["stage"] == "escalated" and "tự xác minh" in done["triage_note"]
