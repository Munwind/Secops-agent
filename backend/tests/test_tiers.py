"""Phân cấp SOC ba tier: Đội giám sát giám sát và tự xử lý việc nhẹ, Đội điều tra xử lý ca nặng, Quản lý ATTT duyệt việc tác động hạ tầng."""
from sqlalchemy import select

from app.db import session_scope
from app.models import Account
from app.security import hash_password
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def _user(client, ws, name, role):
    with session_scope() as db:
        if not db.scalar(select(Account).where(Account.username == f"{name}-{ws}")):
            db.add(Account(workspace_id=ws, username=f"{name}-{ws}", display_name=name, password_hash=hash_password("Cv@12345678"), role=role))
    r = client.post("/api/auth/login", json={"username": f"{name}-{ws}", "password": "Cv@12345678"})
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _setup(client):
    _, lead, ws = trial(client)
    t1 = _user(client, ws, "T1", "analyst")
    t2 = _user(client, ws, "T2", "investigator")
    simulator.run_scenario(ws, "account_takeover")
    inc = _wait_incident(client, lead, "account_takeover")
    return lead, t1, t2, inc


def test_three_step_flow_each_tier_sees_only_its_queue(client):
    lead, t1, t2, inc = _setup(client)
    new = client.get("/api/proposals?status=pending&stage=new", headers=t1).json()
    assert len(new) >= 2
    ov1, ov2, ov3 = (client.get("/api/overview", headers=h).json() for h in (t1, t2, lead))
    assert ov1["pending_proposals"] == len(new) and ov2["pending_proposals"] == 0 and ov3["pending_proposals"] == 0
    # chiếm tài khoản là sự cố rủi ro cao: không việc nào nằm trong thẩm quyền Đội giám sát
    assert all(p["approver_tier"] >= 2 for p in new)
    pid = new[0]["id"]
    # Đội giám sát xác nhận: đề xuất sang hàng đợi Đội điều tra, chưa tới Quản lý ATTT
    r = client.post(f"/api/proposals/{pid}/escalate", headers=t1, json={"note": "Khách xác nhận không đăng nhập"})
    assert r.status_code == 200 and r.json()["proposal"]["stage"] == "triaged" and r.json()["proposal"]["triaged_by"] == "T1"
    assert client.get("/api/overview", headers=t2).json()["pending_proposals"] == 1
    assert client.get("/api/overview", headers=lead).json()["pending_proposals"] == 0
    # Đội giám sát không chuyển tiếp hay loại được đề xuất đã sang Đội điều tra
    assert client.post(f"/api/proposals/{pid}/escalate", headers=t1, json={}).status_code == 403
    assert client.post(f"/api/proposals/{pid}/dismiss", headers=t1, json={"reason": "nhầm"}).status_code == 403
    # Đội giám sát không duyệt được việc vượt thẩm quyền
    assert client.post(f"/api/proposals/{pid}/approve", headers=t1).status_code == 403
    # Đội điều tra xong, chuyển Quản lý ATTT (vẫn chuyển lên được dù việc nằm trong thẩm quyền của mình)
    r = client.post(f"/api/proposals/{pid}/escalate", headers=t2, json={"note": "Đối chiếu đồ thị: cùng thiết bị với vụ khác"})
    p = r.json()["proposal"]
    assert r.status_code == 200 and p["stage"] == "escalated" and p["escalated_by"] == "T2" and p["triaged_by"] == "T1"
    assert "Khách xác nhận" in p["triage_note"] and "đồ thị" in p["triage_note"]
    q = client.get("/api/proposals?status=pending&stage=escalated", headers=lead).json()
    assert [x["id"] for x in q] == [pid]
    assert client.post(f"/api/proposals/{pid}/approve", headers=lead).status_code == 200
    acts = [a["action"] for a in client.get("/api/audit", headers=lead).json() if a.get("proposal_id") == pid]
    assert {"triage", "escalate", "approve"} <= set(acts)


def test_tier2_can_dismiss_triaged_and_handle_new_directly(client):
    lead, t1, t2, inc = _setup(client)
    new = client.get("/api/proposals?status=pending&stage=new", headers=t1).json()
    a, b = new[0]["id"], new[1]["id"]
    client.post(f"/api/proposals/{a}/escalate", headers=t1, json={})
    assert client.post(f"/api/proposals/{a}/dismiss", headers=t2, json={"reason": "Khách tự đổi máy, đã gọi xác nhận"}).status_code == 200
    # Đội điều tra nhận thẳng đề xuất mới (Đội giám sát vắng) thì chuyển luôn lên Quản lý ATTT
    r = client.post(f"/api/proposals/{b}/escalate", headers=t2, json={})
    assert r.json()["proposal"]["stage"] == "escalated"


def test_without_tier2_in_workspace_tier1_goes_straight_to_tier3(client):
    _, lead, ws = trial(client)
    t1 = _user(client, ws, "Solo", "analyst")
    simulator.run_scenario(ws, "brute_force")
    _wait_incident(client, lead, "brute_force")
    pid = client.get("/api/proposals?status=pending&stage=new", headers=t1).json()[0]["id"]
    assert client.post(f"/api/proposals/{pid}/escalate", headers=t1, json={}).json()["proposal"]["stage"] == "escalated"


def test_roles_and_permission_table_have_three_tiers(client):
    _, lead, ws = trial(client)
    d = client.get("/api/accounts", headers=lead).json()
    assert set(d["roles"]) == {"analyst", "investigator", "lead"}
    assert all({"analyst", "investigator", "lead"} <= set(p) for p in d["permissions"])
    t2 = _user(client, ws, "Inv", "investigator")
    me = client.get("/api/profile", headers=t2).json()
    perm = {p["name"].split(":")[0]: p["allowed"] for p in me["permissions"]}
    assert perm["Duyệt việc nhẹ ở sự cố rủi ro thấp"] is True and perm["Duyệt việc ảnh hưởng khách hàng"] is True
    assert perm["Duyệt việc tác động hạ tầng"] is False


# ------------------------------------------------------------------ phân việc theo thẩm quyền (tier_policy)
def _proposal(inc_id, action, target):
    from app.models import ActionProposal, Incident

    with session_scope() as db:
        ws = db.get(Incident, inc_id).workspace_id
        p = ActionProposal(workspace_id=ws, incident_id=inc_id, action=action, target=target, reason="thử thẩm quyền", evidence_ids=[], stage="new")
        db.add(p)
        db.flush()
        return p.id


def _set_risk(inc_id, risk):
    from app.models import Incident

    with session_scope() as db:
        db.get(Incident, inc_id).risk = risk


def test_policy_table():
    from app.tier_policy import approver_tier

    assert approver_tier("notify_user", 40) == 1 and approver_tier("block_ip", 59) == 1
    assert approver_tier("block_ip", 60) == 2 and approver_tier("revoke_sessions", None) == 2
    assert approver_tier("lock_account", 10) == 2 and approver_tier("enable_virtual_patch", 95) == 2
    assert approver_tier("isolate_host", 10) == 3 and approver_tier("reset_krbtgt", 99) == 3 and approver_tier("hanh_dong_la", 10) == 3
    assert approver_tier("block_ip", 70, threshold=80) == 1


def test_tier1_handles_light_actions_on_low_risk_incident_itself(client):
    lead, t1, t2, inc = _setup(client)
    _set_risk(inc["id"], 40)
    pid = _proposal(inc["id"], "notify_user", "user0042")
    p = next(x for x in client.get("/api/proposals?status=pending&stage=new", headers=t1).json() if x["id"] == pid)
    assert p["approver_tier"] == 1
    r = client.post(f"/api/proposals/{pid}/approve", headers=t1)
    assert r.status_code == 200 and r.json()["proposal"]["status"] == "approved"
    assert "Đội giám sát duyệt trong thẩm quyền" in r.json()["proposal"]["triage_note"]
    # cùng việc đó ở sự cố rủi ro cao thì Đội giám sát không tự duyệt
    _set_risk(inc["id"], 85)
    pid2 = _proposal(inc["id"], "notify_user", "user0042")
    assert client.post(f"/api/proposals/{pid2}/approve", headers=t1).status_code == 403
    assert client.post(f"/api/proposals/{pid2}/approve", headers=t2).status_code == 200


def test_infrastructure_actions_need_tier3(client):
    lead, t1, t2, inc = _setup(client)
    pid = _proposal(inc["id"], "isolate_host", "SRV-FILE01")
    for h in (t1, t2):
        r = client.post(f"/api/proposals/{pid}/approve", headers=h)
        assert r.status_code == 403 and "Quản lý ATTT" in r.json()["detail"]
        assert client.post(f"/api/proposals/{pid}/reject", headers=h, json={"reason": "không cần"}).status_code == 403
    client.post(f"/api/proposals/{pid}/escalate", headers=t1, json={})
    client.post(f"/api/proposals/{pid}/escalate", headers=t2, json={})
    assert [x["id"] for x in client.get("/api/proposals?status=pending&stage=escalated", headers=lead).json()] == [pid]
    assert client.post(f"/api/proposals/{pid}/approve", headers=lead).status_code == 200


def test_lower_tier_cannot_decide_after_handing_up(client):
    """Đã chuyển lên thì tier dưới không duyệt / từ chối thay được, kể cả việc vốn trong thẩm quyền của mình."""
    lead, t1, t2, inc = _setup(client)
    _set_risk(inc["id"], 30)
    a = _proposal(inc["id"], "block_ip", "198.51.100.7")       # việc Đội giám sát
    b = _proposal(inc["id"], "lock_account", "0900000001")     # việc Đội điều tra
    client.post(f"/api/proposals/{a}/escalate", headers=t1, json={})
    r = client.post(f"/api/proposals/{a}/approve", headers=t1)
    assert r.status_code == 403 and "Đội điều tra" in r.json()["detail"]
    client.post(f"/api/proposals/{b}/escalate", headers=t2, json={})
    assert client.post(f"/api/proposals/{b}/approve", headers=t2).status_code == 403
    assert client.post(f"/api/proposals/{b}/reject", headers=t2, json={"reason": "đổi ý"}).status_code == 403
    assert client.post(f"/api/proposals/{a}/approve", headers=t2).status_code == 200
    assert client.post(f"/api/proposals/{b}/approve", headers=lead).status_code == 200


def test_escalate_whole_incident_keeps_work_within_own_authority(client):
    """Chuyển cả sự cố: chỉ việc vượt thẩm quyền đi lên, việc tự duyệt được thì ở lại."""
    lead, t1, t2, inc = _setup(client)
    for p in client.get("/api/proposals?status=pending", headers=lead).json():
        client.post(f"/api/proposals/{p['id']}/reject", headers=lead, json={"reason": "dọn dữ liệu test"})
    _set_risk(inc["id"], 30)
    a = _proposal(inc["id"], "block_ip", "198.51.100.8")
    b = _proposal(inc["id"], "isolate_host", "SRV-FILE02")
    r = client.post(f"/api/incidents/{inc['id']}/escalate", headers=t1, json={})
    assert r.status_code == 200 and r.json()["escalated"] == 1
    assert [x["id"] for x in client.get("/api/proposals?status=pending&stage=new", headers=t1).json()] == [a]
    assert [x["id"] for x in client.get("/api/proposals?status=pending&stage=triaged", headers=t2).json()] == [b]
    assert client.post(f"/api/proposals/{a}/approve", headers=t1).status_code == 200
