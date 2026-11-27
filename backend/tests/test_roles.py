"""Phân quyền: vai chuyên viên giám sát (analyst) xem được nhưng không quyết định được."""
from sqlalchemy import select

from app.db import session_scope
from app.models import Account
from app.security import hash_password
from conftest import trial


def _analyst(client, ws):
    with session_scope() as db:
        if not db.scalar(select(Account).where(Account.username == f"cv-{ws}")):
            db.add(Account(workspace_id=ws, username=f"cv-{ws}", display_name="Chuyên viên giám sát", password_hash=hash_password("Cv@12345678"), role="analyst"))
    r = client.post("/api/auth/login", json={"username": f"cv-{ws}", "password": "Cv@12345678"})
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_analyst_can_view_but_not_decide(client):
    _, h, ws = trial(client)
    a = _analyst(client, ws)
    assert client.get("/api/auth/me", headers=a).json()["role"] == "analyst"
    assert client.get("/api/auth/me", headers=h).json()["role"] == "lead"
    for path in ("/api/incidents", "/api/proposals", "/api/reports/incidents?days=1", "/api/charts"):
        assert client.get(path, headers=a).status_code == 200, path
    for method, path, body in (("post", "/api/proposals/1/approve", None), ("post", "/api/proposals/1/reject", {"reason": "thử"}),
                               ("post", "/api/reset", None), ("post", "/api/keys", {"label": "x"}), ("post", "/api/prevention/1/disable", None)):
        r = getattr(client, method)(path, headers=a, json=body) if body is not None else getattr(client, method)(path, headers=a)
        # duyệt / từ chối: thẩm quyền xét theo từng đề xuất (tier_policy), đề xuất không có trả 404; còn lại là việc của trưởng nhóm
        assert r.status_code in ((403, 404) if "/proposals/" in path else (403,)), (path, r.status_code)


def test_fixed_accounts_roles(client):
    """lead_sec_ops là trưởng nhóm (được duyệt); devops là chuyên viên giám sát (chỉ xem)."""
    from app.config import settings
    from app.workspace import ensure_fixed_workspace

    ensure_fixed_workspace()
    with session_scope() as db:
        lead = db.scalar(select(Account).where(Account.username == settings.lead_username))
        ops = db.scalar(select(Account).where(Account.username == settings.ops_username))
        judge = db.scalar(select(Account).where(Account.username == settings.demo_username))
        assert settings.lead_username == "lead_sec_ops" and lead.role == "lead" and ops.role == "analyst" and judge.role == "lead"
        assert lead.workspace_id == ops.workspace_id == judge.workspace_id
    r = client.post("/api/auth/login", json={"username": "devops", "password": "ops-test-pass"})
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.post("/api/reset", headers=h).status_code == 403
    r = client.post("/api/auth/login", json={"username": "lead_sec_ops", "password": "ops-test-pass"})
    assert r.status_code == 200 and r.json()["account"]["role"] == "lead"
