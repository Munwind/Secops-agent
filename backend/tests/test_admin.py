"""Quản trị: hồ sơ cá nhân, người dùng và phân quyền, cài đặt."""
from conftest import trial

PW = "MatKhau12345"


def _login(client, u, p=PW):
    r = client.post("/api/auth/login", json={"username": u, "password": p})
    return r.status_code, ({"Authorization": f"Bearer {r.json()['token']}"} if r.status_code == 200 else None)


def test_accounts_roles_and_last_lead_guard(client):
    _, h, ws = trial(client)
    u = f"cv.{ws[:8]}"
    mail = f"{u}@congty.vn"
    assert client.post("/api/accounts", headers=h, json={"username": u, "display_name": "Chuyên viên A", "email": "khong-phai-email", "role": "analyst"}).status_code == 400
    assert client.post("/api/accounts", headers=h, json={"username": "A B", "display_name": "x y", "email": mail, "role": "analyst"}).status_code == 400
    r = client.post("/api/accounts", headers=h, json={"username": u, "display_name": "Chuyên viên A", "email": mail, "role": "analyst"})
    assert r.status_code == 200 and r.json()["role"] == "analyst" and r.json()["email"] == mail and len(r.json()["temp_password"]) >= 12
    aid, tmp = r.json()["id"], r.json()["temp_password"]
    assert client.post("/api/accounts", headers=h, json={"username": u, "display_name": "Trùng", "email": "khac@congty.vn", "role": "analyst"}).status_code == 409
    assert client.post("/api/accounts", headers=h, json={"username": u + "x", "display_name": "Trùng mail", "email": mail, "role": "analyst"}).status_code == 409
    code, a = _login(client, u, tmp)
    assert code == 200
    lst = client.get("/api/accounts", headers=a).json()
    assert lst["can_manage"] is False and len(lst["accounts"]) == 2 and any(p["analyst"] is False for p in lst["permissions"])
    # chuyên viên không quản lý được người dùng, không đổi được cài đặt
    assert client.post("/api/accounts", headers=a, json={"username": u + "2", "display_name": "x y", "email": "x@congty.vn", "role": "lead"}).status_code == 403
    assert client.patch(f"/api/accounts/{aid}", headers=a, json={"role": "lead"}).status_code == 403
    assert client.put("/api/settings", headers=a, json={"alert_risk_threshold": 40}).status_code == 403
    # trưởng nhóm duy nhất không tự hạ vai, không tự xóa
    me = next(x for x in client.get("/api/accounts", headers=h).json()["accounts"] if x["is_me"])
    assert client.patch(f"/api/accounts/{me['id']}", headers=h, json={"role": "analyst"}).status_code == 400
    assert client.delete(f"/api/accounts/{me['id']}", headers=h).status_code == 400
    # nâng vai rồi xóa
    assert client.patch(f"/api/accounts/{aid}", headers=h, json={"role": "lead"}).json()["role"] == "lead"
    assert client.get("/api/auth/me", headers=a).json()["role"] == "lead"  # quyền có hiệu lực ngay, không cần đăng nhập lại
    assert client.delete(f"/api/accounts/{aid}", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=a).status_code == 401
    acts = [x["action"] for x in client.get("/api/audit", headers=h).json()["audit"]] if isinstance(client.get("/api/audit", headers=h).json(), dict) else [x["action"] for x in client.get("/api/audit", headers=h).json()]
    assert {"account_create", "account_update", "account_delete"} <= set(acts)


def test_profile_and_password(client):
    _, h, ws = trial(client)
    u = f"pf.{ws[:8]}"
    tmp = client.post("/api/accounts", headers=h, json={"username": u, "display_name": "Người Mới", "email": f"{u}@congty.vn", "role": "analyst"}).json()["temp_password"]
    _, a = _login(client, u, tmp)
    p = client.get("/api/profile", headers=a).json()
    assert p["username"] == u and p["role"] == "analyst" and any(not x["allowed"] for x in p["permissions"])
    assert client.put("/api/profile", headers=a, json={"display_name": "Tên Mới"}).json()["display_name"] == "Tên Mới"
    assert client.post("/api/profile/password", headers=a, json={"current_password": "sai", "new_password": "MatKhauMoi123"}).status_code == 400
    assert client.post("/api/profile/password", headers=a, json={"current_password": tmp, "new_password": "yeu"}).status_code == 400
    assert client.post("/api/profile/password", headers=a, json={"current_password": tmp, "new_password": "MatKhauMoi123"}).status_code == 200
    assert _login(client, u, tmp)[0] == 401 and _login(client, u, "MatKhauMoi123")[0] == 200


def test_settings_threshold(client):
    _, h, _ = trial(client)
    assert client.get("/api/settings", headers=h).json()["settings"]["alert_risk_threshold"] == 60
    assert client.put("/api/settings", headers=h, json={"alert_risk_threshold": 10}).status_code == 422
    assert client.put("/api/settings", headers=h, json={"alert_risk_threshold": 45}).json()["settings"]["alert_risk_threshold"] == 45
    assert client.get("/api/auth/me", headers=h).json()["alert_risk_threshold"] == 45
