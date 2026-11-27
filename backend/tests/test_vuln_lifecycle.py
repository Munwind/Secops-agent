"""Vòng đời vá lỗ hổng: giao vá, Dev/Test, CR, Production, quét lại xác minh, không vá được, chuyển quản lý (MM)."""
import datetime as dt

from sqlalchemy import select

from app.db import session_scope
from app.models import Account, AuditEntry, BlockedIp, Finding, PreventionPolicy
from app.security import hash_password
from conftest import trial

POM = """<project><modelVersion>4.0.0</modelVersion><groupId>vd</groupId><artifactId>backend</artifactId><version>1</version>
<dependencies>
<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>{log4j}</version></dependency>
<dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId><version>2.15.2</version></dependency>
<dependency><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.4</version></dependency>
</dependencies></project>"""


def _login_role(client, ws, role):
    user = f"{role[:3]}-{ws}"
    with session_scope() as db:
        if not db.scalar(select(Account).where(Account.username == user)):
            db.add(Account(workspace_id=ws, username=user, display_name=f"Người dùng {role}", password_hash=hash_password("Pw@12345678"), role=role))
    r = client.post("/api/auth/login", json={"username": user, "password": "Pw@12345678"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _setup(client):
    _, lead, ws = trial(client)
    return ws, lead, _login_role(client, ws, "investigator"), _login_role(client, ws, "analyst")


def _item(client, h, vuln_id, package_part=""):
    items = client.get("/api/vulns/board", headers=h).json()["items"]
    return [x for x in items if x["vuln_id"] == vuln_id and package_part in x["package"]][0]


def _tr(client, h, fid, **body):
    return client.post(f"/api/vulns/{fid}/transition", json=body, headers=h)


def _to_wait_rescan(client, lead, inv, fid):
    assert _tr(client, inv, fid, action="assign", owner="Nhóm Backend thanh toán", impact="Khởi động lại dịch vụ 5 phút",
               compat="Kiểm thử với Spring 5.3").status_code == 200
    assert _tr(client, inv, fid, action="start_dev").json()["patch"]["state"] == "dev_test"
    r = _tr(client, inv, fid, action="request_cr", cr_id="CR-2026-118", cr_link="https://change.example/CR-2026-118",
            window_start=(dt.date.today() + dt.timedelta(days=1)).isoformat())
    assert r.status_code == 200 and r.json()["patch"]["cr"]["id"] == "CR-2026-118"
    assert _tr(client, inv, fid, action="deploy").status_code == 403  # lên Production cần Quản lý ATTT
    assert _tr(client, lead, fid, action="deploy").json()["patch"]["state"] == "production"
    assert _tr(client, inv, fid, action="request_rescan").json()["patch"]["state"] == "wait_rescan"


def _asset_id(client, h, name):
    return [a for a in client.get("/api/assets", headers=h).json() if a["name"] == name][0]["id"]


def test_full_lifecycle_happy_path_with_rescan_closing(client):
    ws, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2021-44228")
    assert f["patch"]["state"] == "new" and f["status"] == "open"
    assert f["patch"]["exploit"]["kev"] and f["patch"]["exploit"]["urgent"] and f["patch"]["due"]
    _to_wait_rescan(client, lead, inv, f["id"])
    cur = client.get(f"/api/vulns/{f['id']}", headers=lead).json()
    assert cur["status"] == "in_progress" and cur["patch"]["owner"] == "Nhóm Backend thanh toán" and cur["patch"]["impact"]
    # đóng khi chưa quét lại: bị từ chối
    assert _tr(client, inv, f["id"], action="close").status_code == 409
    # thay SBOM của tài sản bằng bản đã nâng log4j rồi quét lại
    aid = _asset_id(client, lead, "Backend thanh toán")
    r = client.post(f"/api/assets/{aid}/sbom", data={"text": POM.format(log4j="2.25.4"), "filename": "pom.xml", "online": "false"}, headers=inv)
    assert r.status_code == 200, r.text
    assert r.json()["components"] == 3
    r = client.post(f"/api/vulns/{f['id']}/rescan", headers=inv)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["scan"]["result"] == "fixed" and d["scan"]["version_found"] == "2.25.4"
    assert d["patch"]["state"] == "closed" and d["patch"]["verified"] and d["status"] == "resolved"
    tl = client.get(f"/api/vulns/{f['id']}/timeline", headers=lead).json()["events"]
    assert [e["to"] for e in tl if e["source"] == "patch"][:6] == ["assigned", "dev_test", "wait_cr", "production", "wait_rescan", "closed"]
    with session_scope() as db:
        acts = [a.action for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ws, AuditEntry.detail.like(f"Lỗ hổng #{f['id']} %")))]
        actors = {a.actor for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ws, AuditEntry.action == "patch_deploy"))}
        assert {"patch_assign", "patch_start_dev", "patch_request_cr", "patch_deploy", "patch_request_rescan", "patch_rescan"} <= set(acts)
        assert actors and "investigator" not in " ".join(actors)  # người lên Production là trưởng nhóm
        assert db.scalar(select(AuditEntry.id).where(AuditEntry.workspace_id == ws, AuditEntry.action == "asset_sbom_replace"))


def test_rescan_without_fix_returns_to_previous_state(client):
    _, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2021-45046")
    _to_wait_rescan(client, lead, inv, f["id"])
    d = client.post(f"/api/vulns/{f['id']}/rescan", headers=inv).json()
    assert d["scan"]["result"] == "still_vulnerable" and d["scan"]["version_found"] == "2.14.1"
    assert d["patch"]["state"] == "production" and d["status"] == "in_progress"
    assert "quay về" in d["patch"]["history"][-1]["note"]
    assert _tr(client, inv, f["id"], action="close").status_code == 409
    # lùi trạng thái phải ghi lý do
    assert _tr(client, inv, f["id"], action="back").status_code == 422
    assert _tr(client, inv, f["id"], action="back", note="Rollback do lỗi kết nối DB").json()["patch"]["state"] == "dev_test"


def test_cannot_patch_with_mitigations(client):
    ws, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2021-44228")
    waf_bad = {"kind": "waf", "owner": "Nhóm mạng"}  # thiếu link bằng chứng
    body = {"reason_code": "incompatible", "reason": "Nâng log4j làm hỏng module đối soát cũ"}
    assert client.post(f"/api/vulns/{f['id']}/cannot-patch", json={**body, "mitigations": [waf_bad]}, headers=inv).status_code == 422
    ms = [{"kind": "virtual_patch"}, {"kind": "waf", "owner": "Nhóm mạng", "evidence": "https://ticket.example/WAF-12", "target": "chặn ${jndi:"}]
    r = client.post(f"/api/vulns/{f['id']}/cannot-patch", json={**body, "mitigations": ms}, headers=inv)
    assert r.status_code == 200, r.text
    p = r.json()["patch"]
    assert p["state"] == "mitigated" and p["cannot_patch"]["reason_code"] == "incompatible"
    assert [m["status"] for m in p["mitigations"]] == ["pending_approval", "recorded"]  # Đội điều tra không tự bật vá ảo
    assert client.post(f"/api/vulns/{f['id']}/mitigations/0/apply", headers=inv).status_code == 403
    r = client.post(f"/api/vulns/{f['id']}/mitigations/0/apply", headers=lead)
    assert r.status_code == 200 and r.json()["patch"]["mitigations"][0]["status"] == "active"
    with session_scope() as db:
        pol = db.scalar(select(PreventionPolicy).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == "virtual_patch",
                                                       PreventionPolicy.target == "CVE-2021-44228"))
        assert pol and pol.enabled
    assert r.json()["patch"]["mitigations"][0]["policy_id"] == pol.id
    # trưởng nhóm chọn chặn IP: chạy ngay
    g = _item(client, lead, "CVE-2021-45046")
    r = client.post(f"/api/vulns/{g['id']}/cannot-patch", json={"reason_code": "business", "reason": "Đang mùa cao điểm thanh toán",
                    "mitigations": [{"kind": "ip_block", "target": "203.0.113.7, 203.0.113.8"}]}, headers=lead)
    assert r.status_code == 200 and r.json()["patch"]["mitigations"][0]["status"] == "active"
    with session_scope() as db:
        assert {"203.0.113.7", "203.0.113.8"} <= set(db.scalars(select(BlockedIp.ip).where(BlockedIp.workspace_id == ws)))
    # vá ảo cho CVE chưa có chữ ký: từ chối, không bật chính sách vô tác dụng
    h = _item(client, lead, "CVE-2026-34480")
    assert client.post(f"/api/vulns/{h['id']}/cannot-patch", json={**body, "mitigations": [{"kind": "virtual_patch"}]}, headers=lead).status_code == 422


def test_cannot_patch_without_mitigation_escalates_to_management(client):
    _, lead, inv, ana = _setup(client)
    f = _item(client, lead, "CVE-2021-44228")
    g = _item(client, lead, "CVE-2026-34480")
    for x in (f, g):
        r = client.post(f"/api/vulns/{x['id']}/cannot-patch", json={"reason_code": "business", "reason": "Không có cửa sổ bảo trì trong quý"}, headers=inv)
        assert r.status_code == 200 and r.json()["patch"]["state"] == "escalated_mm" and r.json()["status"] == "open"
    q = client.get("/api/vulns/escalations", headers=lead)
    assert q.status_code == 200 and {f["id"], g["id"]} <= {x["id"] for x in q.json()}
    assert client.get("/api/vulns/escalations", headers=ana).status_code == 403
    until45 = (dt.date.today() + dt.timedelta(days=45)).isoformat()
    for h in (ana, inv):
        assert client.post(f"/api/vulns/{g['id']}/mm-decision", json={"decision": "accept_risk", "reason": "chấp nhận", "until": until45}, headers=h).status_code == 403
    # KEV chỉ được chấp nhận tối đa 30 ngày
    assert client.post(f"/api/vulns/{f['id']}/mm-decision", json={"decision": "accept_risk", "reason": "chờ quý sau", "until": until45}, headers=lead).status_code == 422
    r = client.post(f"/api/vulns/{g['id']}/mm-decision", json={"decision": "accept_risk", "reason": "Tài sản nội bộ, chờ quý sau", "until": until45}, headers=lead)
    assert r.status_code == 200 and r.json()["patch"]["state"] == "risk_accepted" and r.json()["status"] == "accepted"
    assert r.json()["accept_until"] == until45  # trường cũ vẫn đọc được
    assert client.post(f"/api/vulns/{f['id']}/mm-decision", json={"decision": "force_patch", "reason": "KEV, phải vá"}, headers=lead).status_code == 422  # thiếu app owner
    r = client.post(f"/api/vulns/{f['id']}/mm-decision", json={"decision": "force_patch", "reason": "KEV, phải vá", "owner": "Nhóm Backend"}, headers=lead)
    assert r.status_code == 200 and r.json()["patch"]["state"] == "assigned" and r.json()["patch"]["mm"]["decision"] == "force_patch"
    assert {x["id"] for x in client.get("/api/vulns/escalations", headers=lead).json()}.isdisjoint({f["id"], g["id"]})


def test_zero_day_has_no_due_date_and_needs_mitigation(client):
    _, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2026-34480")
    with session_scope() as db:
        db.get(Finding, f["id"]).fixed_version = ""  # hãng chưa có bản vá
    f = client.get(f"/api/vulns/{f['id']}", headers=lead).json()
    assert f["patch"]["exploit"]["zero_day"] and f["patch"]["due"] is None and f["patch"]["vendor_watch"]
    r = _tr(client, inv, f["id"], action="assign", owner="Nhóm Backend")
    assert r.status_code == 409 and "0-day" in r.json()["detail"]
    sla = client.get("/api/vulns/sla", headers=lead).json()
    assert f["id"] in {x["id"] for x in sla["zero_day"]} and f["id"] not in {x["id"] for x in sla["overdue"]}
    r = client.post(f"/api/vulns/{f['id']}/cannot-patch", json={"reason_code": "no_fix", "reason": "Hãng chưa phát hành bản vá",
                    "mitigations": [{"kind": "ips", "owner": "Nhóm mạng", "evidence": "https://ticket.example/IPS-3"}]}, headers=inv)
    assert r.json()["patch"]["state"] == "mitigated" and r.json()["patch"]["due"] is None
    # quét lại thấy kho lỗ hổng đã có bản vá của hãng: hết 0-day, giao vá được
    d = client.post(f"/api/vulns/{f['id']}/rescan", headers=inv).json()
    assert d["fixed_version"] == "2.25.4" and not d["patch"]["exploit"]["zero_day"] and d["patch"]["state"] == "mitigated"
    assert _tr(client, inv, f["id"], action="assign", owner="Nhóm Backend").json()["patch"]["state"] == "assigned"


def test_zero_day_without_mitigation_goes_to_management(client):
    _, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2026-34477")
    with session_scope() as db:
        db.get(Finding, f["id"]).fixed_version = ""
    r = client.post(f"/api/vulns/{f['id']}/cannot-patch", json={"reason_code": "no_fix", "reason": "Hãng chưa có bản vá"}, headers=inv)
    assert r.json()["patch"]["state"] == "escalated_mm"
    # không ép vá được khi chưa có bản vá
    assert client.post(f"/api/vulns/{f['id']}/mm-decision", json={"decision": "force_patch", "owner": "Nhóm Backend"}, headers=lead).status_code == 409


def test_role_checks(client):
    ws, lead, inv, ana = _setup(client)
    f = _item(client, lead, "CVE-2022-22965", "spring-beans")
    fid = f["id"]
    assert _tr(client, ana, fid, action="assign", owner="Nhóm API").status_code == 403
    assert client.post(f"/api/vulns/{fid}/rescan", headers=ana).status_code == 403
    assert client.post(f"/api/vulns/{fid}/cannot-patch", json={"reason_code": "business", "reason": "không vá"}, headers=ana).status_code == 403
    aid = _asset_id(client, lead, "API Gateway")
    assert client.post(f"/api/assets/{aid}/sbom", data={"text": POM.format(log4j="2.25.4"), "filename": "pom.xml"}, headers=ana).status_code == 403
    # Đội giám sát xem, ghi chú, đánh dấu PoC
    assert client.get("/api/vulns/board", headers=ana).status_code == 200
    assert _tr(client, ana, fid, action="note", note="Đã báo nhóm API").status_code == 200
    assert client.post(f"/api/vulns/{fid}/poc", json={"url": "ftp://x"}, headers=ana).status_code == 422
    r = client.post(f"/api/vulns/{fid}/poc", json={"url": "https://github.com/example/poc"}, headers=ana)
    assert r.status_code == 200 and r.json()["patch"]["exploit"]["poc"]["url"] == "https://github.com/example/poc"
    assert client.post(f"/api/vulns/{fid}/poc", json={"url": ""}, headers=ana).status_code == 403  # bỏ đánh dấu cần Đội điều tra
    # Đội điều tra không đặt hạn vá muộn hơn chính sách; Quản lý ATTT được
    late = (dt.date.today() + dt.timedelta(days=200)).isoformat()
    assert _tr(client, inv, fid, action="assign", owner="Nhóm API", due=late).status_code == 403
    assert _tr(client, lead, fid, action="assign", owner="Nhóm API", due=late).json()["patch"]["due"].startswith(late)
    # Quản lý ATTT mới mở lại
    g = _item(client, lead, "CVE-2026-34479")
    client.post(f"/api/vulns/{g['id']}/cannot-patch", json={"reason_code": "business", "reason": "Đang đóng băng thay đổi",
                "mitigations": [{"kind": "firewall", "owner": "Nhóm mạng", "evidence": "https://ticket.example/FW-1"}]}, headers=inv)
    assert _tr(client, inv, g["id"], action="reopen", note="xem lại").status_code == 403
    assert _tr(client, lead, g["id"], action="reopen", note="Hết đóng băng").json()["patch"]["state"] == "new"


def test_workspace_isolation(client):
    _, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2021-44228")
    aid = _asset_id(client, lead, "Backend thanh toán")
    _, other, _ = trial(client)
    assert client.get(f"/api/vulns/{f['id']}", headers=other).status_code == 404
    assert client.get(f"/api/vulns/{f['id']}/timeline", headers=other).status_code == 404
    assert _tr(client, other, f["id"], action="assign", owner="x y").status_code == 404
    assert client.post(f"/api/vulns/{f['id']}/rescan", headers=other).status_code == 404
    assert client.post(f"/api/vulns/{f['id']}/mm-decision", json={"decision": "accept_risk"}, headers=other).status_code == 404
    assert client.post(f"/api/assets/{aid}/sbom", data={"text": POM.format(log4j="2.25.4"), "filename": "pom.xml", "online": "false"}, headers=other).status_code == 404
    assert f["id"] not in {x["id"] for x in client.get("/api/vulns/board", headers=other).json()["items"]}
    assert client.get(f"/api/vulns/{f['id']}", headers=lead).json()["patch"]["state"] == "new"


def test_legacy_decision_endpoint_still_works_and_maps(client):
    _, lead, inv, _ = _setup(client)
    f = _item(client, lead, "CVE-2017-5638")
    assert client.post(f"/api/findings/{f['id']}/decision", json={"decision": "assign"}, headers=lead).json()["status"] == "in_progress"
    assert client.get(f"/api/vulns/{f['id']}", headers=lead).json()["patch"]["state"] == "assigned"
    assert client.post(f"/api/findings/{f['id']}/decision", json={"decision": "patched"}, headers=lead).json()["status"] == "resolved"
    p = client.get(f"/api/vulns/{f['id']}", headers=lead).json()["patch"]
    assert p["state"] == "closed" and p["verified"] is False  # đóng qua nút cũ: ghi rõ chưa xác minh
    tl = client.get(f"/api/vulns/{f['id']}/timeline", headers=lead).json()["events"]
    assert any(e["source"] == "audit" and e["action"] == "vuln_patched" for e in tl)
    client.post(f"/api/findings/{f['id']}/decision", json={"decision": "reopen"}, headers=lead)
    d = client.get(f"/api/vulns/{f['id']}", headers=lead).json()
    assert d["status"] == "open" and d["patch"]["state"] == "new"
    # luồng mới vẫn cập nhật status cũ cho màn hình cũ
    _tr(client, inv, f["id"], action="assign", owner="Nhóm Web")
    assert [x for x in client.get("/api/findings?kind=exposure&status=in_progress", headers=lead).json() if x["id"] == f["id"]]


def test_sla_view_lists_waiting_cr_and_rescan(client):
    _, lead, inv, _ = _setup(client)
    a = _item(client, lead, "CVE-2025-24813")
    b = _item(client, lead, "CVE-2020-11023")
    _tr(client, inv, a["id"], action="assign", owner="Nhóm Gateway")
    _tr(client, inv, a["id"], action="start_dev")
    _tr(client, inv, a["id"], action="request_cr", cr_id="CR-7", window_start=dt.date.today().isoformat())
    _to_wait_rescan(client, lead, inv, b["id"])
    s = client.get("/api/vulns/sla", headers=lead).json()
    assert a["id"] in {x["id"] for x in s["wait_cr"]} and [x for x in s["wait_cr"] if x["id"] == a["id"]][0]["cr"]["id"] == "CR-7"
    assert b["id"] in {x["id"] for x in s["wait_rescan"]}
    st = {x["state"]: x for x in s["by_state"]}
    assert st["wait_cr"]["total"] >= 1 and st["new"]["overdue"] >= 1  # dữ liệu mẫu có lỗ hổng cũ đã quá hạn
