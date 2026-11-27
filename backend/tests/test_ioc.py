"""Kho IOC: bản chụp offline, phân quyền thêm/xóa, kiểm toán, cách ly workspace, rule R-IOC, xuất, tra cứu."""
import csv
import io
import ipaddress
import json
from datetime import datetime, timedelta

from sqlalchemy import select

from app.agents.ioc_rule import RULE_ID, match_events, rule_ioc
from app.db import session_scope
from app.intel import ioc as store
from app.models import Account, AuditEntry, Incident, LogRow, utcnow
from app.security import hash_password
from conftest import trial

T = datetime(2026, 11, 26, 9, 0, 0)
DEMO_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
H256 = "a" * 63 + "b"


def _login(client, ws, role):
    name = f"{role[:3]}-{ws}"
    with session_scope() as db:
        if not db.scalar(select(Account).where(Account.username == name)):
            db.add(Account(workspace_id=ws, username=name, display_name=f"Tài khoản {role}",
                           password_hash=hash_password("Ioc@12345678"), role=role))
    r = client.post("/api/auth/login", json={"username": name, "password": "Ioc@12345678"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def ev(i, ip="10.1.1.1", **extra):
    return {"id": i, "ts": T + timedelta(seconds=i), "user": "user0001", "ip": ip, "device": "ViMau/4.2 Android",
            "method": "GET", "endpoint": "/wallet", "status": 200, "result": "success", "event_type": "other", "extra": extra}


def _idx(*iocs, expired=()):
    idx = store._empty_index()
    n = 0
    for typ, val, tags in iocs:
        n += 1
        i = store.Ioc(id=n, workspace_id="w", type=typ, value=store.normalize(typ, val), source="analyst", confidence=80,
                      tags=list(tags), expires_at=None)
        store._add_to_index(idx, i)
    for typ, val in expired:
        n += 1
        i = store.Ioc(id=n, workspace_id="w", type=typ, value=store.normalize(typ, val), source="analyst", confidence=80,
                      tags=[], expires_at=utcnow() - timedelta(minutes=1))
        store._add_to_index(idx, i)
    return idx


# ------------------------------------------------------------------ bản chụp
def test_snapshot_loads_offline_and_has_no_demo_ips(client):
    data = json.loads(store.SNAPSHOT.read_text(encoding="utf-8"))
    assert data["feeds"]["feodo"]["license"] == "CC0" and data["feeds"]["sslbl"]["license"] == "CC0"
    assert 0 < len(data["feodo"]) + len(data["sslbl"]) <= 500
    for e in data["feodo"]:
        a = ipaddress.ip_address(e["ip_address"])
        assert not any(a in n for n in DEMO_NETS), e
    with session_scope() as db:
        res = store.sync_ioc(db, online=False)
        assert res["feodo"]["source"] == "snapshot" and res["feodo"]["count"] == len(data["feodo"])
        assert res["sslbl"]["count"] == len(data["sslbl"])
        idx = store.build_index(db, None)
        for net in DEMO_NETS:
            for host in (1, 23, 45, 66, 77, 90, 99, 140, 180, 200):
                assert not store.match_value(idx, "ip", str(net.network_address + host))
        assert store.match_value(idx, "ip", data["feodo"][0]["ip_address"])
        assert store.match_value(idx, "hash", data["sslbl"][0]["sha1"].upper())
        assert not any(i.workspace_id != store.GLOBAL for i in db.scalars(select(store.Ioc).where(store.Ioc.source.in_(("feodo", "sslbl")))))


def test_feed_status_endpoint(client):
    _, h, _ = trial(client)
    d = client.get("/api/ioc/feeds", headers=h).json()
    names = {f["feed"] for f in d["feeds"]}
    assert names == {"feodo", "sslbl"}
    assert all(f["active"] > 0 and f["last_sync"] and "abuse.ch" in f["terms"] for f in d["feeds"])
    assert any("ThreatFox" in x["name"] for x in d["not_used"])


# ------------------------------------------------------------------ phân quyền, kiểm toán, cách ly
def test_add_requires_tier2_and_is_audited(client):
    _, lead, ws = trial(client)
    t1 = _login(client, ws, "analyst")
    t2 = _login(client, ws, "investigator")
    body = {"value": "198.51.100.77", "tags": ["demo"], "expires_days": 7}
    assert client.post("/api/ioc", headers=t1, json=body).status_code == 403
    r = client.post("/api/ioc", headers=t2, json=body)
    assert r.status_code == 200, r.text
    ioc = r.json()["ioc"]
    assert r.json()["created"] and ioc["type"] == "ip" and ioc["scope"] == "workspace" and ioc["active"]
    assert client.delete(f"/api/ioc/{ioc['id']}", headers=t1).status_code == 403
    # Đội giám sát vẫn xem và tra cứu được
    assert client.get("/api/ioc/lookup?value=198.51.100.77", headers=t1).json()["known"] is True
    assert client.delete(f"/api/ioc/{ioc['id']}", headers=t2).status_code == 200
    assert client.get("/api/ioc/lookup?value=198.51.100.77", headers=t1).json()["known"] is False
    with session_scope() as db:
        acts = [a.action for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ws, AuditEntry.action.like("ioc_%")))]
    assert "ioc_add" in acts and "ioc_remove" in acts
    # IOC chung không xóa được
    gid = client.get("/api/ioc?scope=global&limit=1", headers=lead).json()["items"][0]["id"]
    assert client.delete(f"/api/ioc/{gid}", headers=lead).status_code == 403


def test_custom_ioc_is_workspace_isolated(client):
    _, ha, wa = trial(client)
    _, hb, wb = trial(client)
    r = client.post("/api/ioc", headers=ha, json={"value": "evil-c2.example", "tags": ["c2"]})
    assert r.status_code == 200
    iid = r.json()["ioc"]["id"]
    assert client.get("/api/ioc/lookup?value=x.evil-c2.example", headers=ha).json()["known"] is True
    assert client.get("/api/ioc/lookup?value=x.evil-c2.example", headers=hb).json()["known"] is False
    assert not client.get("/api/ioc?scope=workspace", headers=hb).json()["items"]
    assert client.delete(f"/api/ioc/{iid}", headers=hb).status_code == 404
    # rule của workspace B không thấy IOC của A
    e = [ev(1, host="cdn.evil-c2.example")]
    assert rule_ioc(e, ws_id=wa) and not rule_ioc(e, ws_id=wb)


def test_bulk_add_from_incident(client):
    _, h, ws = trial(client)
    t1 = _login(client, ws, "analyst")
    with session_scope() as db:
        inc = Incident(workspace_id=ws, title="Dò mật khẩu từ dải tài liệu", entities={"ips": ["203.0.113.45", "127.0.0.1"], "users": ["user0042"]})
        db.add(inc)
        db.flush()
        iid = inc.id
    assert client.post(f"/api/ioc/from-incident/{iid}", headers=t1, json={}).status_code == 403
    r = client.post(f"/api/ioc/from-incident/{iid}", headers=h, json={"kinds": ["ips"]})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["added"] == ["ip 203.0.113.45"] and d["skipped"][0]["value"] == "127.0.0.1"
    items = client.get("/api/ioc?scope=workspace", headers=h).json()["items"]
    assert items[0]["incident_id"] == iid and f"incident-{iid}" in items[0]["tags"]
    assert client.post(f"/api/ioc/from-incident/{iid}", headers=h, json={"kinds": ["users"]}).status_code == 422
    with session_scope() as db:
        assert db.scalar(select(AuditEntry).where(AuditEntry.workspace_id == ws, AuditEntry.action == "ioc_bulk_add", AuditEntry.incident_id == iid))


def test_invalid_values_rejected(client):
    _, h, _ = trial(client)
    for body in ({"value": "0.0.0.0/0"}, {"value": "abc", "type": "sha256"}, {"value": "x", "type": "user_agent"}, {"value": "1.2.3.4", "type": "bogus"}):
        assert client.post("/api/ioc", headers=h, json=body).status_code == 422, body


# ------------------------------------------------------------------ rule R-IOC
def test_rule_hits_each_type_and_not_near_misses():
    idx = _idx(("ip", "198.51.100.77", ["c2"]), ("cidr", "203.0.113.0/28", []), ("domain", "evil.example", ["c2"]),
               ("url", "http://phish.example/login", []), ("sha256", H256, []), ("md5", "d41d8cd98f00b204e9800998ecf8427e", []),
               ("user_agent", "sqlmap/1.7.2#stable (https://sqlmap.org)", []))
    hits = [
        ev(1, ip="198.51.100.77"),
        ev(2, ip="203.0.113.14"),
        ev(3, ip="10.0.0.3", referer="https://sub.EVIL.example/x"),
        ev(4, ip="10.0.0.4", url="http://phish.example:80/login"),
        ev(5, ip="10.0.0.5", sha256=H256.upper()),
        ev(6, ip="10.0.0.6", md5="D41D8CD98F00B204E9800998ECF8427E"),
        ev(7, ip="10.0.0.7", ua="sqlmap/1.7.2#stable  (https://sqlmap.org)"),
        ev(8, ip="10.0.0.8", dst_ip="198.51.100.77"),
    ]
    sigs = {s.entity: s for s in match_events(hits, idx)}
    assert set(sigs) == {"198.51.100.77", "203.0.113.14", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8"}
    assert all(s.rule == RULE_ID and s.entity_type == "ip" for s in sigs.values())
    assert sigs["203.0.113.14"].features["ioc_types"] == ["cidr"]
    assert sigs["10.0.0.5"].features["ioc_types"] == ["sha256"]
    # MITRE: chỉ gán T1071 khi kết nối RA tới C2; IP nguồn chạm IOC C2 thì để trống
    assert sigs["10.0.0.8"].features["mitre_technique"] == "T1071"
    assert sigs["198.51.100.77"].features["mitre_technique"] == ""
    assert sigs["10.0.0.7"].features["mitre_technique"] == ""
    near = [
        ev(11, ip="198.51.100.78"),                       # IP kề bên
        ev(12, ip="203.0.113.16"),                        # ngay ngoài /28
        ev(13, ip="10.0.0.13", host="notevil.example"),  # hậu tố không đúng ranh giới nhãn
        ev(14, ip="10.0.0.14", host="evil.example.com"),
        ev(15, ip="10.0.0.15", url="http://phish.example/login2"),
        ev(16, ip="10.0.0.16", sha256=H256[:-1] + "c"),
        ev(17, ip="10.0.0.17", ua="sqlmap/1.8.0#stable (https://sqlmap.org)"),
        ev(18, ip="10.0.0.18", query="next=/home&q=evil"),
    ]
    assert match_events(near, idx) == []


def test_rule_ignores_expired_ioc():
    idx = _idx(expired=[("ip", "198.51.100.23"), ("domain", "old.example")])
    assert match_events([ev(1, ip="198.51.100.23"), ev(2, host="a.old.example")], idx) == []


def test_rule_groups_events_and_resolves_workspace_from_log_rows(client):
    _, h, ws = trial(client)
    assert client.post("/api/ioc", headers=h, json={"value": "192.0.2.66", "confidence": 95}).status_code == 200
    with session_scope() as db:
        rows = [LogRow(workspace_id=ws, ts=T + timedelta(minutes=i), ip="192.0.2.66", endpoint="/login", extra={}) for i in range(3)]
        db.add_all(rows)
        db.flush()
        ids = [r.id for r in rows]
    evs = [{**ev(0, ip="192.0.2.66"), "id": i, "ts": T + timedelta(minutes=k)} for k, i in enumerate(ids)]
    sigs = rule_ioc(evs, {})  # không truyền ws: lấy từ dòng log trong DB
    assert len(sigs) == 1 and sigs[0].evidence_ids == ids and sigs[0].features["max_confidence"] == 95
    assert sigs[0].features["scopes"] == ["workspace"]
    # demo không gieo IOC thì không có tín hiệu
    _, _, ws2 = trial(client)
    assert rule_ioc(evs, ws_id=ws2) == []


# ------------------------------------------------------------------ xuất, tra cứu
def test_export_csv_and_stix(client):
    _, h, _ = trial(client)
    client.post("/api/ioc", headers=h, json={"value": "=cmd|calc", "type": "user_agent"})
    client.post("/api/ioc", headers=h, json={"value": H256, "tags": ["malware"]})
    client.post("/api/ioc", headers=h, json={"value": "it's.example", "type": "url"})  # URL không hợp lệ: 422, không vào kho
    r = client.get("/api/ioc/export?format=csv", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert {x["type"] for x in rows} == {"user_agent", "sha256"}
    assert next(x for x in rows if x["type"] == "user_agent")["value"].startswith("'=")
    r = client.get("/api/ioc/export?format=stix", headers=h)
    b = json.loads(r.text)
    assert b["type"] == "bundle" and len(b["objects"]) == 2
    pats = {o["pattern"] for o in b["objects"]}
    assert f"[file:hashes.'SHA-256' = '{H256}']" in pats
    assert all(o["type"] == "indicator" and o["spec_version"] == "2.1" and o["pattern_type"] == "stix" and o["valid_until"]
               for o in b["objects"])
    g = json.loads(client.get("/api/ioc/export?format=stix&scope=global&type=sha1&active=all", headers=h).text)
    assert g["objects"] and all(o["pattern"].startswith("[x509-certificate:hashes.'SHA-1'") for o in g["objects"])


def test_lookup_and_list_filters(client):
    _, h, _ = trial(client)
    data = json.loads(store.SNAPSHOT.read_text(encoding="utf-8"))
    ip = data["feodo"][0]["ip_address"]
    d = client.get(f"/api/ioc/lookup?value={ip}", headers=h).json()
    assert d["type"] == "ip" and d["known"] and d["matches"][0]["source"] == "feodo"
    d = client.get("/api/ioc/lookup?value=203.0.113.45", headers=h).json()
    assert d["known"] is False and d["matches"] == []
    lst = client.get("/api/ioc?type=sha1&scope=global&limit=5", headers=h).json()
    assert lst["total"] >= 5 and len(lst["items"]) == 5 and all(x["type"] == "sha1" for x in lst["items"])
    assert client.get(f"/api/ioc?q={ip}&active=all", headers=h).json()["total"] >= 1
