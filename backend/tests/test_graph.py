"""Đồ thị bằng chứng: đối tượng quanh sự cố, lần theo đối tượng, chuỗi nhiều bước giữa các sự cố, giới hạn và tách workspace."""
import json
from datetime import timedelta

from app import evidence_graph
from app.db import session_scope
from app.models import Incident, LogRow, utcnow
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident

ATTACKER = "203.0.113.45"


def _brute(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    inc = _wait_incident(client, h, "brute_force")
    return h, ws, inc


def test_incident_graph_has_attacker_ip_and_targeted_accounts(client):
    h, _, inc = _brute(client)
    r = client.get(f"/api/graph/incident/{inc['id']}", headers=h)
    assert r.status_code == 200, r.text
    g = r.json()
    ids = {n["id"] for n in g["nodes"]}
    assert g["center"] == f"incident:{inc['id']}" and g["center"] in ids
    assert f"ip:{ATTACKER}" in ids
    victims = inc["entities"]["users"]
    assert len(victims) >= 10 and all(f"account:{u}" in ids for u in victims)
    # cạnh IP -> tài khoản có số lần, thời gian và id dòng log làm bằng chứng
    e = next(e for e in g["edges"] if e["type"] == "uses_ip" and f"ip:{ATTACKER}" in (e["source"], e["target"]))
    assert e["count"] >= 1 and e["first_seen"] and e["last_seen"] and e["evidence_ids"]
    assert {e["source"] for e in g["edges"]} | {e["target"] for e in g["edges"]} <= ids
    assert g["legend"]["ip"] and len(g["nodes"]) <= 150
    # lần từ IP kẻ tấn công: thấy các tài khoản bị dò
    r = client.get("/api/graph/entity", headers=h, params={"type": "ip", "value": ATTACKER, "depth": 1})
    d = r.json()
    assert r.status_code == 200 and d["found"]
    accs = {n["value"] for n in d["nodes"] if n["type"] == "account"}
    assert set(victims) <= accs


def test_max_nodes_depth_and_type_validation(client):
    h, _, inc = _brute(client)
    r = client.get(f"/api/graph/incident/{inc['id']}", headers=h, params={"max_nodes": 10, "depth": 3})
    g = r.json()
    assert r.status_code == 200 and len(g["nodes"]) <= 10 and g["truncated"]
    r = client.get("/api/graph/entity", headers=h, params={"type": "ip", "value": ATTACKER, "depth": 3, "max_nodes": 12})
    assert r.status_code == 200 and len(r.json()["nodes"]) <= 12
    assert client.get("/api/graph/entity", headers=h, params={"type": "ip", "value": ATTACKER, "depth": 4}).status_code == 422
    assert client.get("/api/graph/entity", headers=h, params={"type": "ip", "value": ATTACKER, "depth": 0}).status_code == 422
    assert client.get("/api/graph/entity", headers=h, params={"type": "password", "value": "x"}).status_code == 422
    assert client.get("/api/graph/entity", headers=h, params={"type": "ip", "value": ""}).status_code == 422
    assert client.get(f"/api/graph/incident/{inc['id']}", headers=h, params={"max_nodes": 5000}).status_code == 422


def test_graph_workspace_isolation_and_login_required(client):
    h1, _, inc = _brute(client)
    _, h2, _ = trial(client)
    assert client.get(f"/api/graph/incident/{inc['id']}", headers=h2).status_code == 404
    assert client.get(f"/api/incidents/{inc['id']}/options", headers=h2).status_code == 404
    assert client.get("/api/graph/entity", headers=h2, params={"type": "incident", "value": str(inc["id"])}).status_code == 404
    # cùng IP kẻ tấn công nhưng ở workspace khác: không có gì
    other = client.get("/api/graph/entity", headers=h2, params={"type": "ip", "value": ATTACKER}).json()
    assert not other["found"] and other["nodes"] == []
    assert all(c["incidents"][0]["id"] != inc["id"] for c in client.get("/api/graph/chains", headers=h2).json()["chains"])
    for url in (f"/api/graph/incident/{inc['id']}", f"/api/graph/entity?type=ip&value={ATTACKER}", "/api/graph/chains",
                f"/api/incidents/{inc['id']}/options"):
        assert client.get(url).status_code == 401


def test_chain_links_two_incidents_through_shared_device(client):
    """IP A -> tài khoản X <- thiết bị D -> tài khoản Y: hai sự cố không chung đối tượng nào, gộp theo cảnh báo không nối được."""
    _, h, ws = trial(client)
    now = utcnow()
    dev = "Pixel 7 test-chain-device / Android 14"
    with session_scope() as db:
        def row(m, **kw):
            db.add(LogRow(workspace_id=ws, ts=now - timedelta(minutes=m), event_type="login", result="success", processed=True,
                          method="POST", endpoint="/api/login", status=200, **kw))
        row(30, user="chainx", ip="198.18.7.10", device="iPhone 15 Pro / iOS 18.1")
        row(25, user="chainx", ip="198.18.7.11", device=dev)
        row(20, user="chainy", ip="198.18.7.12", device=dev)
        a = Incident(workspace_id=ws, title="Sự cố A", entities={"ips": ["198.18.7.10"], "users": [], "merchants": []},
                     first_seen=now - timedelta(minutes=30), last_seen=now - timedelta(minutes=29))
        b = Incident(workspace_id=ws, title="Sự cố B", entities={"ips": [], "users": ["chainy"], "merchants": []},
                     first_seen=now - timedelta(minutes=20), last_seen=now - timedelta(minutes=19))
        c = Incident(workspace_id=ws, title="Sự cố C chung IP với A", entities={"ips": ["198.18.7.10"], "users": [], "merchants": []},
                     first_seen=now - timedelta(minutes=10), last_seen=now - timedelta(minutes=9))
        db.add_all([a, b, c])
        db.flush()
        ia, ib, ic = a.id, b.id, c.id
    r = client.get("/api/graph/chains", headers=h)
    assert r.status_code == 200, r.text
    got = {tuple(x["id"] for x in ch["incidents"]): ch for ch in r.json()["chains"]}
    ch = got.get((ia, ib))
    assert ch, got.keys()
    assert [p["id"] for p in ch["path"]] == ["ip:198.18.7.10", "account:chainx", f"device:{dev}", "account:chainy"]
    assert ch["hops"] == 3 and set(ch["via_types"]) == {"account", "device"} and ch["evidence_ids"]
    assert f"#{ia}" in ch["explanation_vi"] and f"#{ib}" in ch["explanation_vi"]
    # A và C chung IP trực tiếp: đã nằm trong sự cố liên quan, không lặp lại ở đây
    assert (ia, ic) not in got
    # lọc theo một sự cố
    only = client.get("/api/graph/chains", headers=h, params={"incident_id": ib}).json()["chains"]
    assert any({x["id"] for x in c2["incidents"]} == {ia, ib} for c2 in only)
    assert client.get("/api/graph/chains", headers=h, params={"max_hops": 9}).status_code == 422
    # neighbors() dùng làm công cụ cho tác tử: dict thuần, JSON được
    with session_scope() as db:
        d = evidence_graph.neighbors(db, ws, "device", dev, depth=2, max_nodes=20)
    json.dumps(d)
    assert d["found"] and {"account:chainx", "account:chainy"} <= {n["id"] for n in d["nodes"]}
