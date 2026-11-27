"""Tài khoản nhận tiền lừa đảo, phiên bị đánh cắp, truy vết và xuất IOC."""
from datetime import datetime, timedelta

from conftest import trial
from test_e2e import _wait_incident
from app.agents.detect import rule_hijack, rule_mule
from app.target import simulator

T = datetime(2026, 11, 23, 9)


def _e(i, t, **kw):
    b = {"id": i, "ts": t, "user": "", "ip": "1.1.1.1", "device": "iPhone", "method": "POST", "endpoint": "/api/transfer",
         "status": 200, "result": "success", "event_type": "transfer", "extra": {}}
    b.update(kw)
    return b


def test_mule_rule_needs_two_distinct_senders():
    evs = []
    for k, u in enumerate(("a", "b", "c")):
        evs.append(_e(10 * k, T + timedelta(minutes=5 * k), user=u, event_type="beneficiary_add", extra={"account_no": "0388000111"}))
        evs.append(_e(10 * k + 1, T + timedelta(minutes=5 * k + 1), user=u, extra={"to": "0388000111", "amount": 1_000_000}))
    s = rule_mule(evs)
    assert len(s) == 1 and s[0].features["distinct_senders"] == 3 and s[0].features["new_beneficiary_senders"] == 3
    assert s[0].entities["accounts"] == ["0388000111"]
    assert rule_mule(evs[:4])[0].features["distinct_senders"] == 2  # 2 người gửi: đã thành tín hiệu (ưu tiên bắt tối đa)
    assert not rule_mule(evs[:2])  # 1 người gửi: chưa đủ


def test_hijack_rule_same_session_other_ip_and_device():
    evs = [_e(1, T, user="u7", ip="113.1.1.1", device="iPhone 13", event_type="login", endpoint="/api/login", extra={"sid": "abc"}),
           _e(2, T + timedelta(minutes=2), user="u7", ip="198.51.100.7", device="okhttp", event_type="transfer", extra={"sid": "abc", "to": "x", "amount": 1})]
    s = rule_hijack(evs)
    assert s and s[0].features["device_changed"] and s[0].entities["ips"] == ["198.51.100.7"]  # không chứa IP của chính chủ
    same = [evs[0], _e(3, T + timedelta(minutes=2), user="u7", ip="113.9.9.9", device="iPhone 13", event_type="balance", extra={"sid": "abc"})]
    assert rule_hijack(same) and not rule_hijack(same)[0].features["device_changed"]


def test_money_mule_scenario_blocks_recipient_after_approval(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "money_mule")
    inc = _wait_incident(client, h, "money_mule")
    acts = {(p["action"], p["target"]) for p in inc["proposals"]}
    assert ("block_recipient", simulator.MULE_ACCOUNT) in acts
    p = [x for x in inc["proposals"] if x["action"] == "block_recipient"][0]
    assert client.post(f"/api/proposals/{p['id']}/approve", headers=h).json()["ok"]
    # người khác chuyển tiếp vào tài khoản đó bị chặn
    from app.target.seed import WALLET_PASSWORD
    dev, ip = simulator._wallet_profile(ws, "user0300")
    tok = client.post(f"/momo/{ws}/api/login", json={"username": "user0300", "password": WALLET_PASSWORD, "device": dev}).json()["token"]
    r = client.post(f"/momo/{ws}/api/transfer", json={"to_account": simulator.MULE_ACCOUNT, "amount": 100_000},
                    headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 403 and "lừa đảo" in r.json()["detail"]


def test_session_hijack_scenario_detected_and_victim_ip_not_blocked(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "session_hijack")
    inc = _wait_incident(client, h, "session_hijack")
    _, victim_ip = simulator._wallet_profile(ws, "user0077")
    acts = {(p["action"], p["target"]) for p in inc["proposals"]}
    assert ("revoke_sessions", "user0077") in acts and ("block_ip", "198.51.100.77") in acts
    assert ("block_ip", victim_ip) not in acts


def test_trace_pivots_and_ioc_export(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "session_hijack")
    inc = _wait_incident(client, h, "session_hijack")
    t = client.get("/api/trace?q=198.51.100.77", headers=h).json()
    assert t["kind"] == "ip" and t["total"] >= 3 and "user0077" in [u for u, _ in t["related"]["users"]]
    assert any(i["id"] == inc["id"] for i in t["incidents"])
    tu = client.get("/api/trace?q=user0077", headers=h).json()
    assert tu["kind"] == "user" and tu["sessions"] >= 1
    ioc = client.get(f"/api/incidents/{inc['id']}/ioc", headers=h).json()
    assert {"type": "ipv4", "value": "198.51.100.77", "role": "nguồn tấn công"} in ioc["iocs"]
    csv = client.get(f"/api/incidents/{inc['id']}/ioc?fmt=csv", headers=h)
    assert csv.status_code == 200 and "198.51.100.77" in csv.text
    assert client.get("/api/trace?q=ab", headers=h).status_code == 422


def test_trace_is_workspace_isolated(client):
    _, h1, ws1 = trial(client)
    _, h2, _ = trial(client)
    simulator.run_scenario(ws1, "session_hijack")
    _wait_incident(client, h1, "session_hijack")
    assert client.get("/api/trace?q=198.51.100.77", headers=h2).json()["total"] == 0
