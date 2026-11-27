"""Unit test cho logic tất định: so khớp phiên bản, CVSS, điểm ưu tiên, kiểm chữ ký IPN, rule thống kê, parser."""
from datetime import datetime, timedelta

from app.agents.detect import rule_ato, rule_brute, rule_enum, rule_ipn
from app.agents.exposure import priority
from app.intel.cvss import cvss3_base_score
from app.intel.versions import best_fix, clean_version, compare, in_range, is_affected
from app.llm.client import parse_json_obj
from app.parsers import deps, logs
from app.schemas import IncidentAnalysis
from app.target.momo import ipn_signature


def test_version_compare():
    assert compare("2.14.1", "2.15.0") < 0
    assert compare("2.15.0", "2.15") == 0
    assert compare("2.0-beta9", "2.0") < 0
    assert compare("5.3.17", "5.3.18") < 0
    assert compare("1.10.0", "1.9.9") > 0
    assert compare("4.0.0-rc1", "4.0.0") < 0
    assert clean_version("^4.17.20") == "4.17.20"
    assert clean_version("~=1.2.3") == "1.2.3"


def test_ranges():
    assert in_range("2.14.1", "2.13.0", "2.15.0", None)
    assert not in_range("2.15.0", "2.13.0", "2.15.0", None)
    assert in_range("1.0", "0", None, "1.2")
    aff = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}, {"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]}
    assert is_affected("2.14.1", aff) and is_affected("2.1", aff) and not is_affected("2.17.1", aff)
    assert best_fix("2.14.1", aff) == "2.15.0"


def test_cvss():
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1


def test_priority_formula():
    assert priority(10.0, True, True, True) == 100
    assert priority(9.8, False, False, False) == 58.8
    assert priority(None, False, True, False) == 40.0


def test_ipn_signature_deterministic():
    d = {"partnerCode": "MOMO", "orderId": "1", "requestId": "r", "amount": 1000, "orderInfo": "x", "orderType": "momo_wallet",
         "transId": "1", "resultCode": 0, "message": "ok", "payType": "qr", "responseTime": 1, "extraData": ""}
    s1 = ipn_signature(d, "ak", "sk")
    assert s1 == ipn_signature(d, "ak", "sk") and s1 != ipn_signature(d, "ak", "other") and len(s1) == 64


def _ev(i, t, **kw):
    base = {"id": i, "ts": t, "user": "", "ip": "1.1.1.1", "device": "", "method": "POST", "endpoint": "/api/login",
            "status": 200, "result": "success", "event_type": "login", "extra": {}}
    base.update(kw)
    return base


T0 = datetime(2026, 11, 20, 8, 0, 0)


def test_rule_brute_and_forgot_password():
    attack = [_ev(i, T0 + timedelta(seconds=i), user=f"u{i % 10}", ip="203.0.113.1", status=401, result="fail") for i in range(30)]
    sig = rule_brute(attack)
    assert len(sig) == 1 and sig[0].features["distinct_users"] == 10 and not sig[0].features["known_device"]
    forgot = [_ev(100 + i, T0 + timedelta(seconds=40 * i), user="lan", ip="113.1.1.1", device="iPhone", status=401, result="fail") for i in range(5)]
    forgot.append(_ev(200, T0 + timedelta(seconds=230), user="lan", ip="113.1.1.1", device="iPhone"))
    s = rule_brute(forgot)
    assert len(s) == 1 and s[0].features["known_device"] and s[0].features["distinct_users"] == 1
    assert rule_brute(forgot[:3]) == []  # dưới ngưỡng thì không lọc ra


def test_rule_ipn():
    evs = [_ev(i, T0 + timedelta(seconds=i), endpoint="/merchant/ipn", event_type="ipn", ip="198.51.100.2", status=400, result="fail",
               extra={"sig_valid": False, "merchant": "M1", "order": f"O{i}"}) for i in range(4)]
    s = rule_ipn(evs)
    assert len(s) == 1 and s[0].features["invalid_sig"] == 4
    retry = [_ev(10 + i, T0 + timedelta(seconds=i), endpoint="/merchant/ipn", event_type="ipn", ip="210.245.31.10", status=204,
                 extra={"sig_valid": True, "amount_match": True, "duplicate": i > 0, "merchant": "M1", "order": "O1"}) for i in range(3)]
    s2 = rule_ipn(retry)
    assert len(s2) == 1 and s2[0].features["valid_duplicates"] == 2 and s2[0].features["invalid_sig"] == 0


def test_rule_enum():
    evs = [_ev(i, T0 + timedelta(seconds=i), user="user0108", method="GET", endpoint=f"/api/payments/ORD{100000 + i}", event_type="order_view",
               status=403 if i % 5 else 200, result="fail" if i % 5 else "success") for i in range(30)]
    s = rule_enum(evs)
    assert len(s) == 1 and s[0].features["distinct_orders"] == 30 and s[0].features["denied_ratio"] >= 0.7


def test_rule_ato():
    evs = [
        _ev(1, T0, user="user0042", device="Android SDK built for x86 / emulator-5554", extra={"new_device": True}),
        _ev(2, T0 + timedelta(seconds=20), user="user0042", endpoint="/api/beneficiaries", event_type="beneficiary_add"),
        _ev(3, T0 + timedelta(seconds=40), user="user0042", endpoint="/api/transfer", event_type="transfer",
            extra={"amount": 950_000, "balance_before": 1_000_000}),
    ]
    s = rule_ato(evs)
    assert len(s) == 1 and s[0].features["emulator_device"] and s[0].features["transfer_ratio"] == 0.95


def test_deps_parsers():
    k, c = deps.parse("package.json", '{"dependencies":{"lodash":"^4.17.20","x":"latest"}}')
    assert k == "package" and c == [{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}]
    k, c = deps.parse("requirements.txt", "Django==3.2.0\nrequests>=2.25.0 # c\n-r other.txt\n")
    assert k == "requirements" and {x["name"] for x in c} == {"django", "requests"}
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><log4j.version>2.14.1</log4j.version></properties>
    <dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency></dependencies></project>"""
    k, c = deps.parse("pom.xml", pom)
    assert c == [{"name": "org.apache.logging.log4j:log4j-core", "version": "2.14.1", "ecosystem": "Maven"}]
    k, c = deps.parse("go.mod", "module x\n\nrequire (\n\tgolang.org/x/net v0.17.0\n)\nrequire github.com/a/b v1.2.3\n")
    assert {x["name"] for x in c} == {"golang.org/x/net", "github.com/a/b"}
    try:
        deps.parse("weird.bin", "hello world")
        assert False
    except deps.DepsError as e:
        assert "Không nhận ra định dạng" in str(e)


def test_log_formats():
    nginx = ['1.2.3.4 - - [20/Nov/2026:08:00:02 +0700] "POST /login HTTP/1.1" 401 13 "-" "curl/8" 0.01']
    fmt, info = logs.detect_format(nginx)
    ev = logs.parse_known(fmt, info, nginx)
    assert fmt == "nginx" and ev[0]["ts"] == datetime(2026, 11, 20, 1, 0, 2) and ev[0]["event_type"] == "login" and ev[0]["result"] == "fail"
    csvl = ["timestamp,client_ip,username,path,status", "2026-11-20 08:00:00,1.1.1.1,an,/api/login,401"]
    fmt, info = logs.detect_format(csvl)
    assert fmt == "csv" and logs.parse_known(fmt, info, csvl)[0]["user"] == "an"
    jl = ['{"@timestamp":"2026-11-20T08:00:00Z","src_ip":"1.1.1.1","user":"a","url":"/x","status":200}']
    assert logs.detect_format(jl)[0] == "jsonl"
    assert logs.detect_format(["2026-11-20 08:00:00|1.1.1.1|a|/x|OK"])[0] == "unknown"


def test_llm_output_validation():
    assert parse_json_obj('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_obj('Kết quả: {"a": {"b": "}"}} xong') == {"a": {"b": "}"}}
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):  # hành động ngoài tập cố định bị từ chối
        IncidentAnalysis.model_validate({"title": "abc", "summary_vi": "x" * 20, "actions": [{"action": "delete_db", "target": "x", "reason": "abcdef"}]})


def test_wallet_business_rules(client):
    """Hạn mức ngày (theo FAQ MoMo), OTP khi chuyển lớn / thiết bị mới, số tiền tối thiểu."""
    from conftest import trial
    from app.db import session_scope
    from app.models import WalletUser

    _, h, ws = trial(client)
    with session_scope() as db:
        u = db.query(WalletUser).filter_by(workspace_id=ws, username="user0007").one()
        u.balance, dev = 200_000_000, u.usual_device
    tok = client.post(f"/momo/{ws}/api/login", json={"username": "user0007", "password": "momo123", "device": dev}).json()["token"]
    H = {"authorization": f"Bearer {tok}"}
    assert client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 500}, headers=H).status_code == 400
    assert client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 200_000}, headers=H).status_code == 200
    r = client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 15_000_000}, headers=H)
    assert r.status_code == 428 and r.json()["detail"]["step_up"] == "otp"
    assert client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 15_000_000, "otp": "000000x"}, headers=H).status_code == 401
    r = client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 15_000_000}, headers=H)
    ok = client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 15_000_000, "otp": r.json()["detail"]["demo_otp"]}, headers=H)
    assert ok.status_code == 200
    r = client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 90_000_000}, headers=H)
    assert r.status_code == 400 and "hạn mức" in r.json()["detail"]
    # thiết bị mới: chuyển nhỏ cũng phải OTP
    tok2 = client.post(f"/momo/{ws}/api/login", json={"username": "user0007", "password": "momo123", "device": "Máy lạ"}).json()["token"]
    assert client.post(f"/momo/{ws}/api/transfer", json={"to_account": "1", "amount": 50_000}, headers={"authorization": f"Bearer {tok2}"}).status_code == 428


def test_key_pool_failover():
    from app.llm.client import KeyPool

    kp = KeyPool(["a", "b", "c"])
    k1 = kp.pick()
    kp.limited(k1)
    k2 = kp.pick()
    assert k2 != k1
    kp.bad(k2)
    k3 = kp.pick()
    assert k3 not in (k1, k2)
    kp.limited(k3)
    assert kp.pick() is None  # hết key dùng được
    assert kp.status() == {"keys": 3, "dead": 1, "cooling": 2}


def test_create_payment_flow(client):
    """Merchant tạo thanh toán (chữ ký theo mã mẫu chính thức) rồi IPN hợp lệ cập nhật đơn."""
    import time as _t
    import uuid

    from conftest import trial
    from app.db import session_scope
    from app.models import Merchant, Order
    from app.target.momo import create_signature, ipn_signature

    _, h, ws = trial(client)
    with session_scope() as db:
        m = db.query(Merchant).filter_by(workspace_id=ws).first()
        code, ak, sk = m.code, m.access_key, m.secret_key
    req = {"partnerCode": code, "requestId": uuid.uuid4().hex, "amount": 120000, "orderId": "SHOP-1", "orderInfo": "x",
           "redirectUrl": "r", "ipnUrl": "i", "requestType": "captureWallet", "extraData": ""}
    assert client.post(f"/momo/{ws}/v2/gateway/api/create", json=dict(req, signature="00")).status_code == 400
    req["signature"] = create_signature(req, ak, sk)
    r = client.post(f"/momo/{ws}/v2/gateway/api/create", json=req).json()
    assert r["resultCode"] == 0 and r["payUrl"]
    assert client.post(f"/momo/{ws}/v2/gateway/api/create", json=req).status_code == 409
    d = {"partnerCode": code, "orderId": "SHOP-1", "requestId": req["requestId"], "amount": 120000, "orderInfo": "x", "orderType": "momo_wallet",
         "transId": "1", "resultCode": 0, "message": "Successful.", "payType": "qr", "responseTime": int(_t.time() * 1000), "extraData": ""}
    d["signature"] = ipn_signature(d, ak, sk)
    assert client.post(f"/momo/{ws}/merchant/ipn", json=d).status_code == 204
    with session_scope() as db:
        assert db.query(Order).filter_by(workspace_id=ws, order_code="SHOP-1").one().status == "paid"


def test_playbook_overrides_llm_on_clear_cases():
    from app.agents.detect import Signal
    from app.agents.log_anomaly import apply_playbook
    from app.schemas import TriageVerdict

    T = datetime(2026, 11, 23, 9)
    phone = Signal("R-ATO", "user", "u1", T, T, [1], {"emulator_device": False, "device": "OPPO A78", "ip_changed": False,
                                                       "transfer_ratio": 0.01, "transfer_amount": 50000,
                                                       "beneficiary_added": 1})
    wrong = TriageVerdict(signal_id="x", is_attack=True, attack_type="account_takeover", technique="T1078", severity="critical",
                          confidence=0.9, explanation_vi="LLM nghĩ là tấn công")
    assert apply_playbook(phone, wrong).is_attack is False
    emu = Signal("R-ATO", "user", "u2", T, T, [1], {"emulator_device": True, "transfer_ratio": 0.95})
    wrong2 = wrong.model_copy(update={"is_attack": False})
    assert apply_playbook(emu, wrong2).is_attack is True
    gray = Signal("R-ATO", "user", "u3", T, T, [1], {"emulator_device": False, "ip_changed": True, "transfer_ratio": 0.3})
    assert apply_playbook(gray, wrong).explanation_vi == "LLM nghĩ là tấn công"  # vùng xám: giữ quyết định của LLM


def test_rule_exploit_signatures():
    from app.agents.detect import rule_exploit

    T = datetime(2026, 11, 23, 9)
    evs = [_ev(1, T, method="GET", endpoint="/api/me", event_type="balance", status=401, extra={"ua": "${jndi:ldap://x/a}"}),
           _ev(2, T, method="POST", endpoint="/api/login", event_type="login", status=401,
               extra={"query": "class.module.classLoader.resources=x"}),
           _ev(3, T, method="GET", endpoint="/api/payments/../../etc/passwd", event_type="order_view", status=404),
           _ev(4, T, ip="9.9.9.9", method="GET", endpoint="/api/me", event_type="balance", extra={"query": "q=select promo"})]
    s = rule_exploit(evs)
    assert len(s) == 1 and s[0].entity == "1.1.1.1"
    assert set(s[0].features["cves"]) == {"CVE-2021-44228", "CVE-2022-22965"}
    assert "Path traversal" in s[0].features["signatures"]


def test_event_chart_ranges_and_daily_rollup(client):
    from datetime import timedelta as _td

    from app.db import session_scope
    from app.models import EventDaily, LogRow, utcnow
    from app.workspace import rollup_daily

    r = client.post("/api/auth/trial")
    h = {"Authorization": f"Bearer {r.json()['token']}"}
    ws = r.json()["workspace"]["id"]
    with session_scope() as db:
        old = utcnow() - _td(days=10)
        for i in range(3):
            db.add(LogRow(workspace_id=ws, ts=old, source="momo-mini", event_type="login", result="fail" if i else "success",
                          endpoint="/api/login", method="POST", status=401 if i else 200, extra={}))
        db.flush()
        rollup_daily(db, utcnow() - _td(days=3))
        assert db.query(EventDaily).filter_by(workspace_id=ws).one().login_fail == 2
        db.query(LogRow).filter(LogRow.workspace_id == ws, LogRow.ts < utcnow() - _td(days=3)).delete()
    n = {"hour": 12, "day": 24, "month": 30, "year": 12, "3y": 36}
    for rng, k in n.items():
        d = client.get(f"/api/charts?range={rng}", headers=h).json()
        assert len(d["events"]) == k and d["range"] == rng
    m = client.get("/api/charts?range=month", headers=h).json()["events"]
    old_day = [b for b in m if b["total"] and b["t"] < (utcnow() - _td(days=5)).isoformat()]
    assert sum(b["total"] for b in old_day) == 3  # ngày cũ lấy từ bảng tổng hợp, không đếm trùng
    assert all({"signals", "blocked", "incidents"} <= set(b) for b in m)
