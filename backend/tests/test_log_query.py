"""Truy vấn log bằng ngôn ngữ tự nhiên: câu hỏi thành bộ lọc có cấu trúc, code chạy bộ lọc, chỉ đọc, trong workspace."""
import pytest
from pydantic import ValidationError

from app import log_query
from app.log_query import LogQuery, describe, rule_parse
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def test_rule_parse_reads_time_event_result_and_grouping():
    f = rule_parse("IP nào đăng nhập sai nhiều nhất trong 2 giờ qua?")
    assert f.since_minutes == 120 and f.event_types == ["login"] and f.result == "fail" and f.group_by == "ip"
    f = rule_parse("các lần nhập sai OTP hôm nay của user0150")
    assert f.reason == "otp_invalid" and f.event_types == ["transfer"] and f.since_minutes == 1440 and f.users == ["user0150"]
    f = rule_parse("request từ 198.51.100.77 bị trả 403 trong 30 phút")
    assert f.ips == ["198.51.100.77"] and f.status_codes == [403] and f.since_minutes == 30
    assert rule_parse("IPN sai chữ ký tuần này").reason == "bad_signature"
    f2 = rule_parse("Tài khoản nào bị dò mật khẩu nhiều nhất?")
    assert f2.event_types == ["login"] and f2.result == "fail" and f2.reason == "bad_credentials" and f2.group_by == "user"
    assert describe(f).startswith("Lọc log") and "403" in describe(f)


def test_filter_schema_rejects_unsafe_values():
    # mô hình chỉ được tạo bộ lọc trong danh sách cho phép; giá trị lạ bị loại hoặc bị từ chối
    f = LogQuery(ips=["1.2.3.4", "1.2.3.4; DROP TABLE log_events"], users=["user0001", "x' OR '1'='1"], status_codes=[200, 9999],
                 endpoint_contains="/admin' --")
    assert f.ips == ["1.2.3.4"] and f.users == ["user0001"] and f.status_codes == [200] and f.endpoint_contains == "/admin--"
    with pytest.raises(ValidationError):
        LogQuery(event_types=["login", "drop_tables"])
    with pytest.raises(ValidationError):
        LogQuery(since_minutes=60 * 24 * 365)


def test_ask_endpoint_finds_attack_logs_and_is_audited(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    _wait_incident(client, h, "brute_force")
    r = client.post("/api/logs/ask", headers=h, json={"question": "IP nào đăng nhập sai nhiều nhất trong 1 giờ qua"})
    assert r.status_code == 200
    d = r.json()
    assert d["source"] in ("llm", "rule") and d["filter"]["group_by"] == "ip" and d["filter"]["result"] == "fail"
    assert d["total"] >= 15 and d["groups"] and d["groups"][0]["count"] >= 15
    assert all(x["event_type"] == "login" and x["result"] == "fail" for x in d["rows"])
    assert "attack_id" not in d["rows"][0]
    assert any(a["action"] == "log_query" for a in client.get("/api/audit", headers=h).json())
    # sửa tay bộ lọc rồi chạy lại, không qua mô hình
    f = dict(d["filter"], ips=[d["groups"][0]["key"]], group_by="none", limit=5)
    r2 = client.post("/api/logs/query", headers=h, json=f)
    assert r2.status_code == 200 and r2.json()["source"] == "manual" and len(r2.json()["rows"]) == 5
    assert all(x["ip"] == d["groups"][0]["key"] for x in r2.json()["rows"])
    assert client.post("/api/logs/query", headers=h, json={"event_types": ["drop"]}).status_code == 422


def test_ask_is_workspace_isolated_and_needs_login(client):
    _, h1, ws1 = trial(client)
    _, h2, _ = trial(client)
    simulator.run_scenario(ws1, "brute_force")
    _wait_incident(client, h1, "brute_force")
    q = {"question": "đăng nhập sai trong 1 giờ qua theo ip"}
    mine = client.post("/api/logs/ask", headers=h1, json=q).json()
    assert mine["total"] >= 15
    attacker = mine["groups"][0]["key"]
    # cùng câu hỏi, cùng IP kẻ tấn công, nhưng ở workspace khác thì không thấy dòng nào
    other = client.post("/api/logs/query", headers=h2, json=dict(mine["filter"], ips=[attacker])).json()
    assert other["total"] == 0 and other["rows"] == []
    assert client.post("/api/logs/ask", json=q).status_code == 401


def test_model_omissions_are_filled_and_explanation_matches_filter(monkeypatch):
    """Lỗi thấy khi chạy với mô hình thật: mô hình ghi 'đăng nhập thất bại' trong lời giải thích nhưng để trống loại sự kiện,
    nên kết quả lẫn cả dòng chuyển tiền sai OTP. Giờ điều kiện câu hỏi nói rõ được bổ sung, lời giải thích do code viết."""
    from app.llm.client import llm

    bad = LogQuery(since_minutes=60, result="fail", group_by="ip", explanation_vi="Lọc log đăng nhập thất bại trong 1 giờ qua.")
    monkeypatch.setattr(llm, "complete_json", lambda *a, **k: bad)
    f, src = log_query.interpret("IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?")
    assert src == "llm" and f.event_types == ["login"] and f.result == "fail" and f.group_by == "ip"
    assert f.explanation_vi == describe(f) and "đăng nhập" in f.explanation_vi
    # điều kiện mô hình đã đặt thì giữ nguyên, không bị bộ đọc từ khóa ghi đè
    keep = LogQuery(since_minutes=1440, event_types=["transfer"], result="fail")
    monkeypatch.setattr(llm, "complete_json", lambda *a, **k: keep)
    f, _ = log_query.interpret("đăng nhập sai trong 1 giờ")
    assert f.event_types == ["transfer"] and f.since_minutes == 1440
