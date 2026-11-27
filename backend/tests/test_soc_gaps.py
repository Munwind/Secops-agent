"""Các mảng bổ sung: tấn công OTP, lạm dụng tần suất API, trang quản trị, máy root / app bị can thiệp."""
from datetime import datetime, timedelta

from app.agents.detect import rule_admin, rule_ato, rule_otp, rule_rate
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident

T = datetime(2026, 11, 24, 3)
_n = [0]


def ev(t, **kw):
    _n[0] += 1
    b = {"id": _n[0], "ts": t, "user": "", "ip": "1.1.1.1", "device": "iPhone 13 / iOS 17.5", "method": "POST", "endpoint": "/api/transfer",
         "status": 401, "result": "fail", "event_type": "transfer", "extra": {}}
    b.update(kw)
    return b


def test_otp_rule_guessing_and_bombing_but_not_single_typo():
    typo = [ev(T, user="u1", extra={"reason": "otp_invalid"}), ev(T + timedelta(seconds=20), user="u1", status=200, result="success", extra={"otp_verified": True})]
    assert not rule_otp(typo)
    guess = [ev(T + timedelta(seconds=5 * i), user="u2", extra={"reason": "otp_invalid"}) for i in range(4)]
    s = rule_otp(guess)
    assert s and s[0].features["otp_invalid"] == 4
    bomb = [ev(T + timedelta(seconds=30 * i), user="u3", status=428, extra={"reason": "step_up_otp_sent"}) for i in range(6)]
    assert rule_otp(bomb)[0].features["otp_sent"] == 6


def test_rate_rule_ignores_gateway_ipn_and_needs_100_per_minute():
    ipn = [ev(T + timedelta(milliseconds=200 * i), ip="210.245.31.10", endpoint="/merchant/ipn", event_type="ipn", status=204, result="success") for i in range(300)]
    assert not rule_rate(ipn)
    slow = [ev(T + timedelta(seconds=2 * i), ip="9.9.9.9", method="GET", endpoint="/api/me", event_type="balance") for i in range(120)]
    assert not rule_rate(slow)  # 30 request/phút
    fast = [ev(T + timedelta(milliseconds=300 * i), ip="9.9.9.8", method="GET", endpoint="/api/me", event_type="balance") for i in range(150)]
    s = rule_rate(fast)
    assert s and s[0].features["requests"] >= 100 and s[0].features["denied_ratio"] == 1.0


def test_admin_rule_denied_probe_and_normal_admin_use():
    probe = [ev(T + timedelta(seconds=10 * i), user="user0333", method="GET", endpoint="/admin/overview", event_type="admin", status=403) for i in range(4)]
    s = rule_admin(probe)
    assert s and s[0].features["denied"] == 4 and s[0].features["off_hours"] is False  # 03:00 UTC = 10:00 giờ Việt Nam
    normal = [ev(T + timedelta(minutes=i), user="admin", method="GET", endpoint="/admin/overview", event_type="admin", status=200, result="success") for i in range(5)]
    assert not rule_admin(normal)


def test_rooted_device_counts_like_emulator():
    evs = [ev(T, user="u9", endpoint="/api/login", event_type="login", status=200, result="success", device="Redmi Note 12 (rooted; Magisk)", extra={"new_device": False}),
           ev(T + timedelta(minutes=1), user="u9", endpoint="/api/beneficiaries", event_type="beneficiary_add", status=200, result="success", extra={"account_no": "x"}),
           ev(T + timedelta(minutes=2), user="u9", status=200, result="success", extra={"amount": 100_000, "balance_before": 5_000_000})]
    s = rule_ato(evs)
    assert s and s[0].features["tampered_device"] is True


def test_new_scenarios_are_detected_end_to_end(client):
    _, h, ws = trial(client)
    for scenario, kind in (("otp_bombing", "otp_abuse"), ("api_scraping", "api_abuse"), ("admin_probe", "admin_abuse")):
        simulator.run_scenario(ws, scenario)
        inc = _wait_incident(client, h, kind)
        assert inc["risk"] >= 45, (kind, inc["risk"])
    simulator.run_scenario(ws, "rooted_takeover")
    inc = _wait_incident(client, h, "account_takeover")
    assert any(f["features"].get("tampered_device") for f in inc["findings"])
