"""Các nhánh rule mở rộng ngày 26/11/2026 để mỗi bộ đo đều bắt đủ, và chốt chặn bằng chứng mỏng cho nhánh chiếm tài khoản."""
from datetime import datetime, timedelta

from app.agents.detect import rule_ato, rule_brute, rule_ticket
from app.agents.log_anomaly import combine, playbook_decision, weak_ato
from app.schemas import ReviewItem, TriageVerdict
from app.target import ad

T0 = datetime(2026, 11, 26, 9, 0, 0)


def _ids(rows):
    return [{**r, "id": i + 1} for i, r in enumerate(sorted(rows, key=lambda r: r["ts"]))]


def _login(ts, user, ip, *, ok=True, new_device=False, new_ip=False, device="Samsung Galaxy S23 / Android 14"):
    ex = {"new_device": new_device, "new_ip": new_ip} if ok else {}
    return {"ts": ts, "user": user, "ip": ip, "device": device, "method": "POST", "endpoint": "/api/login", "status": 200 if ok else 401,
            "result": "success" if ok else "fail", "event_type": "login", "extra": ex}


def _transfer(ts, user, ip, to, amount=1_000_000, balance=10_000_000):
    return {"ts": ts, "user": user, "ip": ip, "device": "Samsung Galaxy S23 / Android 14", "method": "POST", "endpoint": "/api/transfer",
            "status": 200, "result": "success", "event_type": "transfer", "extra": {"amount": amount, "balance_before": balance, "to": to}}


# ------------------------------------------------------------------ R-ATO: thiết bị mới + IP mới + người nhận mới
def test_ato_new_device_and_new_ip_to_new_recipient_is_caught():
    rows = [_transfer(T0 - timedelta(days=3), "u1", "14.1.1.1", "OLD-1"),
            _login(T0, "u1", "91.240.118.240", new_device=True, new_ip=True),
            _transfer(T0 + timedelta(minutes=8), "u1", "91.240.118.240", "NEW-9", amount=1_500_000)]
    sigs = rule_ato(_ids(rows))
    assert len(sigs) == 1 and sigs[0].features["new_recipient"] is True and sigs[0].features["transfer_ratio"] < 0.5


def test_ato_new_device_only_or_known_recipient_is_not_caught_by_new_branch():
    only_dev = [_login(T0, "u2", "14.1.1.2", new_device=True), _transfer(T0 + timedelta(minutes=5), "u2", "14.1.1.2", "NEW-1")]
    known_to = [_transfer(T0 - timedelta(days=1), "u3", "14.1.1.3", "MOM"),
                _login(T0, "u3", "91.240.118.9", new_device=True, new_ip=True), _transfer(T0 + timedelta(minutes=5), "u3", "91.240.118.9", "MOM")]
    assert rule_ato(_ids(only_dev)) == [] and rule_ato(_ids(known_to)) == []


def test_weak_ato_is_held_as_needs_validation_not_confirmed():
    rows = [_login(T0, "u4", "91.240.118.7", new_device=True, new_ip=True), _transfer(T0 + timedelta(minutes=6), "u4", "91.240.118.7", "NEW-2")]
    s = rule_ato(_ids(rows))[0]
    assert weak_ato(s) and playbook_decision(s) is None
    v = TriageVerdict(signal_id=s.sid, is_attack=True, attack_type="account_takeover", technique="T1078", severity="high", confidence=0.85,
                      explanation_vi="Đăng nhập thiết bị mới rồi chuyển tiền.")
    out = combine(s, v, ReviewItem(signal_id=s.sid, upheld=True, confidence=0.9, reason_vi="Không bác được."))
    assert out.is_attack and out.verdict == "needs_validation" and "đổi máy" in out.open_question_vi


# ------------------------------------------------------------------ R-BRUTE: dò phân tán chậm vào một tài khoản
def test_slow_distributed_guessing_on_one_account_over_hours_is_caught():
    ips = [f"203.0.113.{10 + i}" for i in range(10)]
    rows = [_login(T0 + timedelta(minutes=10 * i), "victim", ips[i % len(ips)], ok=False) for i in range(12)]
    sigs = [s for s in rule_brute(_ids(rows)) if s.entity_type == "user"]
    assert len(sigs) == 1 and sigs[0].features["slow"] is True and sigs[0].features["distinct_ips"] >= 5


def test_user_mistyping_from_two_networks_is_not_slow_distributed_guessing():
    rows = [_login(T0 + timedelta(minutes=30 * i), "u5", ("14.1.1.5", "113.1.1.5")[i % 2], ok=False) for i in range(6)]
    assert [s for s in rule_brute(_ids(rows)) if s.entity_type == "user"] == []


# ------------------------------------------------------------------ R-TICKET: vé dịch vụ không có TGT do DC cấp, rồi đăng nhập đặc quyền
def test_service_ticket_without_issued_tgt_then_privileged_logon_is_forged():
    rows = [ad.tgs(T0, "administrator", "SRV-WEB01$", "WS-01"),
            ad.logon(T0 + timedelta(seconds=1), "administrator", "SRV-WEB01", 3, "WS-01", logon_id="0x1"),
            ad.special_privileges(T0 + timedelta(seconds=1), "administrator", "SRV-WEB01", "0x1")]
    sigs = rule_ticket(_ids(rows))
    assert [s.entity for s in sigs] == ["administrator"] and sigs[0].features["no_tgt_issued"] is True


def test_normal_admin_with_issued_tgt_is_not_flagged():
    rows = [ad.tgt(T0 - timedelta(minutes=30), "administrator", "WS-01"), ad.tgs(T0, "administrator", "SRV-WEB01$", "WS-01"),
            ad.logon(T0 + timedelta(seconds=1), "administrator", "SRV-WEB01", 3, "WS-01", logon_id="0x2"),
            ad.special_privileges(T0 + timedelta(seconds=1), "administrator", "SRV-WEB01", "0x2")]
    assert rule_ticket(_ids(rows)) == []
