"""Rule cho AD mẫu: R-KERBEROAST, R-DCSYNC, R-TICKET; playbook; không tự loại DCSync; rule web không thấy event AD."""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from app.agents import log_anomaly
from app.agents.detect import rule_dcsync, rule_kerberoast, rule_rate, rule_ticket, run_rules
from app.agents.log_anomaly import apply_playbook, combine, playbook_decision, rule_only_verdict
from app.schemas import ReviewItem, TriageVerdict
from app.target import ad

T0 = datetime(2026, 11, 26, 2, 0, 0)


def _ids(rows: list[dict]) -> list[dict]:
    return [{**r, "id": i + 1} for i, r in enumerate(sorted(rows, key=lambda r: r["ts"]))]


def _noise(minutes: int = 20, seed: int = 1) -> list[dict]:
    rnd = random.Random(seed)
    out = []
    for k in range(minutes * 6):  # một lượt nền mỗi 10 giây
        out += ad.background(rnd, T0 + timedelta(seconds=10 * k))
    return out


def test_background_ad_traffic_raises_no_signal():
    # 1 giờ traffic nền: đăng nhập, vé AES, vé RC4 lẻ tới ứng dụng cũ, sao chép giữa hai DC, quản trị viên làm việc
    assert run_rules(_ids(_noise(60))) == []


def test_kerberoast_rc4_burst_detected_with_public_logon_context():
    rows = _noise(15)
    t = T0 + timedelta(minutes=10)
    rows.append(ad.logon(t, "an.nguyen", "WS-07", 10, "", ip="203.0.113.66", logon_id="0xabc"))
    for i, s in enumerate(ad.SERVICES):
        rows.append(ad.tgs(t + timedelta(seconds=30 + i), "an.nguyen", s, "WS-07", enc=ad.RC4))
    sigs = [s for s in run_rules(_ids(rows)) if s.rule == "R-KERBEROAST"]
    assert len(sigs) == 1
    s = sigs[0]
    assert s.entity == "an.nguyen" and s.features["rc4_services"] == 6 and s.features["remote_logon_public_ips"] == ["203.0.113.66"]
    assert s.entities["ips"] == ["203.0.113.66"] and s.entities["hosts"] == ["WS-07"] and "svc_sql" in s.entities["services"]
    d = playbook_decision(s)
    assert d and d[0] is True and "Kerberoasting" in d[1]


def test_kerberoast_admin_aes_maintenance_is_gray_and_computer_accounts_ignored():
    rows = []
    t = T0
    # quản trị viên bảo trì: 8 tài khoản dịch vụ, có phiên đặc quyền; chỉ ứng dụng cũ svc_legacy cấp vé RC4
    rows += ad.admin_session(random.Random(2), t, "adm.tuan", "SRV-APP01",
                             services=list(ad.SERVICES) + ["svc_extra1", "svc_extra2"])
    # vé tới tài khoản máy (kết thúc bằng $) không bị tính: khóa ngẫu nhiên dài, không bẻ được
    for i in range(12):
        rows.append(ad.tgs(t + timedelta(seconds=i), "chau.le", f"SRV-X{i:02d}$", "WS-01", enc=ad.RC4))
    sigs = rule_kerberoast(_ids(rows))
    assert [s.entity for s in sigs] == ["adm.tuan"]
    assert sigs[0].features["privileged_logon"] and sigs[0].features["rc4_services"] == 1
    assert playbook_decision(sigs[0]) is None  # vùng xám: tác tử xét, có câu hỏi lịch bảo trì


def test_kerberoast_slow_requests_from_user_account_detected():
    # người dùng thường xin vé RC4 rải 4 phút một lần: lọt cửa sổ 10 phút nhưng bị cửa sổ chậm 1 giờ bắt
    rows = [ad.tgs(T0 + timedelta(minutes=4 * i), "binh.tran", s, "WS-03", enc=ad.RC4) for i, s in enumerate(list(ad.SERVICES)[:4])]
    sigs = rule_kerberoast(_ids(rows))
    assert [s.entity for s in sigs] == ["binh.tran"] and sigs[0].features["rc4_services"] == 4


def test_service_account_calling_legacy_rc4_services_not_flagged_as_slow_kerberoast():
    # tài khoản dịch vụ (cũng là đích của vé khác) gọi vài dịch vụ cũ chỉ hỗ trợ RC4: không tính là Kerberoasting chậm
    svc = list(ad.SERVICES)[0]
    rows = [ad.tgs(T0, "binh.tran", svc, "WS-03")]
    rows += [ad.tgs(T0 + timedelta(minutes=4 * i), svc, s, "SRV-APP01", enc=ad.RC4) for i, s in enumerate(list(ad.SERVICES)[1:4], start=1)]
    assert [s for s in rule_kerberoast(_ids(rows)) if s.entity == svc.lower()] == []


def test_dcsync_from_workstation_detected_dc_replication_ignored():
    rnd = random.Random(3)
    rows = _noise(10)
    rows += ad.dc_replication(rnd, T0 + timedelta(minutes=5), "DC02$", "DC02", "DC01", rounds=3)  # DC với DC: hợp lệ
    rows += ad.dc_replication(rnd, T0 + timedelta(minutes=8), "svc_backup", "WS-05", "DC01", rounds=2)
    sigs = [s for s in run_rules(_ids(rows)) if s.rule == "R-DCSYNC"]
    assert [s.entity for s in sigs] == ["svc_backup"]
    f = sigs[0].features
    assert f["source_hosts"] == ["WS-05"] and f["get_changes_all"] and f["prior_bursts_24h"] == 0
    assert sigs[0].entities["hosts"] == ["WS-05"] and sigs[0].entities["ad_accounts"] == ["svc_backup"]
    assert playbook_decision(sigs[0])[0] is True


def test_dcsync_periodic_sync_account_is_gray_never_dismissed(monkeypatch):
    rnd = random.Random(4)
    rows = _noise(5)
    for k in range(4):  # đồng bộ danh tính hợp lệ mỗi 30 phút từ cùng máy
        rows += ad.dc_replication(rnd, T0 + timedelta(minutes=30 * k), "svc_aadsync", "SRV-SYNC01", "DC01")
    sigs = rule_dcsync(_ids(rows))
    assert len(sigs) == 4 and sigs[0].features["prior_bursts_24h"] == 0 and sigs[-1].features["prior_bursts_24h"] == 3
    last = sigs[-1]
    assert playbook_decision(last) is None
    # kể cả khi được phép loại (cách cũ) và hai tác tử cùng chắc là bình thường, DCSync vẫn không bị loại
    monkeypatch.setattr(log_anomaly, "AGENT_MAY_DISMISS", True)
    v = TriageVerdict(signal_id=last.sid, is_attack=False, confidence=0.95, explanation_vi="Tài khoản đồng bộ định kỳ.")
    r = ReviewItem(signal_id=last.sid, upheld=True, confidence=0.95, reason_vi="Không có dữ kiện mâu thuẫn.")
    out = combine(last, v, r)
    assert out.is_attack and out.verdict == "needs_validation" and "danh sách được cấp quyền" in out.open_question_vi


def test_forged_ticket_lifetime_detected_normal_tickets_not():
    rows = _noise(10)
    t = T0 + timedelta(minutes=6)
    rows.append(ad.tgs(t, "adm.quantri", "SRV-FILE01$", "WS-07", tgt_lifetime_h=87600, tgt_age_h=0.1, tgt_enc=ad.RC4))
    rows.append(ad.logon(t + timedelta(seconds=1), "adm.quantri", "SRV-FILE01", 3, "WS-07", logon_id="0x1"))
    rows.append(ad.special_privileges(t + timedelta(seconds=1), "adm.quantri", "SRV-FILE01", "0x1"))
    sigs = [s for s in run_rules(_ids(rows)) if s.rule == "R-TICKET"]
    assert len(sigs) == 1
    f = sigs[0].features
    assert f["max_tgt_lifetime_h"] == 87600 and f["tgt_rc4"] and f["target_hosts"] == ["SRV-FILE01"] and f["privileged_logon_on_target"]
    assert set(sigs[0].entities["hosts"]) == {"WS-07", "SRV-FILE01"}
    assert playbook_decision(sigs[0])[0] is True


def test_ticket_policy_change_is_gray():
    rows = [ad.tgs(T0 + timedelta(seconds=i), "lan.bui", "svc_web", "WS-08", tgt_lifetime_h=12) for i in range(3)]
    sigs = rule_ticket(_ids(rows))
    assert len(sigs) == 1 and playbook_decision(sigs[0]) is None
    assert apply_playbook(sigs[0], rule_only_verdict(sigs[0])).is_attack  # vùng xám vẫn giữ cảnh báo


def test_web_rules_do_not_see_ad_events():
    # 300 event AD từ cùng một máy trong 1 phút không phải "lạm dụng tần suất API"
    rows = [ad.tgs(T0 + timedelta(milliseconds=150 * i), "chau.le", "SRV-FILE01$", "WS-01") for i in range(300)]
    ev = _ids(rows)
    assert rule_rate(ev)  # gọi thẳng rule web thì có (nên phải tách)
    assert run_rules(ev) == []
