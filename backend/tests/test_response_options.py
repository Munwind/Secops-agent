"""So sánh phương án ứng phó: điểm theo tiêu chí bằng công thức, ước lượng ảnh hưởng khách hàng từ log, không thực thi gì."""
from datetime import timedelta

from sqlalchemy import func, select

from app.db import session_scope
from app.models import ActionProposal, AuditEntry, BlockedIp, LogRow, PreventionPolicy, WalletUser, utcnow
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident

ATTACKER = "203.0.113.45"


def _counts(ws):
    with session_scope() as db:
        return tuple(db.scalar(select(func.count()).select_from(t).where(t.workspace_id == ws))
                     for t in (ActionProposal, PreventionPolicy, BlockedIp, AuditEntry)) + (
            db.scalar(select(func.count()).select_from(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.locked.is_(True))),)


def test_brute_force_options_block_ip_impact_reflects_other_accounts(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "brute_force")
    inc = _wait_incident(client, h, "brute_force")
    before = _counts(ws)
    r = client.get(f"/api/incidents/{inc['id']}/options", headers=h)
    assert r.status_code == 200, r.text
    d = r.json()
    opts = {o["key"]: o for o in d["options"]}
    assert {"block_ip", "monitor", "lock_account"} <= set(opts)
    blk = opts["block_ip"]
    assert ATTACKER in blk["targets"] and blk["in_playbook"] and blk["executable"]
    assert set(blk["scores"]) == {"containment", "customer_impact", "operational_cost", "reversibility"}
    assert all(0 <= v <= 100 for o in d["options"] for v in o["scores"].values())
    assert all(o["reasons"][k] for o in d["options"] for k in o["scores"])
    # điểm tổng đúng công thức công khai
    w = d["weights"]
    assert all(abs(o["overall"] - sum(w[k] * v for k, v in o["scores"].items())) < 0.06 for o in d["options"])
    assert blk["metrics"]["legit_accounts"] == 0 and blk["scores"]["customer_impact"] == 100
    # khóa hàng loạt tài khoản nạn nhân của dò mật khẩu: playbook không dùng, ảnh hưởng khách lớn
    assert not opts["lock_account"]["in_playbook"] and opts["lock_account"]["scores"]["customer_impact"] < 50
    assert d["recommended"] in opts and sum(o["recommended"] for o in d["options"]) == 1
    assert opts[d["recommended"]]["in_playbook"] and d["recommended"] != "lock_account"
    assert d["auto_execute"] is False and "trưởng nhóm" in d["decision_vi"] and d["formula_vi"]

    # 5 khách thật khác (không phải nạn nhân bị dò) đăng nhập thành công từ cùng IP (ví dụ NAT): điểm ảnh hưởng khách hàng của chặn IP giảm
    now = utcnow()
    with session_scope() as db:
        for k in range(5):
            db.add(LogRow(workspace_id=ws, ts=now - timedelta(minutes=5 + k), user=f"user{460 + k:04d}", ip=ATTACKER,
                          device="iPhone 13 / iOS 17.5", method="POST", endpoint="/api/login", status=200, result="success",
                          event_type="login", processed=True))
    d2 = client.get(f"/api/incidents/{inc['id']}/options", headers=h).json()
    blk2 = next(o for o in d2["options"] if o["key"] == "block_ip")
    assert blk2["metrics"]["legit_accounts"] == 5 and blk2["scores"]["customer_impact"] == 50
    assert "5 tài khoản" in blk2["reasons"]["customer_impact"] and blk2["overall"] < blk["overall"]
    # gọi API không tạo đề xuất, không bật chính sách, không chặn IP, không khóa tài khoản, không ghi kiểm toán
    assert _counts(ws) == before


def test_options_for_account_takeover_include_lock_and_manual_step_up(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "account_takeover")
    inc = _wait_incident(client, h, "account_takeover", timeout=30)
    before = _counts(ws)
    d = client.get(f"/api/incidents/{inc['id']}/options", headers=h).json()
    opts = {o["key"]: o for o in d["options"]}
    assert opts["lock_account"]["in_playbook"] and opts["lock_account"]["source"] == "playbook" and opts["lock_account"]["proposals"]
    assert opts["step_up_otp"]["manual"] and not opts["step_up_otp"]["executable"]
    assert d["recommended"] != "step_up_otp" and d["recommended"] in opts
    assert _counts(ws) == before
