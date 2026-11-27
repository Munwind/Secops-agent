"""Thực thi hành động SAU KHI trưởng nhóm ATTT duyệt (US-7.1, 7.2). Agent không gọi module này."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ActionProposal, BlockedIp, Merchant, Notification, WalletUser

USER_WARNING = ("Cảnh báo bảo mật: Chúng tôi phát hiện đăng nhập bất thường vào tài khoản của bạn từ một thiết bị lạ. "
                "Để bảo vệ bạn, tài khoản có thể đã được tạm khóa. Vui lòng đổi mật khẩu, không chia sẻ mã OTP cho bất kỳ ai "
                "và liên hệ tổng đài nếu bạn không thực hiện các giao dịch gần đây.")
MERCHANT_WARNING = ("Thông báo bảo mật: Cửa hàng của bạn vừa nhận các thông báo thanh toán (IPN) giả mạo. "
                    "Vui lòng KHÔNG giao hàng cho các đơn chưa được xác nhận trên trang quản lý merchant và kiểm tra lại khóa bí mật.")


POLICY_DEFAULTS = {
    "login_throttle": {"max_fails": 10, "window_s": 300, "block_s": 900},
    "beneficiary_cooldown": {"minutes": 30, "max_amount": 2_000_000},
    "virtual_patch": {},
    "recipient_block": {},
}


def execute(db: Session, p: ActionProposal) -> str:
    ws = p.workspace_id
    from .schemas import POLICY_KIND

    if p.action in POLICY_KIND:
        from .models import PreventionPolicy

        kind = POLICY_KIND[p.action]
        pol = db.scalar(select(PreventionPolicy).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == kind,
                                                       PreventionPolicy.target == p.target))
        if pol is None:
            db.add(PreventionPolicy(workspace_id=ws, kind=kind, target=p.target, params=POLICY_DEFAULTS.get(kind, {}),
                                    approved_by=p.decided_by or ""))
        else:
            pol.enabled = True
        return {"virtual_patch": f"Đã bật vá ảo cho {p.target}", "login_throttle": "Đã bật siết đăng nhập theo IP",
                "beneficiary_cooldown": "Đã bật thời gian chờ với người thụ hưởng mới",
                "recipient_block": f"Đã tạm chặn nhận tiền vào tài khoản {p.target}"}[kind]
    if p.action == "block_ip":
        if not db.scalar(select(BlockedIp.id).where(BlockedIp.workspace_id == ws, BlockedIp.ip == p.target)):
            db.add(BlockedIp(workspace_id=ws, ip=p.target, reason=p.reason))
        return f"Đã chặn IP {p.target}"
    if p.action in ("lock_account", "revoke_sessions", "notify_user"):
        u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username == p.target))
        if not u:
            raise ValueError(f"Không tìm thấy tài khoản {p.target} trong ví mẫu")
        if p.action == "lock_account":
            u.locked = True
            u.token_version += 1
            return f"Đã khóa tạm tài khoản {p.target} và vô hiệu mọi phiên"
        if p.action == "revoke_sessions":
            u.token_version += 1
            return f"Đã vô hiệu mọi phiên đăng nhập của {p.target}"
        db.add(Notification(workspace_id=ws, target_type="wallet_user", target=p.target, message=USER_WARNING))
        return f"Đã gửi cảnh báo tới người dùng {p.target}"
    if p.action == "notify_merchant":
        m = db.scalar(select(Merchant).where(Merchant.workspace_id == ws, Merchant.code == p.target))
        db.add(Notification(workspace_id=ws, target_type="merchant", target=p.target, message=MERCHANT_WARNING))
        return f"Đã báo merchant {m.name if m else p.target}"
    if p.action in INFRA_ACTIONS:
        return _execute_infra(db, p)
    raise ValueError("Hành động không hỗ trợ")


# ------------------------------------------------------------------ hạ tầng mẫu (AD mẫu, EDR mẫu)
# Chỉ đổi trạng thái của môi trường mô phỏng trong DB (bảng lab_state_changes) và ghi event tương ứng của DC/EDR mẫu.
# Không gọi tới bất kỳ AD, EDR hay máy thật nào; đối tượng phải có trong danh bạ của miền mẫu.
INFRA_ACTIONS = ("disable_ad_account", "reset_ad_password", "isolate_host", "reset_krbtgt")


def _execute_infra(db: Session, p: ActionProposal) -> str:
    from .models import LogRow, utcnow
    from .target import ad, endpoint, lab_state

    ws, actor, now = p.workspace_id, (p.decided_by or "Trưởng nhóm ATTT")[:80], utcnow()
    soc = "soc.vanhanh"  # tài khoản vận hành của đội SOC trong miền mẫu (ghi vào event 4724/4725)
    if p.action in ("disable_ad_account", "reset_ad_password"):
        acct = p.target.lower()
        if acct not in ad.all_accounts():
            raise ValueError(f"Không tìm thấy tài khoản {p.target} trong miền mẫu")
        if acct == "krbtgt" or acct.endswith("$"):
            raise ValueError("Không thao tác tài khoản hệ thống bằng hành động này")
        if p.action == "disable_ad_account":
            lab_state.record(db, ws, "account_disabled", acct, actor, p.reason)
            db.add(LogRow(workspace_id=ws, **ad.account_change(now, 4725, acct, soc)))
            return f"Đã vô hiệu tài khoản {acct} trên miền mẫu {ad.DOMAIN}; DC mẫu từ chối cấp vé cho tài khoản này"
        lab_state.record(db, ws, "password_reset", acct, actor, p.reason)
        db.add(LogRow(workspace_id=ws, **ad.account_change(now, 4724, acct, soc)))
        return f"Đã đặt lại mật khẩu tài khoản {acct} trên miền mẫu; mật khẩu cũ (kể cả mật khẩu bẻ được từ vé) không còn dùng được"
    if p.action == "isolate_host":
        host = p.target.upper()
        if host not in ad.all_hosts():
            raise ValueError(f"Không tìm thấy máy {p.target} trong miền mẫu")
        if host in ad.DCS:
            raise ValueError("Không cô lập DC bằng hành động tự động; cần quy trình xử lý DC riêng")
        lab_state.record(db, ws, "host_isolated", host, actor, p.reason)
        db.add(LogRow(workspace_id=ws, **endpoint.isolation(now, host, soc)))
        return f"Đã cô lập máy {host} bằng EDR mẫu; máy không nhận lệnh và không gửi được kết nối nào trừ kênh EDR"
    if p.action == "reset_krbtgt":
        lab_state.record(db, ws, "krbtgt_reset", ad.DOMAIN, actor, p.reason)
        db.add(LogRow(workspace_id=ws, **ad.account_change(now, 4724, "krbtgt", soc)))
        return f"Đã đổi khóa krbtgt của miền mẫu {ad.DOMAIN}; vé TGT tự tạo trước đó bị DC mẫu từ chối"
    raise ValueError("Hành động không hỗ trợ")
