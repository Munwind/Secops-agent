"""ví mẫu: hệ thống ví điện tử mục tiêu (US-1.1, 1.2). Dữ liệu giả, mỗi workspace một bản riêng.

Mọi request dưới /momo/{ws}/ được middleware ghi thành một dòng LogEvent trong DB.
"""
from __future__ import annotations

import hashlib
import hmac
import time
from datetime import datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Beneficiary, Merchant, Notification, Order, WalletTxn, WalletUser, Workspace
from ..security import sign_token, verify_password, verify_token

router = APIRouter(prefix="/momo/{ws}", tags=["ví mẫu"])

IPN_FIELDS = ("accessKey", "amount", "extraData", "message", "orderId", "orderInfo", "orderType", "partnerCode",
              "payType", "requestId", "responseTime", "resultCode", "transId")


CREATE_FIELDS = ("accessKey", "amount", "extraData", "ipnUrl", "orderId", "orderInfo", "partnerCode", "redirectUrl", "requestId", "requestType")


def create_signature(data: dict, access_key: str, secret_key: str) -> str:
    """Chữ ký yêu cầu tạo thanh toán, đúng thứ tự trường trong mã mẫu chính thức github.com/momo-wallet/payment."""
    d = {**data, "accessKey": access_key}
    raw = "&".join(f"{k}={d.get(k, '')}" for k in CREATE_FIELDS)
    return hmac.new(secret_key.encode(), raw.encode(), hashlib.sha256).hexdigest()


def ipn_signature(data: dict, access_key: str, secret_key: str) -> str:
    """Chữ ký IPN theo cách ký của MoMo: HMAC-SHA256(rawSignature, secretKey), hex."""
    d = {**data, "accessKey": access_key}
    raw = "&".join(f"{k}={d.get(k, '')}" for k in IPN_FIELDS)
    return hmac.new(secret_key.encode(), raw.encode(), hashlib.sha256).hexdigest()


def _tag(request: Request, **kw) -> None:
    for k, v in kw.items():
        setattr(request.state, k, v)


def _ws(db: Session, ws: str) -> Workspace:
    w = db.get(Workspace, ws)
    if not w:
        raise HTTPException(404, "Không có workspace")
    return w


def wallet_user(ws: str, request: Request, db: Session = Depends(get_db), authorization: str = Header(default="")) -> WalletUser:
    tok = verify_token(authorization.removeprefix("Bearer ").strip())
    if not tok or tok.get("t") != "wallet" or tok.get("ws") != ws:
        _tag(request, result="fail")
        raise HTTPException(401, "Phiên không hợp lệ")
    u = db.get(WalletUser, tok["uid"])
    if not u or u.workspace_id != ws or u.token_version != tok.get("v"):
        _tag(request, result="fail")
        raise HTTPException(401, "Phiên đã bị vô hiệu, vui lòng đăng nhập lại")
    _tag(request, user=u.username)
    request.state.wallet_tok = tok
    if u.locked:
        _tag(request, result="fail")
        raise HTTPException(423, "Tài khoản đang tạm khóa vì lý do an toàn")
    return u


def _notes(db: Session, ws: str, username: str) -> list[dict]:
    rows = db.scalars(select(Notification).where(Notification.workspace_id == ws, Notification.target_type == "wallet_user",
                                                 Notification.target == username).order_by(Notification.id.desc()).limit(10))
    return [{"id": n.id, "message": n.message, "created_at": n.created_at.isoformat() + "Z"} for n in rows]


class LoginIn(BaseModel):
    username: str
    password: str
    device: str = ""


_ip_block: dict[tuple[str, str], float] = {}
_otp_fail: dict[tuple[str, int], int] = {}


def _policy(db: Session, ws: str, kind: str):
    from ..models import PreventionPolicy

    return db.scalar(select(PreventionPolicy).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == kind,
                                                    PreventionPolicy.enabled.is_(True)).limit(1))


@router.post("/api/login")
def login(ws: str, body: LoginIn, request: Request, db: Session = Depends(get_db)):
    _ws(db, ws)
    throttle = _policy(db, ws, "login_throttle")
    key = (ws, request.state.ip)
    if throttle and _ip_block.get(key, 0) > time.time():
        _tag(request, user=body.username, event_type="login", result="fail", extra={"reason": "login_throttled"})
        raise HTTPException(429, "Đăng nhập từ địa chỉ này tạm bị khóa do sai quá nhiều lần. Vui lòng thử lại sau.")
    from .middleware import _virtual_patch_hit

    cve = _virtual_patch_hit(ws, body.username[:2000])
    if cve:
        _tag(request, user=body.username[:120], event_type="login", result="fail", extra={"reason": "virtual_patch", "cve": cve})
        raise HTTPException(403, "Yêu cầu bị chặn bởi lớp bảo vệ")
    device = body.device or request.headers.get("x-device", "") or request.headers.get("user-agent", "")[:120]
    ip = request.state.ip
    _tag(request, user=body.username, event_type="login", device=device)
    u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username == body.username))
    if not u or not verify_password(body.password, u.password_hash):
        _tag(request, result="fail", extra={"reason": "bad_credentials"})
        if throttle:
            from ..security import rate_limiter

            pr = throttle.params or {}
            if not rate_limiter.hit(f"lf:{ws}:{request.state.ip}", int(pr.get("max_fails", 10)), float(pr.get("window_s", 300))):
                now_t = time.time()
                if len(_ip_block) > 20_000:
                    for k in [k for k, v in _ip_block.items() if v <= now_t][:10_000]:
                        del _ip_block[k]
                _ip_block[key] = now_t + float(pr.get("block_s", 900))
        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")
    extra = {"new_device": bool(u.usual_device) and device != u.usual_device, "new_ip": bool(u.usual_ip) and ip != u.usual_ip}
    if u.locked:
        _tag(request, result="fail", extra={**extra, "reason": "locked"})
        raise HTTPException(423, {"message": "Tài khoản đang tạm khóa vì lý do an toàn", "notifications": _notes(db, ws, u.username)})
    import secrets as _s

    sid = _s.token_hex(8)  # mã phiên, ghi vào log để truy được một phiên dùng từ đâu
    extra["sid"] = sid
    _tag(request, result="success", extra=extra)
    token = sign_token({"t": "wallet", "ws": ws, "uid": u.id, "v": u.token_version, "nd": bool(extra["new_device"]), "sid": sid},
                       ttl_seconds=3600)
    return {"token": token, "display_name": u.display_name, "notifications": _notes(db, ws, u.username)}


@router.get("/api/me")
def me(ws: str, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    _tag(request, event_type="balance", result="success")
    return {"username": u.username, "display_name": u.display_name, "phone": u.phone[:3] + "****" + u.phone[-3:],
            "balance": u.balance, "notifications": _notes(db, ws, u.username)}


class BenIn(BaseModel):
    account_no: str
    name: str


@router.post("/api/beneficiaries")
def add_beneficiary(ws: str, body: BenIn, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    _tag(request, event_type="beneficiary_add")
    db.add(Beneficiary(workspace_id=ws, wallet_user_id=u.id, account_no=body.account_no[:40], name=body.name[:120]))
    db.commit()
    _tag(request, result="success", extra={"account_no": body.account_no[:40]})
    return {"ok": True}


class TransferIn(BaseModel):
    to_account: str
    amount: int
    otp: str = ""


# ---- Quy tắc nghiệp vụ ví (xem ba/business-rules.md). Ngưỡng cấu hình bằng biến môi trường.
def _env_int(k: str, d: int) -> int:
    import os

    try:
        return int(os.getenv(k, str(d)))
    except ValueError:
        return d


MIN_TRANSFER = _env_int("WALLET_MIN_TRANSFER", 1_000)
DAILY_LIMIT = _env_int("WALLET_DAILY_TRANSFER_LIMIT", 100_000_000)  # momo.vn/hoi-dap (đọc 23/11/2026): chuyển ví-ví tối đa 100 triệu/ngày
MONTHLY_LIMIT = _env_int("WALLET_MONTHLY_LIMIT", 0)  # 0 = tắt. Hạn mức tháng theo văn bản NHNN: chưa xác minh văn bản còn hiệu lực
STEPUP_PER_TXN = _env_int("WALLET_STEPUP_PER_TXN", 10_000_000)     # ngưỡng do đội đặt cho bản demo: > 10 triệu/lần cần xác thực bổ sung
STEPUP_PER_DAY = _env_int("WALLET_STEPUP_PER_DAY", 20_000_000)     # ngưỡng do đội đặt cho bản demo: tổng > 20 triệu/ngày
_otps: dict[tuple[str, int], tuple[str, float]] = {}


def _sum_since(db: Session, ws: str, uid: int, since: datetime) -> int:
    from sqlalchemy import func

    return int(db.scalar(select(func.coalesce(func.sum(WalletTxn.amount), 0)).where(
        WalletTxn.workspace_id == ws, WalletTxn.wallet_user_id == uid, WalletTxn.created_at >= since)) or 0)


@router.post("/api/transfer")
def transfer(ws: str, body: TransferIn, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    from datetime import timedelta
    import secrets as _sec

    now = datetime.utcnow()
    day = _sum_since(db, ws, u.id, now.replace(hour=0, minute=0, second=0, microsecond=0))
    month = _sum_since(db, ws, u.id, now - timedelta(days=30))
    new_device = bool(getattr(request.state, "wallet_tok", {}).get("nd"))
    need_stepup = body.amount > STEPUP_PER_TXN or day + body.amount > STEPUP_PER_DAY or new_device
    extra = {"amount": body.amount, "balance_before": u.balance, "to": body.to_account[:40], "day_total_before": day,
             "step_up_required": need_stepup}
    _tag(request, event_type="transfer", extra=extra)
    if body.amount < MIN_TRANSFER or body.amount > u.balance:
        _tag(request, result="fail", extra={**extra, "reason": "invalid_amount_or_balance"})
        raise HTTPException(400, "Số dư không đủ hoặc số tiền không hợp lệ")
    if day + body.amount > DAILY_LIMIT:
        _tag(request, result="fail", extra={**extra, "reason": "daily_limit"})
        raise HTTPException(400, f"Vượt hạn mức chuyển tiền {DAILY_LIMIT:,} đ/ngày của ví".replace(",", "."))
    if MONTHLY_LIMIT and month + body.amount > MONTHLY_LIMIT:
        _tag(request, result="fail", extra={**extra, "reason": "monthly_limit"})
        raise HTTPException(400, f"Vượt hạn mức giao dịch {MONTHLY_LIMIT:,} đ/tháng của ví".replace(",", "."))
    from ..models import PreventionPolicy

    if db.scalar(select(PreventionPolicy.id).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == "recipient_block",
                                                   PreventionPolicy.target == body.to_account[:40], PreventionPolicy.enabled.is_(True)).limit(1)):
        _tag(request, result="fail", extra={**extra, "reason": "recipient_blocked"})
        raise HTTPException(403, "Tài khoản nhận đang bị tạm chặn do có dấu hiệu lừa đảo. Bạn không nên chuyển tiền; liên hệ tổng đài nếu cần hỗ trợ.")
    cool = _policy(db, ws, "beneficiary_cooldown")
    if cool:
        pr = cool.params or {}
        win = now - timedelta(minutes=int(pr.get("minutes", 30)))
        acct = body.to_account[:40]
        old_ben = db.scalar(select(Beneficiary.id).where(
            Beneficiary.workspace_id == ws, Beneficiary.wallet_user_id == u.id, Beneficiary.account_no == acct,
            Beneficiary.created_at < win).limit(1))
        sent = db.scalar(select(func.coalesce(func.sum(WalletTxn.amount), 0)).where(
            WalletTxn.workspace_id == ws, WalletTxn.wallet_user_id == u.id, WalletTxn.to_account == acct, WalletTxn.created_at >= win)) or 0
        # người nhận mới = chưa lưu, hoặc vừa lưu trong cửa sổ; tính tổng cả các lần chia nhỏ
        if not old_ben and sent + body.amount > int(pr.get("max_amount", 2_000_000)):
            _tag(request, result="fail", extra={**extra, "reason": "beneficiary_cooldown"})
            raise HTTPException(403, "Người thụ hưởng vừa được thêm: tạm hạn chế chuyển số tiền lớn, vui lòng thử lại sau.")
    if need_stepup:
        key = (ws, u.id)
        code, exp = _otps.get(key, ("", 0.0))
        if not body.otp:
            code = f"{_sec.randbelow(1_000_000):06d}"
            _otps[key] = (code, time.time() + 300)
            _tag(request, result="fail", extra={**extra, "reason": "step_up_otp_sent"})
            # Không có SMS thật: trả OTP trong phản hồi để demo (ví thật gửi qua SMS / Smart OTP / sinh trắc học)
            raise HTTPException(428, {"step_up": "otp", "message": "Cần xác thực OTP cho giao dịch này", "demo_otp": code})
        if not code or exp < time.time() or not hmac.compare_digest(code, body.otp):
            fails = _otp_fail.get(key, 0) + 1
            _otp_fail[key] = fails
            if fails >= 5:  # nhập sai 5 lần: hủy mã, phải xin mã mới
                _otps.pop(key, None)
                _otp_fail.pop(key, None)
            _tag(request, result="fail", extra={**extra, "reason": "otp_invalid", "otp_fails": fails})
            raise HTTPException(401, "Mã OTP không đúng hoặc đã hết hạn")
        _otps.pop(key, None)
        _otp_fail.pop(key, None)
        extra["otp_verified"] = True
    u.balance -= body.amount
    db.add(WalletTxn(workspace_id=ws, wallet_user_id=u.id, to_account=body.to_account[:40], amount=body.amount))
    db.commit()
    _tag(request, result="success", extra=extra)
    return {"ok": True, "balance": u.balance}


@router.get("/api/payments/{order_code}")
def get_order(ws: str, order_code: str, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    _tag(request, event_type="order_view")
    o = db.scalar(select(Order).where(Order.workspace_id == ws, Order.order_code == order_code))
    if not o:
        _tag(request, result="fail")
        raise HTTPException(404, "Không có giao dịch")
    if o.wallet_user_id != u.id:
        _tag(request, result="fail")
        raise HTTPException(403, "Không có quyền xem giao dịch này")
    _tag(request, result="success")
    return {"order_code": o.order_code, "amount": o.amount, "status": o.status}


@router.get("/api/notifications")
def notifications(ws: str, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    _tag(request, event_type="other", result="success")
    return _notes(db, ws, u.username)


class CreateIn(BaseModel):
    partnerCode: str
    requestId: str
    amount: int
    orderId: str
    orderInfo: str = ""
    redirectUrl: str = ""
    ipnUrl: str = ""
    requestType: str = "captureWallet"
    extraData: str = ""
    lang: str = "vi"
    signature: str
    walletUser: str = ""  # chỉ dùng trong ví mẫu: người sẽ thanh toán (thay cho bước quét QR / mở payUrl)


@router.post("/v2/gateway/api/create")
def create_payment(ws: str, body: CreateIn, request: Request, db: Session = Depends(get_db)):
    """Merchant tạo yêu cầu thanh toán (mô phỏng cổng thanh toán; định dạng theo mã mẫu chính thức của MoMo)."""
    _tag(request, event_type="other", extra={"merchant": body.partnerCode[:40], "order": body.orderId[:40], "requestType": body.requestType})
    m = db.scalar(select(Merchant).where(Merchant.workspace_id == ws, Merchant.code == body.partnerCode))
    if not m or not hmac.compare_digest(create_signature(body.model_dump(), m.access_key, m.secret_key), body.signature):
        _tag(request, result="fail")
        raise HTTPException(400, "Sai partnerCode hoặc chữ ký")
    if body.requestType not in ("captureWallet", "payWithMethod"):
        _tag(request, result="fail")
        raise HTTPException(400, "requestType không hỗ trợ")
    if body.amount < MIN_TRANSFER:
        _tag(request, result="fail")
        raise HTTPException(400, "Số tiền không hợp lệ")
    if db.scalar(select(Order.id).where(Order.workspace_id == ws, Order.order_code == body.orderId)):
        _tag(request, result="fail")
        raise HTTPException(409, "orderId đã tồn tại")
    u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username == body.walletUser)) if body.walletUser else None
    db.add(Order(workspace_id=ws, order_code=body.orderId[:40], merchant_id=m.id, wallet_user_id=u.id if u else 0, amount=body.amount))
    db.commit()
    _tag(request, result="success")
    return {"partnerCode": m.code, "orderId": body.orderId, "requestId": body.requestId, "amount": body.amount,
            "responseTime": int(time.time() * 1000), "resultCode": 0, "message": "Thành công.",
            "payUrl": f"/momo/{ws}/pay/{body.orderId}"}


@router.post("/merchant/ipn", status_code=204)
async def ipn(ws: str, request: Request, db: Session = Depends(get_db)):
    """Endpoint nhận IPN của shop merchant: kiểm chữ ký HMAC-SHA256, số tiền, replay."""
    _tag(request, event_type="ipn")
    try:
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError("not object")
    except Exception:
        _tag(request, result="fail", extra={"reason": "bad_json"})
        raise HTTPException(400, "IPN sai định dạng")
    m = db.scalar(select(Merchant).where(Merchant.workspace_id == ws, Merchant.code == str(data.get("partnerCode", ""))))
    extra = {"merchant": str(data.get("partnerCode", ""))[:40], "order": str(data.get("orderId", ""))[:40],
             "request_id": str(data.get("requestId", ""))[:64]}
    if not m:
        _tag(request, result="fail", extra={**extra, "reason": "unknown_merchant", "sig_valid": False})
        raise HTTPException(400, "Merchant không tồn tại")
    sig_ok = hmac.compare_digest(ipn_signature(data, m.access_key, m.secret_key), str(data.get("signature", "")))
    extra["sig_valid"] = sig_ok
    o = db.scalar(select(Order).where(Order.workspace_id == ws, Order.order_code == extra["order"], Order.merchant_id == m.id))
    if not sig_ok:
        _tag(request, result="fail", extra={**extra, "reason": "bad_signature"})
        raise HTTPException(400, "Sai chữ ký")
    if not o:
        _tag(request, result="fail", extra={**extra, "reason": "unknown_order"})
        raise HTTPException(400, "Không có giao dịch")
    amount_ok = str(o.amount) == str(data.get("amount"))
    extra["amount_match"] = amount_ok
    if not amount_ok:
        _tag(request, result="fail", extra={**extra, "reason": "amount_mismatch"})
        raise HTTPException(400, "Sai số tiền")
    # replay / gửi lại
    try:
        rt = int(data.get("responseTime") or 0)
    except (TypeError, ValueError):
        _tag(request, result="fail", extra={**extra, "reason": "bad_json"})
        raise HTTPException(400, "IPN sai định dạng")
    if o.status != "pending":
        dup = o.last_request_id == extra["request_id"]
        extra["duplicate"] = True
        if dup:
            _tag(request, result="success", extra={**extra, "reason": "retry_idempotent"})
            return None
        _tag(request, result="fail", extra={**extra, "reason": "replay"})
        raise HTTPException(409, "IPN đã xử lý (replay)")
    if rt and abs(time.time() * 1000 - rt) > 15 * 60 * 1000:
        _tag(request, result="fail", extra={**extra, "reason": "stale"})
        raise HTTPException(400, "IPN quá hạn")
    o.status = "paid" if str(data.get("resultCode")) == "0" else "failed"
    o.last_request_id = extra["request_id"]
    db.commit()
    _tag(request, result="success", extra=extra)
    return None


@router.get("/admin/overview")
def admin_overview(ws: str, request: Request, u: WalletUser = Depends(wallet_user), db: Session = Depends(get_db)):
    _tag(request, event_type="admin")
    if not u.is_admin:
        _tag(request, result="fail")
        raise HTTPException(403, "Chỉ quản trị viên")
    from ..models import BlockedIp

    _tag(request, result="success")
    return {
        "blocked_ips": [b.ip for b in db.scalars(select(BlockedIp).where(BlockedIp.workspace_id == ws))],
        "locked_users": [x.username for x in db.scalars(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.locked.is_(True)))],
        "now": datetime.utcnow().isoformat(),
    }


from .lab import router as _lab_router  # noqa: E402  cổng vào AD mẫu và EDR mẫu: /momo/{ws}/lab/...

router.include_router(_lab_router)
