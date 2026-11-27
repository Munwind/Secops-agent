"""Sinh traffic nền bình thường theo nhịp ngày/đêm (US-1.3). Tắt bằng TRAFFIC_ENABLED=false.

Có chủ ý xen các "ca khó" hợp lệ: người thật quên mật khẩu, merchant gửi lại IPN hợp lệ, người dùng đổi điện thoại.
"""
from __future__ import annotations

import asyncio
import os
import random
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ..db import session_scope
from ..models import Merchant, WalletUser
from .momo import create_signature, ipn_signature
from .seed import DEVICES, N_USERS, WALLET_PASSWORD, next_order_code, user_ip
from .simulator import internal_client

MOMO_IPN_IP = "210.245.31.10"  # IP giả định của máy chủ IPN MoMo
VN = timezone(timedelta(hours=7))
_rnd = random.Random()


def day_factor(now: datetime | None = None) -> float:
    h = (now or datetime.now(VN)).astimezone(VN).hour
    if 0 <= h < 6:
        return 0.3
    if 11 <= h < 14 or 19 <= h < 23:
        return 1.3
    return 1.0


def _h(ip: str, dev: str) -> dict:
    return {"x-forwarded-for": ip, "x-device": dev, "user-agent": "ViMau/4.2 " + dev}


def _user(ws: str, i: int) -> tuple[str, str, str]:
    with session_scope() as db:
        u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username == f"user{i:04d}"))
        return (u.username, u.usual_device, u.usual_ip) if u else (f"user{i:04d}", DEVICES[0], user_ip(i))


async def _login(c, ws, user, dev, ip, pwd=WALLET_PASSWORD):
    r = await c.post(f"/momo/{ws}/api/login", json={"username": user, "password": pwd, "device": dev}, headers=_h(ip, dev))
    return r.json().get("token") if r.status_code == 200 else None


async def normal_session(c, ws: str) -> None:
    i = _rnd.randint(1, N_USERS)
    if i == 42:
        return
    user, dev, ip = _user(ws, i)
    tok = await _login(c, ws, user, dev, ip)
    if not tok:
        return
    h = {**_h(ip, dev), "authorization": f"Bearer {tok}"}
    me = await c.get(f"/momo/{ws}/api/me", headers=h)
    if _rnd.random() < 0.3 and me.status_code == 200:
        amt = _rnd.choice([20_000, 50_000, 100_000, 200_000])
        if me.json()["balance"] > amt:
            await c.post(f"/momo/{ws}/api/transfer", json={"to_account": f"09{_rnd.randint(10000000, 99999999)}", "amount": amt}, headers=h)


async def forgot_password(c, ws: str) -> None:
    """Ca khó: người thật quên mật khẩu, thử sai nhiều lần chậm rãi trên máy quen rồi đăng nhập được."""
    i = _rnd.randint(1, N_USERS)
    user, dev, ip = _user(ws, i)
    for p in ("momo1234", "Momo123", "momo321", "momo@123", "momo123!"):
        await _login(c, ws, user, dev, ip, pwd=p)
        await asyncio.sleep(_rnd.uniform(0.5, 1.5))
    await _login(c, ws, user, dev, ip)


async def new_phone(c, ws: str) -> None:
    """Ca khó: người dùng đổi điện thoại thật, thêm người thụ hưởng và chuyển số tiền nhỏ."""
    i = _rnd.randint(1, N_USERS)
    user, dev, ip = _user(ws, i)
    new_dev = _rnd.choice([d for d in DEVICES if d != dev])
    tok = await _login(c, ws, user, new_dev, ip)
    if not tok:
        return
    h = {**_h(ip, new_dev), "authorization": f"Bearer {tok}"}
    await c.post(f"/momo/{ws}/api/beneficiaries", json={"account_no": f"09{_rnd.randint(10000000, 99999999)}", "name": "Me"}, headers=h)
    r = await c.post(f"/momo/{ws}/api/transfer", json={"to_account": "0912345678", "amount": 50_000}, headers=h)
    if r.status_code == 428:  # máy mới: người dùng thật nhập OTP nhận qua SMS
        await asyncio.sleep(_rnd.uniform(5, 15))
        await c.post(f"/momo/{ws}/api/transfer", json={"to_account": "0912345678", "amount": 50_000, "otp": r.json()["detail"]["demo_otp"]}, headers=h)


async def merchant_payment(c, ws: str, retries: int = 0) -> None:
    """Merchant tạo thanh toán qua cổng (create), khách trả bằng ví, máy chủ MoMo gửi IPN.
    `retries` > 0 là ca khó: IPN hợp lệ được gửi lại theo cơ chế retry."""
    with session_scope() as db:
        m = db.scalar(select(Merchant).where(Merchant.workspace_id == ws).order_by(Merchant.id).offset(_rnd.randrange(20)).limit(1))
        u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws).offset(_rnd.randrange(N_USERS)).limit(1))
        if not m or not u:
            return
        code, mcode, ak, sk, uname = next_order_code(db, ws), m.code, m.access_key, m.secret_key, u.username
    amount = _rnd.choice([35_000, 89_000, 159_000, 450_000])
    req = {"partnerCode": mcode, "requestId": uuid.uuid4().hex, "amount": amount, "orderId": code, "orderInfo": "Thanh toan don hang",
           "redirectUrl": "https://shop.example/return", "ipnUrl": f"https://shop.example/ipn/{mcode}", "requestType": "captureWallet",
           "extraData": "", "lang": "vi", "walletUser": uname}
    req["signature"] = create_signature(req, ak, sk)
    shop_ip = f"103.{_rnd.randint(1, 250)}.{_rnd.randint(1, 250)}.20"
    r = await c.post(f"/momo/{ws}/v2/gateway/api/create", json=req, headers=_h(shop_ip, "ShopServer/1.0"))
    if r.status_code != 200:
        return
    await asyncio.sleep(_rnd.uniform(0.5, 2))  # khách mở app ví, xác nhận thanh toán
    d = {"partnerCode": mcode, "orderId": code, "requestId": req["requestId"], "amount": amount, "orderInfo": "Thanh toan don hang",
         "orderType": "momo_wallet", "transId": str(int(time.time() * 1000)), "resultCode": 0, "message": "Successful.",
         "payType": "qr", "responseTime": int(time.time() * 1000), "extraData": ""}
    d["signature"] = ipn_signature(d, ak, sk)
    for k in range(retries + 1):
        await c.post(f"/momo/{ws}/merchant/ipn", json=d, headers=_h(MOMO_IPN_IP, "MoMo-IPN/2.0"))
        if k < retries:
            await asyncio.sleep(_rnd.uniform(1, 3))


async def tick_async(ws: str, intensity: float = 1.0) -> int:
    n = max(1, int(round(_rnd.uniform(1, 3) * day_factor() * intensity)))
    async with internal_client() as c:
        for _ in range(n):
            r = _rnd.random()
            # tỷ lệ gần thực tế: phần lớn là phiên bình thường; ca quên mật khẩu / đổi máy hiếm (mỗi loại ~0,5%)
            if r < 0.77:
                await normal_session(c, ws)
            elif r < 0.96:
                await merchant_payment(c, ws)
            elif r < 0.99:
                await merchant_payment(c, ws, retries=2)
            elif r < 0.995:
                await forgot_password(c, ws)
            else:
                await new_phone(c, ws)
    if os.getenv("LAB_TRAFFIC_ENABLED", "true").lower() != "false":
        try:
            n += lab_background(ws, intensity)
        except Exception:  # traffic nền của hạ tầng mẫu không được làm hỏng traffic ví
            pass
    return n


def lab_background(ws: str, intensity: float = 1.0) -> int:
    """Traffic nền của AD mẫu và EDR mẫu (đăng nhập, vé AES, sao chép giữa DC, mở ứng dụng, sao lưu nhỏ), ghi thẳng như bộ thu log."""
    from ..models import LogRow, Workspace, utcnow
    from . import ad, endpoint, lab_state

    with session_scope() as db:
        if db.get(Workspace, ws) is None:
            return 0
        st = lab_state.current(db, ws)
        now = utcnow()
        rows = ad.background(_rnd, now, intensity * day_factor(), disabled=st.disabled, isolated=st.isolated)
        rows += endpoint.background(_rnd, now, isolated=st.isolated)
        for r in rows:
            db.add(LogRow(workspace_id=ws, **r))
        return len(rows)


def tick(ws: str, intensity: float = 1.0) -> int:
    return asyncio.run(tick_async(ws, intensity))
