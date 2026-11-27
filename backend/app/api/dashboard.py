"""API cho dashboard SOC (trình duyệt). Mọi truy vấn lọc theo workspace của phiên đăng nhập."""
from __future__ import annotations

import asyncio
import threading
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import events as bus
from ..actions import execute
from ..agents import rule_coverage, threat_intel
from ..config import settings
from ..db import get_db
from ..intel import sync as intel_sync
from ..llm.client import llm
from ..models import (Account, ActionProposal, ApiKey, Asset, AuditEntry, Finding, Incident, LogRow, Notification,
                      Vulnerability, utcnow)
from ..security import client_ip, new_api_key, rate_limiter, sign_token, verify_password
from ..target import simulator
from ..workspace import create_trial, reset_demo
from . import serial
from .deps import Ctx, current, require_lead

router = APIRouter(prefix="/api", tags=["Dashboard"])


# ------------------------------------------------------------------ đăng nhập
def _token(acc: Account) -> str:
    return sign_token({"t": "dash", "aid": acc.id, "ws": acc.workspace_id}, ttl_seconds=7 * 86400)


@router.post("/auth/trial")
def trial(request: Request, db: Session = Depends(get_db)):
    if not settings.trial_enabled:
        raise HTTPException(403, "Chức năng dùng thử đã tắt. Vui lòng đăng nhập bằng tài khoản được cấp.")
    ip = client_ip(request)
    if not rate_limiter.hit(f"trial:{ip}", settings.trial_per_ip_per_day, 86400):
        raise HTTPException(429, f"Mỗi IP chỉ tạo tối đa {settings.trial_per_ip_per_day} workspace mỗi ngày. Hãy dùng tài khoản test trong PDF hướng dẫn.")
    ws, acc = create_trial(db, ip)
    return {"token": _token(acc), "workspace": {"id": ws.id, "name": ws.name, "expires_at": serial.iso(ws.expires_at)},
            "account": {"username": acc.username, "display_name": acc.display_name, "role": acc.role}}


class LoginIn(BaseModel):
    username: str
    password: str


@router.post("/auth/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    acc = db.scalar(select(Account).where(Account.username == body.username))
    now = utcnow()
    if acc and acc.locked_until and acc.locked_until > now:
        mins = int((acc.locked_until - now).total_seconds() // 60) + 1
        raise HTTPException(423, f"Tài khoản tạm khóa do sai mật khẩu nhiều lần. Thử lại sau {mins} phút.")
    if not acc or not verify_password(body.password, acc.password_hash):
        if acc:
            acc.failed_count += 1
            if acc.failed_count >= 5:
                acc.locked_until = now + timedelta(minutes=5)
                acc.failed_count = 0
            db.commit()
        raise HTTPException(401, "Sai tên đăng nhập hoặc mật khẩu")
    acc.failed_count = 0
    acc.locked_until = None
    db.commit()
    ws = acc.workspace_id
    return {"token": _token(acc), "workspace": {"id": ws}, "account": {"username": acc.username, "display_name": acc.display_name, "role": acc.role}}


@router.get("/auth/me")
def me(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..models import Workspace

    ws = db.get(Workspace, ctx.ws_id)
    return {"username": ctx.username, "display_name": ctx.display_name, "role": ctx.role,
            "alert_risk_threshold": int(({"alert_risk_threshold": 60} | (ws.settings or {}))["alert_risk_threshold"]),
            "workspace": {"id": ws.id, "name": ws.name, "is_fixed": ws.is_fixed, "expires_at": serial.iso(ws.expires_at)}}


# ------------------------------------------------------------------ tổng quan
def _pending_for(db: Session, ws: str, role: str) -> int:
    """Số đề xuất đang chờ đúng vai đó.

    Đội giám sát: đề xuất mới. Đội điều tra: đề xuất Đội giám sát đã chuyển lên.
    Quản lý ATTT: đề xuất đã chuyển lên Quản lý ATTT. Ai được duyệt việc nào thì theo tier_policy."""
    q = select(func.count()).select_from(ActionProposal).where(ActionProposal.workspace_id == ws, ActionProposal.status == "pending")
    if role == "lead":
        q = q.where(ActionProposal.stage == "escalated")
    elif role == "investigator":
        q = q.where(ActionProposal.stage == "triaged")
    else:
        q = q.where(ActionProposal.stage.is_(None) | (ActionProposal.stage == "new"))
    return db.scalar(q) or 0


def _has_tier2(db: Session, ws: str) -> bool:
    return bool(db.scalar(select(func.count()).select_from(Account).where(Account.workspace_id == ws, Account.role == "investigator")))


def _pending_rules(db: Session, ws: str) -> int:
    from ..models import DraftRule

    return db.scalar(select(func.count()).select_from(DraftRule).where(DraftRule.workspace_id == ws, DraftRule.status == "draft")) or 0


@router.get("/overview")
def overview(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    ws = ctx.ws_id
    exp = select(func.count()).select_from(Finding).where(Finding.workspace_id == ws, Finding.kind == "exposure", Finding.status == "open")
    cov = rule_coverage.coverage(db, ws)
    since = utcnow() - timedelta(minutes=10)
    return {
        "exposure_findings": db.scalar(exp),
        "exposure_kev": db.scalar(exp.where(Finding.vuln_id.in_(select(Vulnerability.id).where(Vulnerability.kev.is_(True))))),
        "exposure_overdue": db.scalar(exp.where(Finding.due_date < utcnow())),
        "open_incidents": db.scalar(select(func.count()).select_from(Incident).where(Incident.workspace_id == ws, Incident.status == "open")),
        "pending_proposals": _pending_for(db, ws, ctx.role),
        "to_triage": _pending_for(db, ws, "analyst"), "to_investigate": _pending_for(db, ws, "investigator"),
        "to_approve": _pending_for(db, ws, "lead")
        + _pending_rules(db, ws),
        "anomalies_open": db.scalar(select(func.count()).select_from(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.status == "open")),
        "anomalies_dismissed": db.scalar(select(func.count()).select_from(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.status == "dismissed")),
        "events_10m": db.scalar(select(func.count()).select_from(LogRow).where(LogRow.workspace_id == ws, LogRow.ts >= since)),
        "coverage": {"ratio": cov["ratio"], "covered": cov["techniques_covered"], "total": cov["techniques_total"]},
        "llm": {"mode": llm.mode, "busy": llm.busy, "model": settings.llm_model, "keys": llm.keys.status(), **llm.stats.as_dict()},
        "intel": intel_sync.status,
        "recent_incidents": [serial.incident(i) for i in db.scalars(select(Incident).where(Incident.workspace_id == ws).order_by(Incident.updated_at.desc()).limit(10))],
    }


def _event_buckets(db: Session, ws: str, rng: str) -> dict:
    """Chia sự kiện log theo mốc: hour = 12 mốc 5 phút tròn theo đồng hồ, day = 24 mốc 1 giờ, month = 30 ngày, year = 12 tháng, 3y = 36 tháng (giờ Việt Nam)."""
    from ..models import EventDaily

    VN = timedelta(hours=7)
    now = utcnow()
    loc = now + VN
    if rng == "day":
        h0 = loc.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
        starts = [h0 + timedelta(hours=i) for i in range(24)]
        key = lambda t: t.strftime("%Y-%m-%d %H")  # noqa: E731
        unit = "mỗi điểm 1 giờ"
    elif rng == "month":
        d0 = loc.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=29)
        starts = [d0 + timedelta(days=i) for i in range(30)]
        key = lambda t: t.strftime("%Y-%m-%d")  # noqa: E731
        unit = "mỗi điểm 1 ngày"
    elif rng in ("year", "3y"):
        y, m = loc.year, loc.month
        starts = []
        for i in range((36 if rng == "3y" else 12) - 1, -1, -1):
            mm, yy = m - i, y
            while mm <= 0:
                mm += 12
                yy -= 1
            starts.append(loc.replace(year=yy, month=mm, day=1, hour=0, minute=0, second=0, microsecond=0))
        key = lambda t: t.strftime("%Y-%m")  # noqa: E731
        unit = "mỗi điểm 1 tháng"
    else:
        # mốc tròn theo đồng hồ (…:00, …:05, …:10), không tính từ lúc người dùng mở trang; mốc cuối là 5 phút hiện tại, còn đang chạy
        m0 = loc.replace(minute=loc.minute - loc.minute % 5, second=0, microsecond=0) - timedelta(minutes=55)
        starts = [m0 + timedelta(minutes=5 * i) for i in range(12)]
        key = None
        unit = "mỗi điểm 5 phút"
    buckets = [{"t": serial.iso(st - VN), "total": 0, "signals": 0, "blocked": 0, "incidents": 0} for st in starts]
    idx = {key(st): i for i, st in enumerate(starts)} if key else {}
    start_utc = starts[0] - VN

    from ..agents.detect import BLOCK_REASONS

    def slot(ts):
        if ts is None or ts < start_utc:
            return None
        if key is None:
            return min(int((ts - start_utc).total_seconds() // 300), 11)
        return idx.get(key(ts + VN))

    for ts, ex in db.execute(select(LogRow.ts, LogRow.extra).where(
            LogRow.workspace_id == ws, LogRow.upload_id.is_(None), LogRow.ts >= start_utc)):
        i = slot(ts)
        if i is not None:
            buckets[i]["total"] += 1
            buckets[i]["blocked"] += 1 if (ex or {}).get("reason") in BLOCK_REASONS else 0
    if rng in ("month", "year", "3y"):  # phần log thô đã xóa nằm trong bảng tổng hợp theo ngày
        for r in db.scalars(select(EventDaily).where(EventDaily.workspace_id == ws, EventDaily.day >= key(starts[0])[:10])):
            i = idx.get(r.day if rng == "month" else r.day[:7])  # year/3y: theo tháng
            if i is not None:
                buckets[i]["total"] += r.total
                buckets[i]["blocked"] += r.blocked or 0
    # tín hiệu đáng ngờ (rule bắt được, chưa chắc là tấn công) và sự cố: lưu lâu dài nên đếm thẳng
    for (ts,) in db.execute(select(Finding.first_seen).where(Finding.workspace_id == ws, Finding.kind == "anomaly",
                                                             Finding.upload_id.is_(None), Finding.first_seen >= start_utc)):
        i = slot(ts)
        if i is not None:
            buckets[i]["signals"] += 1
    for (ts,) in db.execute(select(Incident.first_seen).where(Incident.workspace_id == ws, Incident.source == "live",
                                                              Incident.first_seen >= start_utc)):
        i = slot(ts)
        if i is not None:
            buckets[i]["incidents"] += 1
    return {"events": buckets, "range": rng if key else "hour", "unit": unit}


@router.get("/charts")
def charts(range: str = "hour", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Số liệu cho biểu đồ ở màn Tổng quan."""
    ws = ctx.ws_id
    now = utcnow()
    ev = _event_buckets(db, ws, range)
    types: dict[str, dict] = {}
    for at, rule, st in db.execute(select(Finding.attack_type, Finding.rule_id, Finding.status).where(
            Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.created_at >= now - timedelta(days=7))):
        key = {"R-BRUTE": "brute_force", "R-IPN": "ipn_forgery", "R-ENUM": "idor_enumeration", "R-ATO": "account_takeover",
               "R-EXPLOIT": "exploit_attempt", "R-MULE": "money_mule", "R-HIJACK": "session_hijack",
               "R-OTP": "otp_abuse", "R-RATE": "api_abuse", "R-ADMIN": "admin_abuse"}.get(rule, at or "suspicious")
        d = types.setdefault(key, {"type": key, "open": 0, "dismissed": 0})
        d["open" if st == "open" else "dismissed"] += 1
    sev = {k: {"severity": k, "total": 0, "kev": 0} for k in ("critical", "high", "medium", "low")}
    for sv, data in db.execute(select(Finding.severity, Finding.data).where(Finding.workspace_id == ws, Finding.kind == "exposure", Finding.status == "open")):
        if sv in sev:
            sev[sv]["total"] += 1
            sev[sv]["kev"] += 1 if (data or {}).get("kev") else 0
    return {**ev, "attack_types": sorted(types.values(), key=lambda d: -(d["open"] + d["dismissed"])), "severity": list(sev.values())}


@router.get("/findings")
def findings(kind: str = "", status: str = "", upload_id: int | None = None, limit: int = 300, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    q = select(Finding).where(Finding.workspace_id == ctx.ws_id)
    if kind:
        q = q.where(Finding.kind == kind)
    if status:
        q = q.where(Finding.status.in_(status.split(",")))
    if upload_id is not None:
        q = q.where(Finding.upload_id == upload_id)
    q = q.order_by(Finding.score.desc() if kind == "exposure" else Finding.id.desc()).limit(max(1, min(limit, 1000)))
    return [serial.finding(f) for f in db.scalars(q)]


@router.get("/assets")
def assets(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    out = []
    for a in db.scalars(select(Asset).where(Asset.workspace_id == ctx.ws_id).order_by(Asset.id)):
        n = db.scalar(select(func.count()).select_from(Finding).where(Finding.asset_id == a.id, Finding.status == "open")) or 0
        top = db.scalar(select(func.max(Finding.score)).where(Finding.asset_id == a.id)) or 0
        out.append(serial.asset(a, n, top))
    return out


@router.get("/vulns")
def vulns(kev_only: bool = False, q: str = "", limit: int = 60, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Threat intel: lỗ hổng đánh trúng workspace trước, sau đó KEV mới nhất."""
    hit = list(db.scalars(select(Finding.vuln_id).where(Finding.workspace_id == ctx.ws_id, Finding.kind == "exposure").distinct()))
    rows = list(db.scalars(select(Vulnerability).where(Vulnerability.id.in_(hit)))) if not q else []
    if q:
        like = f"%{q}%"
        rows = list(db.scalars(select(Vulnerability).where((Vulnerability.id.ilike(like)) | (Vulnerability.title.ilike(like)) | (Vulnerability.kev_product.ilike(like))).limit(max(1, min(limit, 200)))))
    rows.sort(key=lambda v: (not v.kev, -(v.cvss or 0)))
    latest = list(db.scalars(select(Vulnerability).where(Vulnerability.kev.is_(True)).order_by(Vulnerability.kev_date_added.desc()).limit(20)))
    hitset = set(hit)
    return {"hits": [dict(serial.vuln(v), hits_workspace=v.id in hitset) for v in rows if (v.kev or not kev_only)][:limit],
            "latest_kev": [serial.vuln(v) for v in latest], "status": intel_sync.status}


# ------------------------------------------------------------------ sự cố
def business_impact(db: Session, ws: str, logs: list) -> dict:
    """Tác động nghiệp vụ tính tất định từ log bằng chứng (không dùng LLM)."""
    from ..models import Order

    money_out, txns, targeted, ipn_orders, orders_ok, orders_denied = 0, 0, set(), set(), 0, 0
    for r in logs:
        ex = r.extra or {}
        if r.event_type == "transfer" and r.result == "success":
            money_out += int(ex.get("amount", 0))
            txns += 1
        if r.event_type == "login" and r.user:
            targeted.add(r.user)
        if r.event_type == "ipn" and (ex.get("sig_valid") is False or ex.get("amount_match") is False or ex.get("reason") == "replay"):
            if ex.get("order"):
                ipn_orders.add(ex["order"])
        if r.event_type == "order_view":
            if r.status == 200:
                orders_ok += 1
            elif r.status in (401, 403, 404):
                orders_denied += 1
    goods_at_risk = 0
    if ipn_orders:
        goods_at_risk = int(sum(o.amount for o in db.scalars(select(Order).where(Order.workspace_id == ws, Order.order_code.in_(list(ipn_orders))))))
    return {"money_out": money_out, "transfers": txns, "accounts_targeted": len(targeted),
            "ipn_orders_targeted": len(ipn_orders), "goods_value_at_risk": goods_at_risk,
            "order_views_allowed": orders_ok, "order_views_denied": orders_denied}


def customer_status(db: Session, ws: str, users: list[str] | None = None, merchants: list[str] | None = None,
                    ips: list[str] | None = None) -> dict:
    """Trạng thái bảo vệ phía khách hàng (tài khoản ví, merchant, IP). None = lấy tất cả đối tượng đang có biện pháp."""
    from ..models import BlockedIp, Merchant, WalletUser

    notes = list(db.scalars(select(Notification).where(Notification.workspace_id == ws).order_by(Notification.id.desc())))
    n_user: dict[str, list] = {}
    n_merch: dict[str, list] = {}
    for n in notes:
        (n_user if n.target_type == "wallet_user" else n_merch).setdefault(n.target, []).append(n)
    revoked = set(db.scalars(select(ActionProposal.target).where(
        ActionProposal.workspace_id == ws, ActionProposal.status == "approved",
        ActionProposal.action.in_(("lock_account", "revoke_sessions")))))
    q = select(WalletUser).where(WalletUser.workspace_id == ws)
    if users is not None:
        q = q.where(WalletUser.username.in_(users or ["-"]))
    else:
        q = q.where((WalletUser.locked.is_(True)) | (WalletUser.username.in_(list(revoked | set(n_user)) or ["-"])))
    accounts = [{"username": u.username, "display_name": u.display_name, "locked": u.locked, "sessions_revoked": u.username in revoked,
                 "balance": u.balance, "notified": len(n_user.get(u.username, [])),
                 "last_message": n_user[u.username][0].message if n_user.get(u.username) else ""} for u in db.scalars(q)]
    mq = select(Merchant).where(Merchant.workspace_id == ws)
    mq = mq.where(Merchant.code.in_(merchants or ["-"])) if merchants is not None else mq.where(Merchant.code.in_(list(n_merch) or ["-"]))
    merch = [{"code": m.code, "name": m.name, "notified": len(n_merch.get(m.code, [])),
              "last_message": n_merch[m.code][0].message if n_merch.get(m.code) else ""} for m in db.scalars(mq)]
    blocked = {b.ip: b for b in db.scalars(select(BlockedIp).where(BlockedIp.workspace_id == ws))}
    ip_list = ips if ips is not None else list(blocked)
    return {"accounts": accounts, "merchants": merch,
            "ips": [{"ip": ip, "blocked": ip in blocked, "since": serial.iso(blocked[ip].created_at) if ip in blocked else None} for ip in ip_list]}


@router.get("/customers/status")
def customers_status(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return customer_status(db, ctx.ws_id)


def _incident_or_404(db: Session, ws: str, iid: int) -> Incident:
    i = db.get(Incident, iid)
    if not i or i.workspace_id != ws:
        raise HTTPException(404, "Không có sự cố")
    return i


def _related_incidents(db: Session, ws: str, inc: Incident) -> list[dict]:
    """Sự cố khác (mọi thời điểm) có chung IP, tài khoản, merchant hoặc tài khoản nhận: nối các bước tấn công cách xa nhau."""
    mine = {(k, v) for k in ("ips", "users", "merchants", "accounts") for v in (inc.entities or {}).get(k, [])}
    out = []
    for o in db.scalars(select(Incident).where(Incident.workspace_id == ws, Incident.id != inc.id).order_by(Incident.first_seen.desc()).limit(500)):
        shared = sorted(v for k, v in mine if v in (o.entities or {}).get(k, []))
        if shared:
            out.append({**serial.incident(o), "shared": shared[:5]})
    return out[:10]


def _ent_has(ents: dict | None, q: str) -> bool:
    return any(q in (ents or {}).get(k, []) for k in ("ips", "users", "merchants", "accounts"))


@router.get("/trace")
def trace(q: str, limit: int = 300, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Truy vết một đối tượng (IP, tài khoản ví, số tài khoản nhận, mã merchant) trên toàn bộ log còn giữ, phát hiện và sự cố."""
    import re as _re
    from collections import Counter

    from ..models import BlockedIp, Merchant, PreventionPolicy, WalletUser

    q = q.strip()[:80]
    if len(q) < 3:
        raise HTTPException(422, "Nhập ít nhất 3 ký tự")
    ws = ctx.ws_id
    kind = ("ip" if _re.fullmatch(r"[0-9a-fA-F:.]+", q) and ("." in q or ":" in q) else
            "user" if db.scalar(select(WalletUser.id).where(WalletUser.workspace_id == ws, WalletUser.username == q)) else
            "merchant" if db.scalar(select(Merchant.id).where(Merchant.workspace_id == ws, Merchant.code == q)) else
            "account" if _re.fullmatch(r"\d{8,20}", q) else "other")
    base = select(LogRow).where(LogRow.workspace_id == ws, LogRow.upload_id.is_(None))
    if kind == "ip":
        rows = list(db.scalars(base.where(LogRow.ip == q).order_by(LogRow.ts.desc()).limit(5000)))
    elif kind == "user":
        rows = list(db.scalars(base.where(LogRow.user == q).order_by(LogRow.ts.desc()).limit(5000)))
    else:  # số tài khoản nhận / merchant nằm trong trường extra
        cand = db.scalars(base.where(LogRow.event_type.in_(("transfer", "beneficiary_add", "ipn"))).order_by(LogRow.ts.desc()).limit(50000))
        rows = [r for r in cand if q in ((r.extra or {}).get("to"), (r.extra or {}).get("account_no"), (r.extra or {}).get("merchant"))][:5000]
    rows.sort(key=lambda r: (r.ts, r.id))
    ips, users, devices, recips = Counter(), Counter(), Counter(), Counter()
    sessions = set()
    for r in rows:
        ex = r.extra or {}
        if r.ip and r.ip != q:
            ips[r.ip] += 1
        if r.user and r.user != q:
            users[r.user] += 1
        if r.device:
            devices[r.device[:80]] += 1
        if r.event_type == "transfer" and ex.get("to") and ex.get("to") != q:
            recips[ex["to"]] += 1
        if ex.get("sid"):
            sessions.add(ex["sid"])
    fs = [f for f in db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly").order_by(Finding.id.desc()).limit(3000))
          if _ent_has(f.entities, q) or (f.data or {}).get("entity") == q]
    incs = [i for i in db.scalars(select(Incident).where(Incident.workspace_id == ws).order_by(Incident.first_seen)) if _ent_has(i.entities, q)]
    status = []
    if kind == "ip" and db.scalar(select(BlockedIp.id).where(BlockedIp.workspace_id == ws, BlockedIp.ip == q)):
        status.append("IP đang bị chặn")
    if kind == "user":
        u = db.scalar(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username == q))
        if u and u.locked:
            status.append("Tài khoản đang khóa tạm")
    if db.scalar(select(PreventionPolicy.id).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == "recipient_block",
                                                   PreventionPolicy.target == q, PreventionPolicy.enabled.is_(True))):
        status.append("Đang bị chặn nhận tiền")
    by_event = Counter(r.event_type for r in rows)
    fails = sum(1 for r in rows if r.result == "fail")
    from ..agents.detect import BLOCK_REASONS

    return {
        "q": q, "kind": kind, "status": status, "total": len(rows), "fails": fails,
        "blocked": sum(1 for r in rows if (r.extra or {}).get("reason") in BLOCK_REASONS),
        "first_seen": serial.iso(rows[0].ts) if rows else None, "last_seen": serial.iso(rows[-1].ts) if rows else None,
        "by_event": dict(by_event.most_common()), "sessions": len(sessions),
        "related": {"ips": ips.most_common(10), "users": users.most_common(10), "devices": devices.most_common(5),
                    "recipients": recips.most_common(10)},
        "incidents": [serial.incident(i) for i in incs][-20:],
        "findings": [serial.finding(f) for f in fs][:30],
        "timeline": [serial.log(r) for r in rows[-max(1, min(limit, 1000)):]],
        "retention_days": settings.log_retention_days,
    }


@router.get("/incidents/{iid}/ioc")
def incident_ioc(iid: int, fmt: str = "json", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Dấu hiệu xâm nhập (IOC) của sự cố để chia sẻ hoặc nạp vào hệ thống khác."""
    i = _incident_or_404(db, ctx.ws_id, iid)
    e = i.entities or {}
    items = ([{"type": "ipv4", "value": v, "role": "nguồn tấn công"} for v in e.get("ips", [])]
             + [{"type": "wallet_account", "value": v, "role": "tài khoản ví liên quan (nạn nhân hoặc bị lợi dụng)"} for v in e.get("users", [])]
             + [{"type": "recipient_account", "value": v, "role": "tài khoản nhận tiền đáng ngờ"} for v in e.get("accounts", [])]
             + [{"type": "merchant", "value": v, "role": "merchant bị nhắm"} for v in e.get("merchants", [])]
             + [{"type": "cve", "value": v, "role": "lỗ hổng liên quan"} for v in (i.related_vulns or [])]
             + [{"type": "attack_technique", "value": t, "role": "MITRE ATT&CK"} for t in (i.techniques or [])])
    meta = {"incident": i.id, "title": i.title, "risk": i.risk, "first_seen": serial.iso(i.first_seen), "last_seen": serial.iso(i.last_seen)}
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="ioc_export", incident_id=i.id,
                      detail=f"Xuất {len(items)} IOC của sự cố #{i.id}"))
    db.commit()
    if fmt == "csv":
        lines = ["type,value,role,incident,first_seen,last_seen"] + [
            f'{x["type"]},{x["value"]},"{x["role"]}",{i.id},{meta["first_seen"]},{meta["last_seen"]}' for x in items]
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="ioc-incident-{i.id}.csv"'})
    return {**meta, "iocs": items}


@router.get("/incidents")
def incidents(status: str = "", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    q = select(Incident).where(Incident.workspace_id == ctx.ws_id)
    if status:
        q = q.where(Incident.status == status)
    rows = list(db.scalars(q.order_by(Incident.updated_at.desc()).limit(200)))
    esc: dict[int, list] = {}
    if rows:
        for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id.in_([i.id for i in rows]), ActionProposal.status == "pending",
                                                         ActionProposal.stage.in_(("escalated", "triaged")))):
            esc.setdefault((p.incident_id, p.stage), []).append(p)
    out = []
    for i in rows:
        d = serial.incident(i)
        d["triaged_pending"] = len(esc.get((i.id, "triaged"), []))  # Đội giám sát đã xác nhận, đang chờ Đội điều tra
        ps = esc.get((i.id, "escalated"), [])
        d["escalated_pending"] = len(ps)  # số đề xuất chuyên viên đã xác minh, đang chờ trưởng nhóm
        d["escalated_by"] = ps[0].escalated_by if ps else ""
        out.append(d)
    return out


@router.get("/incidents/{iid}")
def incident_detail(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    i = _incident_or_404(db, ctx.ws_id, iid)
    fs = list(db.scalars(select(Finding).where(Finding.incident_id == i.id).order_by(Finding.first_seen)))
    ev_ids = list(dict.fromkeys(x for f in fs for x in (f.evidence_ids or [])))
    logs = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ctx.ws_id, LogRow.id.in_(ev_ids[:400])).order_by(LogRow.ts)))
    timeline = []
    for f in fs:
        timeline.append({"ts": serial.iso(f.first_seen), "text": f"{f.title} ({f.technique or 'n/a'})", "finding_id": f.id, "evidence_ids": (f.evidence_ids or [])[:10]})
    for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id == i.id)):
        if p.decided_at:
            timeline.append({"ts": serial.iso(p.decided_at), "text": f"{p.decided_by} {'duyệt' if p.status == 'approved' else 'từ chối'}: {serial.proposal(p)['action_vi']} {p.target}", "finding_id": None, "evidence_ids": []})
    timeline.sort(key=lambda x: x["ts"] or "")
    vulns = [serial.vuln(v) for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_(i.related_vulns or [])))]
    cov = [{"technique": t, "rules": [r["title"] for r in rule_coverage.rules_for_technique(t)]} for t in (i.techniques or [])]
    return {**serial.incident(i), "findings": [serial.finding(f) for f in fs], "timeline": timeline,
            "evidence": [serial.log(r) for r in logs], "evidence_total": len(ev_ids),
            "proposals": [serial.proposal(p) for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id == i.id).order_by(ActionProposal.id))],
            "vulns": vulns, "coverage": cov, "impact": business_impact(db, ctx.ws_id, logs),
            "related_incidents": _related_incidents(db, ctx.ws_id, i),
            "customer": customer_status(db, ctx.ws_id, users=(i.entities or {}).get("users", []),
                                        merchants=(i.entities or {}).get("merchants", []), ips=(i.entities or {}).get("ips", [])[:10])}


@router.get("/incidents/{iid}/report.md", response_class=PlainTextResponse)
def incident_report(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..report import incident_markdown

    d = incident_detail(iid, ctx, db)
    audits = [serial.audit(a) for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ctx.ws_id, AuditEntry.incident_id == iid).order_by(AuditEntry.id))]
    return PlainTextResponse(incident_markdown(d, audits), media_type="text/markdown; charset=utf-8")


@router.get("/incidents/{iid}/report.html", response_class=HTMLResponse)
def incident_report_html(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Báo cáo sự cố dạng trang in được (In hoặc lưu PDF từ trình duyệt)."""
    from ..report import incident_html

    d = incident_detail(iid, ctx, db)
    audits = [serial.audit(a) for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ctx.ws_id, AuditEntry.incident_id == iid).order_by(AuditEntry.id))]
    return HTMLResponse(incident_html(d, audits))


@router.get("/reports/incidents")
def incidents_summary_report(days: int = Query(7, ge=1, le=365), fmt: str = "html", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Báo cáo tổng hợp các sự cố trong N ngày gần nhất (fmt=html để in, fmt=md để tải Markdown)."""
    from ..report import summary_html, summary_markdown

    since = utcnow() - timedelta(days=days)
    incs = list(db.scalars(select(Incident).where(Incident.workspace_id == ctx.ws_id, Incident.updated_at >= since).order_by(Incident.risk.desc()).limit(500)))
    ids = [i.id for i in incs]
    props = [serial.proposal(p) for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id.in_(ids)).order_by(ActionProposal.id))] if ids else []
    args = ([serial.incident(i) for i in incs], props, days, serial.iso(utcnow()), ctx.username)
    if fmt == "md":
        return PlainTextResponse(summary_markdown(*args), media_type="text/markdown; charset=utf-8")
    return HTMLResponse(summary_html(*args))


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=500)


@router.post("/logs/ask")
def logs_ask(body: AskIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Hỏi log bằng ngôn ngữ tự nhiên: mô hình dịch câu hỏi thành bộ lọc, code chạy bộ lọc (chỉ đọc, trong workspace)."""
    from ..log_query import interpret, run

    from .. import telemetry

    with telemetry.scope(ctx.ws_id, "log_query"):
        f, source = interpret(body.question.strip())
    res = run(db, ctx.ws_id, f)
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="log_query",
                      detail=f"Hỏi log: {body.question.strip()[:200]} · {res['total']} dòng khớp"))
    db.commit()
    return {"question": body.question.strip(), "filter": f.model_dump(), "source": source, **res}


@router.post("/logs/query")
def logs_query(body: dict, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Chạy lại một bộ lọc nhân viên đã sửa tay, không gọi mô hình."""
    from pydantic import ValidationError

    from ..log_query import LogQuery, describe, run

    try:
        f = LogQuery.model_validate(body)
    except ValidationError as e:
        raise HTTPException(422, f"Bộ lọc không hợp lệ: {e.errors()[0]['msg']}")
    f = f.model_copy(update={"explanation_vi": describe(f)})
    return {"filter": f.model_dump(), "source": "manual", **run(db, ctx.ws_id, f)}


@router.get("/logs")
def logs(ids: str = "", limit: int = 100, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    q = select(LogRow).where(LogRow.workspace_id == ctx.ws_id)
    if ids:
        id_list = [int(x) for x in ids.split(",") if x.strip().isdigit()][:500]
        q = q.where(LogRow.id.in_(id_list)).order_by(LogRow.ts)
    else:
        q = q.where(LogRow.upload_id.is_(None)).order_by(LogRow.id.desc()).limit(max(1, min(limit, 500)))
    return [serial.log(r) for r in db.scalars(q)]


# ------------------------------------------------------------------ duyệt
@router.get("/proposals")
def proposals(status: str = "pending", stage: str = "", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """stage=escalated: đã được chuyên viên xác minh, chờ trưởng nhóm duyệt; stage=new: còn chờ chuyên viên xác minh."""
    q = select(ActionProposal).where(ActionProposal.workspace_id == ctx.ws_id)
    if status:
        q = q.where(ActionProposal.status == status)
    if stage == "escalated":
        q = q.where(ActionProposal.stage == "escalated")
    elif stage == "triaged":
        q = q.where(ActionProposal.stage == "triaged")
    elif stage == "new":
        q = q.where(ActionProposal.stage.is_(None) | (ActionProposal.stage == "new"))
    out = []
    for p in db.scalars(q.order_by(ActionProposal.id.desc()).limit(200)):
        d = serial.proposal(p)
        inc = db.get(Incident, p.incident_id)
        d["incident"] = {"id": inc.id, "title": inc.title, "risk": inc.risk} if inc else None
        out.append(d)
    return out


def _proposal_or_404(db: Session, ws: str, pid: int) -> ActionProposal:
    p = db.get(ActionProposal, pid)
    if not p or p.workspace_id != ws:
        raise HTTPException(404, "Không có đề xuất")
    if p.status != "pending":
        raise HTTPException(409, "Đề xuất đã được xử lý")
    return p


def _claim(db: Session, p: ActionProposal, new_status: str) -> None:
    """Chuyển đề xuất từ 'pending' sang trạng thái mới bằng UPDATE có điều kiện.

    Duyệt, từ chối, loại cùng lúc trên một đề xuất thì chỉ một lệnh thắng, các lệnh còn lại nhận 409."""
    from sqlalchemy import update as _update

    if db.execute(_update(ActionProposal).where(ActionProposal.id == p.id, ActionProposal.status == "pending")
                  .values(status=new_status)).rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Đề xuất đã được xử lý")
    db.refresh(p)


def _need_tier(db: Session, ctx: Ctx, p: ActionProposal) -> None:
    """Chặn duyệt / từ chối vượt thẩm quyền (tier_policy): việc nhẹ ở sự cố rủi ro thấp Đội giám sát tự xử lý,
    việc ảnh hưởng khách hàng cần Đội điều tra, việc tác động hạ tầng cần Quản lý ATTT."""
    from .. import tier_policy

    need = tier_policy.for_proposal(db, p)
    if ctx.tier < need:
        raise HTTPException(403, f"{serial.proposal(p)['action_vi']} cần {tier_policy.TEAM_VI[need]} duyệt; hãy chuyển lên")
    # đề xuất đã chuyển lên thì thuộc hàng đợi của tier trên: tier dưới không quyết thay được nữa (giống dismiss)
    holder = {"escalated": 3, "triaged": 2}.get(p.stage or "new", 1)
    if ctx.tier < holder:
        raise HTTPException(403, f"Đề xuất đã chuyển lên {tier_policy.TEAM_VI[holder]}, đang chờ quyết định")


@router.post("/proposals/{pid}/approve")
def approve(pid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from sqlalchemy import update as _update

    p = _proposal_or_404(db, ctx.ws_id, pid)
    _need_tier(db, ctx, p)
    # giành quyền xử lý bằng UPDATE có điều kiện: hai lần duyệt cùng lúc chỉ một lần chạy
    if db.execute(_update(ActionProposal).where(ActionProposal.id == pid, ActionProposal.status == "pending")
                  .values(status="executing")).rowcount != 1:
        db.rollback()
        raise HTTPException(409, "Đề xuất đã được xử lý")
    db.refresh(p)
    p.decided_by, p.decided_at = ctx.display_name or ctx.username, utcnow()
    if ctx.tier >= 3 and (p.stage or "new") != "escalated":  # trưởng nhóm duyệt thẳng, không qua tier dưới: ghi rõ để nhật ký phản ánh đúng
        p.stage, p.escalated_by, p.escalated_at, p.triage_note = "escalated", p.decided_by, p.decided_at, "Trưởng nhóm tự xác minh và duyệt"
    elif ctx.tier < 3:   # Đội giám sát hoặc Đội điều tra duyệt việc trong thẩm quyền của mình
        from .. import tier_policy
        p.triage_note = "\n".join(x for x in (p.triage_note, f"{tier_policy.TEAM_VI[ctx.tier]} duyệt trong thẩm quyền") if x)
    try:
        result = execute(db, p)
        p.status = "approved"
    except ValueError as e:
        result = f"Thực thi thất bại: {e}"
        p.status = "failed"
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=p.decided_by, action="approve", proposal_id=p.id, incident_id=p.incident_id,
                      detail=f"{serial.proposal(p)['action_vi']} {p.target}. Kết quả: {result}. Lý do: {p.reason}",
                      evidence_ids=p.evidence_ids or []))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"proposal": p.id})
    return {"ok": p.status == "approved", "result": result, "proposal": serial.proposal(p)}


class RejectIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


@router.post("/proposals/{pid}/reject")
def reject(pid: int, body: RejectIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    p = _proposal_or_404(db, ctx.ws_id, pid)
    _need_tier(db, ctx, p)
    _claim(db, p, "rejected")
    p.reject_reason = body.reason.strip()
    p.decided_by, p.decided_at = ctx.display_name or ctx.username, utcnow()
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=p.decided_by, action="reject", proposal_id=p.id, incident_id=p.incident_id,
                      detail=f"Từ chối {serial.proposal(p)['action_vi']} {p.target}. Lý do: {p.reject_reason}", evidence_ids=p.evidence_ids or []))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"proposal": p.id})
    return {"ok": True, "proposal": serial.proposal(p)}


# ------------------------------------------------------------------ bước 1: chuyên viên giám sát xác minh
class TriageIn(BaseModel):
    note: str = Field(default="", max_length=500)


class DismissIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def _escalate(db: Session, ctx: Ctx, p: ActionProposal, note: str) -> str:
    """Chuyển đề xuất lên một bậc. Đội giám sát: mới -> chờ Đội điều tra (nếu workspace có Đội điều tra, không thì lên thẳng Quản lý ATTT).
    Đội điều tra và Quản lý ATTT: -> chờ Quản lý ATTT duyệt. Trả về bậc mới."""
    actor, now = ctx.display_name or ctx.username, utcnow()
    note = note.strip()
    if ctx.tier == 1 and _has_tier2(db, ctx.ws_id):
        p.stage, p.triaged_by, p.triaged_at = "triaged", actor, now
        p.triage_note = note or p.triage_note
        action, what = "triage", "Đội giám sát xác nhận, chuyển Đội điều tra"
    else:
        if ctx.tier == 1:
            p.triaged_by, p.triaged_at = actor, now
        p.stage, p.escalated_by, p.escalated_at = "escalated", actor, now
        p.triage_note = "\n".join(x for x in (p.triage_note, note) if x) or None
        action, what = "escalate", "Xác minh xong, chuyển Quản lý ATTT duyệt"
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=actor, action=action, proposal_id=p.id, incident_id=p.incident_id,
                      detail=f"{what}: {serial.proposal(p)['action_vi']} {p.target}." + (f" Ghi chú: {note}" if note else ""),
                      evidence_ids=p.evidence_ids or []))
    return p.stage


def _can_escalate(ctx: Ctx, p: ActionProposal) -> bool:
    st = p.stage or "new"
    return st == "new" or (st == "triaged" and ctx.tier >= 2)


@router.post("/proposals/{pid}/escalate")
def escalate(pid: int, body: TriageIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Chuyên viên (hoặc trưởng nhóm) xác nhận đề xuất là đáng xử lý và chuyển cho trưởng nhóm duyệt."""
    p = _proposal_or_404(db, ctx.ws_id, pid)
    if (p.stage or "new") == "escalated":
        raise HTTPException(409, "Đề xuất đã được chuyển cho trưởng nhóm")
    if not _can_escalate(ctx, p):
        raise HTTPException(403, "Đề xuất đã được Đội giám sát xác nhận, đang chờ Đội điều tra")
    _escalate(db, ctx, p, body.note)
    db.commit()
    bus.publish(ctx.ws_id, "update", {"proposal": p.id})
    return {"ok": True, "proposal": serial.proposal(p)}


@router.post("/incidents/{iid}/escalate")
def escalate_incident(iid: int, body: TriageIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Xác minh cả sự cố: chuyển lên các đề xuất vượt thẩm quyền của người gọi. Việc trong thẩm quyền thì giữ lại để tự duyệt,
    không dồn lên tier trên."""
    from .. import tier_policy

    inc = _incident_or_404(db, ctx.ws_id, iid)
    ps = [x for x in db.scalars(select(ActionProposal).where(ActionProposal.incident_id == inc.id, ActionProposal.status == "pending"))
          if (x.stage or "new") != "escalated" and _can_escalate(ctx, x) and tier_policy.for_proposal(db, x) > ctx.tier]
    if not ps:
        raise HTTPException(409, "Sự cố không còn đề xuất nào cần chuyển lên")
    for x in ps:
        _escalate(db, ctx, x, body.note)
    db.commit()
    bus.publish(ctx.ws_id, "update", {"incident": inc.id})
    return {"ok": True, "escalated": len(ps)}


@router.post("/proposals/{pid}/dismiss")
def dismiss(pid: int, body: DismissIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Chuyên viên loại một đề xuất chưa chuyển (báo nhầm): không tới tay trưởng nhóm, có lý do và ghi nhật ký."""
    p = _proposal_or_404(db, ctx.ws_id, pid)
    if (p.stage or "new") == "escalated" and ctx.role != "lead":
        raise HTTPException(403, "Đề xuất đã chuyển cho trưởng nhóm, chỉ trưởng nhóm quyết định")
    if (p.stage or "new") == "triaged" and ctx.tier < 2:
        raise HTTPException(403, "Đề xuất đang chờ Đội điều tra, Đội giám sát không loại được nữa")
    _claim(db, p, "dismissed")
    p.reject_reason = body.reason.strip()
    p.decided_by, p.decided_at = ctx.display_name or ctx.username, utcnow()
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=p.decided_by, action="dismiss", proposal_id=p.id, incident_id=p.incident_id,
                      detail=f"Loại ở bước xác minh: {serial.proposal(p)['action_vi']} {p.target}. Lý do: {p.reject_reason}", evidence_ids=p.evidence_ids or []))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"proposal": p.id})
    return {"ok": True, "proposal": serial.proposal(p)}


@router.get("/audit")
def audit(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return [serial.audit(a) for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ctx.ws_id).order_by(AuditEntry.id.desc()).limit(300))]


@router.get("/notifications")
def notifications(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return [{"id": n.id, "target_type": n.target_type, "target": n.target, "message": n.message, "created_at": serial.iso(n.created_at)}
            for n in db.scalars(select(Notification).where(Notification.workspace_id == ctx.ws_id).order_by(Notification.id.desc()).limit(50))]


# ------------------------------------------------------------------ rule coverage & intel
@router.get("/coverage")
def coverage(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return rule_coverage.coverage(db, ctx.ws_id)


class DraftIn(BaseModel):
    technique: str = Field(default="", max_length=20)
    cve: str = Field(default="", max_length=40)


def _draft_json(d) -> dict:
    return {"id": d.id, "technique": d.technique, "cve": d.cve, "title": d.title, "level": d.level, "yaml": d.yaml_text,
            "backtest": d.backtest, "status": d.status, "decided_by": d.decided_by, "decided_at": serial.iso(d.decided_at),
            "reject_reason": d.reject_reason, "created_at": serial.iso(d.created_at)}


@router.get("/rules/drafts")
def rule_drafts(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..models import DraftRule

    return [_draft_json(d) for d in db.scalars(select(DraftRule).where(DraftRule.workspace_id == ctx.ws_id).order_by(DraftRule.id.desc()).limit(50))]


@router.post("/rules/drafts")
def create_rule_draft(body: DraftIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..agents.rule_author import draft

    if not (body.technique or body.cve):
        raise HTTPException(400, "Cần chọn kỹ thuật ATT&CK hoặc CVE")
    if not rate_limiter.hit(f"rule:{ctx.ws_id}", 20, 3600):
        raise HTTPException(429, "Tối đa 20 lần soạn rule mỗi giờ")
    try:
        d = draft(db, ctx.ws_id, technique=body.technique.strip().upper(), cve=body.cve.strip().upper())
    except RuntimeError as e:
        raise HTTPException(503, str(e))
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor="Tác tử soạn rule", action="rule_draft",
                      detail=f"Soạn rule nháp #{d.id} cho {d.cve or d.technique}: {d.title}. Chạy thử: {d.backtest.get('matched')} dòng khớp trong {d.backtest.get('hours')} giờ"))
    db.commit()
    return _draft_json(d)


class RuleDecisionIn(BaseModel):
    reason: str = Field(default="", max_length=500)


@router.post("/rules/drafts/{did}/{decision}")
def decide_rule(did: int, decision: str, body: RuleDecisionIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    from ..models import DraftRule

    d = db.get(DraftRule, did)
    if not d or d.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có rule nháp")
    if d.status != "draft":
        raise HTTPException(409, "Rule đã được xử lý")
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "Quyết định không hợp lệ")
    if decision == "reject" and len(body.reason.strip()) < 3:
        raise HTTPException(422, "Từ chối phải ghi lý do")
    d.status = "approved" if decision == "approve" else "rejected"
    d.reject_reason = body.reason.strip()
    d.decided_by, d.decided_at = ctx.display_name or ctx.username, utcnow()
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=d.decided_by, action=f"rule_{decision}",
                      detail=f"{'Duyệt' if decision == 'approve' else 'Từ chối'} rule #{d.id} ({d.cve or d.technique}): {d.title}" + (f". Lý do: {d.reject_reason}" if d.reject_reason else "")))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"rule": d.id})
    return _draft_json(d)


@router.get("/prevention")
def prevention_list(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..models import PreventionPolicy

    return [{"id": x.id, "kind": x.kind, "target": x.target, "params": x.params, "enabled": x.enabled, "approved_by": x.approved_by,
             "created_at": serial.iso(x.created_at)}
            for x in db.scalars(select(PreventionPolicy).where(PreventionPolicy.workspace_id == ctx.ws_id).order_by(PreventionPolicy.id))]


@router.post("/prevention/{pid}/disable")
def prevention_disable(pid: int, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    from ..models import PreventionPolicy

    x = db.get(PreventionPolicy, pid)
    if not x or x.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có biện pháp")
    x.enabled = False
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="prevention_disable",
                      detail=f"Tắt biện pháp phòng ngừa {x.kind} {x.target}"))
    db.commit()
    return {"ok": True}


@router.get("/rules/tuning")
def rule_tuning(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..agents.tuning import suggestions

    return suggestions(db, ctx.ws_id)


class TuneIn(BaseModel):
    rule: str
    value: int


@router.post("/rules/tuning")
def apply_tuning(body: TuneIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    from ..agents.tuning import apply

    try:
        return apply(db, ctx.ws_id, body.rule, body.value, ctx.display_name or ctx.username)
    except ValueError as e:
        raise HTTPException(400, str(e))


class ExposureDecisionIn(BaseModel):
    decision: str  # assign | patched | accept_risk | reopen
    reason: str = Field(default="", max_length=500)
    until: str = ""  # YYYY-MM-DD, bắt buộc khi chấp nhận rủi ro


@router.post("/findings/{fid}/decision")
def exposure_decision(fid: int, body: ExposureDecisionIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    """Quyết định về lỗ hổng: giao vá, xác nhận đã vá, chấp nhận rủi ro tạm thời (có hạn và lý do), mở lại."""
    from datetime import datetime as _dt

    f = db.get(Finding, fid)
    if not f or f.workspace_id != ctx.ws_id or f.kind != "exposure":
        raise HTTPException(404, "Không có lỗ hổng")
    actor = ctx.display_name or ctx.username
    data = dict(f.data or {})
    if body.decision == "assign":
        f.status, data["assigned_by"] = "in_progress", actor
        detail = "Giao vá"
    elif body.decision == "patched":
        f.status, data["resolved_by"] = "resolved", actor
        detail = "Xác nhận đã vá"
    elif body.decision == "accept_risk":
        if len(body.reason.strip()) < 5:
            raise HTTPException(422, "Chấp nhận rủi ro phải ghi lý do")
        try:
            until = _dt.strptime(body.until, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(422, "Cần ngày hết hạn chấp nhận rủi ro (YYYY-MM-DD)")
        if not (utcnow() < until <= utcnow() + timedelta(days=90)):
            raise HTTPException(422, "Hạn chấp nhận rủi ro phải trong vòng 90 ngày tới")
        if data.get("kev") and until > utcnow() + timedelta(days=30):
            raise HTTPException(422, "Lỗ hổng đang bị khai thác (KEV) chỉ được chấp nhận rủi ro tối đa 30 ngày")
        f.status, data["accept_until"], data["accept_reason"] = "accepted", body.until, body.reason.strip()
        detail = f"Chấp nhận rủi ro đến {body.until}. Lý do: {body.reason.strip()}"
    elif body.decision == "reopen":
        f.status = "open"
        detail = "Mở lại"
    else:
        raise HTTPException(400, "Quyết định không hợp lệ")
    f.data = data
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=actor, action=f"vuln_{body.decision}", detail=f"{detail}: {f.vuln_id} trong {f.package} {f.version}"))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"findings": [f.id]})
    return serial.finding(f)


class AdvisoryIn(BaseModel):
    text: str = Field(min_length=20, max_length=6000)


@router.post("/intel/advisory")
def advisory(body: AdvisoryIn, ctx: Ctx = Depends(current)):
    if not rate_limiter.hit(f"adv:{ctx.ws_id}", 20, 3600):
        raise HTTPException(429, "Tối đa 20 lần phân tích advisory mỗi giờ")
    from .. import telemetry

    with telemetry.scope(ctx.ws_id, "advisory"):
        res = threat_intel.extract_advisory(body.text)
    if res is None:
        raise HTTPException(503, "Hệ thống đang bận, vui lòng thử lại sau ít phút")
    return res.model_dump()


# ------------------------------------------------------------------ mô phỏng & demo
def _sim_enabled() -> None:
    if not settings.simulate_api_enabled:
        raise HTTPException(404, "Không có")


@router.get("/simulate/scenarios")
def scenarios(ctx: Ctx = Depends(current)):
    _sim_enabled()
    return [{"id": k, **v} for k, v in simulator.SCENARIOS.items()]


class SimIn(BaseModel):
    scenario: str


@router.post("/simulate")
def simulate(body: SimIn, ctx: Ctx = Depends(current)):
    _sim_enabled()
    if body.scenario not in simulator.SCENARIOS:
        raise HTTPException(400, "Kịch bản không hợp lệ")
    if not rate_limiter.hit(f"sim:{ctx.username}", 10, 3600):
        raise HTTPException(429, "Mỗi tài khoản tối đa 10 lần mô phỏng mỗi giờ")
    ws = ctx.ws_id

    def _run():
        try:
            res = simulator.run_scenario(ws, body.scenario)
            bus.publish(ws, "simulation_done", {"scenario": body.scenario, **{k: v for k, v in res.items() if k != "attack_id"}})
        except Exception as e:  # pragma: no cover
            bus.publish(ws, "simulation_error", {"scenario": body.scenario, "error": str(e)})

    threading.Thread(target=_run, daemon=True).start()
    bus.publish(ws, "simulation_started", {"scenario": body.scenario})
    return {"ok": True, "scenario": body.scenario, "name": simulator.SCENARIOS[body.scenario]["name"]}


@router.post("/reset")
def reset(ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    counts = reset_demo(db, ctx.ws_id, ctx.display_name or ctx.username)
    bus.publish(ctx.ws_id, "reset", counts)
    return {"ok": True, "deleted": counts}


# ------------------------------------------------------------------ API key
@router.get("/keys")
def keys(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return [{"id": k.id, "prefix": k.prefix, "label": k.label, "created_at": serial.iso(k.created_at), "revoked_at": serial.iso(k.revoked_at)}
            for k in db.scalars(select(ApiKey).where(ApiKey.workspace_id == ctx.ws_id).order_by(ApiKey.id.desc()))]


class KeyIn(BaseModel):
    label: str = "default"


@router.post("/keys")
def create_key(body: KeyIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    n = db.scalar(select(func.count()).select_from(ApiKey).where(ApiKey.workspace_id == ctx.ws_id, ApiKey.revoked_at.is_(None)))
    if n >= 5:
        raise HTTPException(400, "Tối đa 5 API key đang hoạt động")
    raw, prefix, h = new_api_key()
    k = ApiKey(workspace_id=ctx.ws_id, prefix=prefix, key_hash=h, label=body.label[:80])
    db.add(k)
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="api_key_create", detail=f"Tạo API key {prefix}…"))
    db.commit()
    return {"id": k.id, "key": raw, "prefix": prefix, "note": "Chỉ hiện một lần, hãy lưu lại."}


@router.delete("/keys/{kid}")
def revoke_key(kid: int, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    k = db.get(ApiKey, kid)
    if not k or k.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có key")
    k.revoked_at = utcnow()
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="api_key_revoke", detail=f"Thu hồi API key {k.prefix}…"))
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ SSE
@router.get("/stream")
async def stream(request: Request, ctx: Ctx = Depends(current)):
    q = bus.subscribe(ctx.ws_id)

    async def gen():
        try:
            yield "event: hello\ndata: {}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            bus.unsubscribe(ctx.ws_id, q)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

