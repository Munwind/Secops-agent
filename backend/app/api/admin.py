"""Quản trị: hồ sơ cá nhân, người dùng và phân quyền, cài đặt của workspace."""
from __future__ import annotations

import re
import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..models import Account, AuditEntry, Workspace
from ..security import hash_password, verify_password
from . import serial
from .deps import Ctx, current, require_lead

router = APIRouter(prefix="/api", tags=["admin"])

ROLES = {"lead": "Quản lý ATTT", "investigator": "Đội điều tra", "analyst": "Đội giám sát"}
# quyền của từng vai, hiển thị ở màn Người dùng và phân quyền; máy chủ thực thi bằng require_lead
PERMISSIONS = [
    {"name": "Giám sát: tổng quan, sự cố, lỗ hổng, luật, nhật ký, truy vết, hỏi log", "lead": True, "investigator": True, "analyst": True},
    {"name": "Phân loại ban đầu: xác nhận chuyển Đội điều tra, hoặc loại báo nhầm", "lead": True, "investigator": True, "analyst": True},
    {"name": "Điều tra: điều tra thêm, đồ thị bằng chứng, xuất IOC và báo cáo, tải dữ liệu lên", "lead": True, "investigator": True, "analyst": False},
    {"name": "Xác minh xong, chuyển Quản lý ATTT duyệt; thêm IOC", "lead": True, "investigator": True, "analyst": False},
    {"name": "Duyệt việc nhẹ ở sự cố rủi ro thấp: cảnh báo khách, báo merchant, chặn IP, vô hiệu phiên", "lead": True, "investigator": True, "analyst": True},
    {"name": "Duyệt việc ảnh hưởng khách hàng: khóa tạm tài khoản, chặn nhận tiền, vá ảo, siết đăng nhập", "lead": True, "investigator": True, "analyst": False},
    {"name": "Duyệt việc tác động hạ tầng: tài khoản AD, cô lập máy, đổi khóa krbtgt", "lead": True, "investigator": False, "analyst": False},
    {"name": "Duyệt luật mới, chỉnh ngưỡng, tắt biện pháp phòng ngừa", "lead": True, "investigator": False, "analyst": False},
    {"name": "Quyết định về lỗ hổng: đóng sau quét lại, chấp nhận rủi ro, việc đưa lên quản lý", "lead": True, "investigator": False, "analyst": False},
    {"name": "Tạo và thu hồi API key", "lead": True, "investigator": False, "analyst": False},
    {"name": "Quản lý người dùng, phân quyền, cài đặt", "lead": True, "investigator": False, "analyst": False},
]
DEFAULT_SETTINGS = {"alert_risk_threshold": 60}
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,39}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")


def _check_password(pw: str) -> None:
    if len(pw) < 10 or not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        raise HTTPException(400, "Mật khẩu cần ít nhất 10 ký tự, có cả chữ và số")


def _acc(a: Account, me: str) -> dict:
    return {"id": a.id, "username": a.username, "display_name": a.display_name, "email": a.email or "", "role": a.role, "role_vi": ROLES.get(a.role, a.role),
            "created_at": serial.iso(a.created_at), "is_me": a.username == me}


def _audit(db: Session, ctx: Ctx, action: str, detail: str) -> None:
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action=action, detail=detail))


def _leads(db: Session, ws: str) -> int:
    return db.scalar(select(func.count()).select_from(Account).where(Account.workspace_id == ws, Account.role == "lead")) or 0


# ------------------------------------------------------------------ hồ sơ cá nhân
class ProfileIn(BaseModel):
    display_name: str = Field(min_length=2, max_length=80)


class PasswordIn(BaseModel):
    current_password: str
    new_password: str


@router.get("/profile")
def profile(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    a = db.scalar(select(Account).where(Account.username == ctx.username))
    ws = db.get(Workspace, ctx.ws_id)
    return {**_acc(a, ctx.username), "workspace": {"id": ws.id, "name": ws.name},
            "permissions": [{"name": p["name"], "allowed": p[a.role] if a.role in p else False} for p in PERMISSIONS]}


@router.put("/profile")
def update_profile(body: ProfileIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    a = db.scalar(select(Account).where(Account.username == ctx.username))
    a.display_name = body.display_name.strip()
    _audit(db, ctx, "profile_update", f"Đổi tên hiển thị thành {a.display_name}")
    db.commit()
    return _acc(a, ctx.username)


@router.post("/profile/password")
def change_password(body: PasswordIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    a = db.scalar(select(Account).where(Account.username == ctx.username))
    if not verify_password(body.current_password, a.password_hash):
        raise HTTPException(400, "Mật khẩu hiện tại không đúng")
    _check_password(body.new_password)
    if a.username in {settings.demo_username, settings.ops_username, settings.lead_username}:
        # mật khẩu của tài khoản cấp sẵn lấy từ file cấu hình và được đặt lại mỗi lần khởi động
        raise HTTPException(400, "Tài khoản cấp sẵn đổi mật khẩu trong file .env, không đổi ở đây")
    a.password_hash = hash_password(body.new_password)
    _audit(db, ctx, "password_change", f"{a.username} đổi mật khẩu")
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ người dùng và phân quyền
class AccountIn(BaseModel):
    username: str
    display_name: str = Field(min_length=2, max_length=80)
    email: str = Field(max_length=160)
    role: str = "analyst"


class AccountPatch(BaseModel):
    display_name: str | None = Field(default=None, min_length=2, max_length=80)
    role: str | None = None
    password: str | None = None


@router.get("/accounts")
def accounts(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    rows = db.scalars(select(Account).where(Account.workspace_id == ctx.ws_id).order_by(Account.role.desc(), Account.id))
    return {"accounts": [_acc(a, ctx.username) for a in rows], "roles": ROLES, "permissions": PERMISSIONS, "can_manage": ctx.role == "lead"}


@router.post("/accounts")
def create_account(body: AccountIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    name = body.username.strip().lower()
    if not USERNAME_RE.match(name):
        raise HTTPException(400, "Tên đăng nhập gồm 3–40 ký tự: chữ thường, số, dấu chấm, gạch ngang, gạch dưới")
    if body.role not in ROLES:
        raise HTTPException(400, "Vai trò không hợp lệ")
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Email công ty không hợp lệ")
    if db.scalar(select(Account.id).where(Account.workspace_id == ctx.ws_id, Account.email == email)):
        raise HTTPException(409, "Email này đã gắn với một tài khoản khác")
    if db.scalar(select(Account.id).where(Account.username == name)):
        raise HTTPException(409, "Tên đăng nhập đã có người dùng")
    if (db.scalar(select(func.count()).select_from(Account).where(Account.workspace_id == ctx.ws_id)) or 0) >= 20:
        raise HTTPException(400, "Tối đa 20 tài khoản mỗi workspace")
    # người tạo không đặt mật khẩu: hệ thống sinh mật khẩu tạm, chỉ trả về một lần; người dùng tự đổi ở Hồ sơ cá nhân.
    # Bản demo chưa nối máy chủ thư nên chưa tự gửi email mời.
    temp = "Tam-" + secrets.token_urlsafe(9) + str(secrets.randbelow(10))
    a = Account(workspace_id=ctx.ws_id, username=name, display_name=body.display_name.strip(), password_hash=hash_password(temp), role=body.role, email=email)
    db.add(a)
    _audit(db, ctx, "account_create", f"Tạo tài khoản {name} ({email}) với vai {ROLES[body.role]}")
    db.commit()
    return {**_acc(a, ctx.username), "temp_password": temp}


def _own(db: Session, ctx: Ctx, aid: int) -> Account:
    a = db.get(Account, aid)
    if not a or a.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có tài khoản này")
    return a


@router.patch("/accounts/{aid}")
def update_account(aid: int, body: AccountPatch, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    a = _own(db, ctx, aid)
    notes = []
    if body.role is not None and body.role != a.role:
        if body.role not in ROLES:
            raise HTTPException(400, "Vai trò không hợp lệ")
        if a.role == "lead" and _leads(db, ctx.ws_id) <= 1:
            raise HTTPException(400, "Phải còn ít nhất một trưởng nhóm ATTT")
        notes.append(f"vai {ROLES[a.role]} → {ROLES[body.role]}")
        a.role = body.role
    if body.display_name is not None:
        a.display_name = body.display_name.strip()
        notes.append("đổi tên hiển thị")
    if body.password is not None:
        _check_password(body.password)
        a.password_hash, a.failed_count, a.locked_until = hash_password(body.password), 0, None
        notes.append("đặt lại mật khẩu")
    if notes:
        _audit(db, ctx, "account_update", f"Tài khoản {a.username}: {', '.join(notes)}")
    db.commit()
    return _acc(a, ctx.username)


@router.delete("/accounts/{aid}")
def delete_account(aid: int, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    a = _own(db, ctx, aid)
    if a.username == ctx.username:
        raise HTTPException(400, "Không tự xóa tài khoản của mình")
    if a.role == "lead" and _leads(db, ctx.ws_id) <= 1:
        raise HTTPException(400, "Phải còn ít nhất một trưởng nhóm ATTT")
    _audit(db, ctx, "account_delete", f"Xóa tài khoản {a.username} ({ROLES.get(a.role, a.role)})")
    db.delete(a)
    db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ cài đặt
class SettingsIn(BaseModel):
    alert_risk_threshold: int = Field(ge=30, le=100)


def workspace_settings(ws: Workspace) -> dict:
    return {**DEFAULT_SETTINGS, **(ws.settings or {})}


@router.get("/settings")
def get_settings(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    from ..agents.log_anomaly import BENIGN_MIN_CONFIDENCE

    ws = db.get(Workspace, ctx.ws_id)
    return {"settings": workspace_settings(ws), "can_edit": ctx.role == "lead",
            "system": {"llm_mode": settings.effective_llm_mode, "llm_model": settings.llm_model, "detect_interval_s": 2, "intel_sync": "mỗi giờ",
                       "benign_min_confidence": BENIGN_MIN_CONFIDENCE}}


@router.put("/settings")
def put_settings(body: SettingsIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    ws = db.get(Workspace, ctx.ws_id)
    old = workspace_settings(ws)
    ws.settings = {**old, **body.model_dump()}
    _audit(db, ctx, "settings_update", f"Ngưỡng thông báo sự cố: {old['alert_risk_threshold']} → {body.alert_risk_threshold}")
    db.commit()
    return {"settings": workspace_settings(ws)}
