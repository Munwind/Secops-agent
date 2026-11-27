from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Account, ApiKey, Workspace, utcnow
from ..security import hash_api_key, rate_limiter, verify_token


# Phân cấp SOC. Giá trị vai lưu trong DB giữ nguyên cho tương thích:
#   analyst      = Đội giám sát: giám sát, phân loại cảnh báo ban đầu
#   investigator = Đội điều tra: điều tra, xác minh, đề xuất xử lý
#   lead         = Quản lý ATTT: trưởng nhóm, săn mối đe dọa, duyệt và quyết định
TIER_OF = {"analyst": 1, "investigator": 2, "lead": 3}
ROLE_VI = {"analyst": "Đội giám sát", "investigator": "Đội điều tra", "lead": "Quản lý ATTT"}


@dataclass
class Ctx:
    ws_id: str
    username: str
    display_name: str
    role: str

    @property
    def tier(self) -> int:
        return TIER_OF.get(self.role, 1)


def current(request: Request, authorization: str = Header(default=""), token: str = Query(default=""),
            db: Session = Depends(get_db)) -> Ctx:
    raw = authorization.removeprefix("Bearer ").strip() or token
    t = verify_token(raw) if raw else None
    if not t or t.get("t") != "dash":
        raise HTTPException(401, "Chưa đăng nhập hoặc phiên hết hạn")
    acc = db.get(Account, t["aid"])
    ws = db.get(Workspace, t["ws"])
    if not acc or not ws or acc.workspace_id != ws.id:
        raise HTTPException(401, "Workspace không còn tồn tại")
    if ws.expires_at and ws.expires_at < utcnow():
        raise HTTPException(401, "Workspace đã hết hạn")
    now = utcnow()
    if (now - ws.last_active).total_seconds() > 60:
        ws.last_active = now
        db.commit()
    return Ctx(ws_id=ws.id, username=acc.username, display_name=acc.display_name, role=acc.role)


def require_lead(ctx: Ctx = Depends(current)) -> Ctx:
    if ctx.role != "lead":
        raise HTTPException(403, "Chỉ trưởng nhóm ATTT được duyệt")
    return ctx


def require_tier2(ctx: Ctx = Depends(current)) -> Ctx:
    """Đội điều tra trở lên (chuyên viên điều tra hoặc trưởng nhóm)."""
    if ctx.tier < 2:
        raise HTTPException(403, "Cần quyền Đội điều tra trở lên")
    return ctx


def api_key_ws(x_api_key: str = Header(default=""), db: Session = Depends(get_db)) -> str:
    """Xác thực API công khai bằng API key; giới hạn 60 request/phút/key (US-12.1)."""
    if not x_api_key:
        raise HTTPException(401, "Thiếu API key (header X-API-Key)")
    k = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_api_key(x_api_key), ApiKey.revoked_at.is_(None)))
    if not k:
        raise HTTPException(401, "API key không hợp lệ hoặc đã thu hồi")
    if not rate_limiter.hit(f"apikey:{k.id}", 60, 60):
        raise HTTPException(429, "Vượt 60 request/phút")
    ws = db.get(Workspace, k.workspace_id)
    if not ws or (ws.expires_at and ws.expires_at < utcnow()):
        raise HTTPException(401, "Workspace đã hết hạn")
    ws.last_active = utcnow()
    db.commit()
    return k.workspace_id
