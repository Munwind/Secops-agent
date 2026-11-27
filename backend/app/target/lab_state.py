"""Trạng thái của hạ tầng mẫu (miền AD mẫu và máy chủ có EDR mẫu) sau các hành động đã duyệt.

Bảng riêng, không sửa models.py: được đăng ký với Base khi gói app.target được import (app/target/__init__.py),
trước khi init_db gọi create_all. Chỉ ghi thêm: mỗi hành động là một dòng; trạng thái hiện tại là các dòng
ghi sau lần "Đặt lại demo" gần nhất (đọc từ audit log), nên đặt lại demo cũng trả hạ tầng mẫu về ban đầu
mà không cần sửa workspace.reset_demo.

Mọi trạng thái ở đây chỉ tác động lên môi trường mô phỏng (DC mẫu từ chối cấp vé, máy mẫu bị cô lập không
nhận lệnh). Không có gì được gửi tới hệ thống thật.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from ..db import Base

KINDS = ("account_disabled", "password_reset", "host_isolated", "krbtgt_reset")


def _now() -> datetime:
    from ..models import utcnow

    return utcnow()


class LabStateChange(Base):
    __tablename__ = "lab_state_changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(30))      # một trong KINDS
    target: Mapped[str] = mapped_column(String(120))   # tên tài khoản AD, tên máy, hoặc tên miền (krbtgt_reset)
    actor: Mapped[str] = mapped_column(String(80), default="")
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)


@dataclass
class LabState:
    disabled: set[str] = field(default_factory=set)
    password_reset: dict[str, datetime] = field(default_factory=dict)
    isolated: set[str] = field(default_factory=set)
    krbtgt_reset_at: datetime | None = None


def _last_reset(db: Session, ws: str) -> datetime | None:
    from ..models import AuditEntry

    return db.scalar(select(AuditEntry.ts).where(AuditEntry.workspace_id == ws, AuditEntry.action == "reset_demo")
                     .order_by(AuditEntry.ts.desc()).limit(1))


def current(db: Session, ws: str) -> LabState:
    since = _last_reset(db, ws)
    q = select(LabStateChange).where(LabStateChange.workspace_id == ws)
    if since is not None:
        q = q.where(LabStateChange.created_at > since)
    st = LabState()
    for c in db.scalars(q.order_by(LabStateChange.id)):
        if c.kind == "account_disabled":
            st.disabled.add(c.target.lower())
        elif c.kind == "password_reset":
            st.password_reset[c.target.lower()] = c.created_at
        elif c.kind == "host_isolated":
            st.isolated.add(c.target.upper())
        elif c.kind == "krbtgt_reset":
            st.krbtgt_reset_at = c.created_at
    return st


def record(db: Session, ws: str, kind: str, target: str, actor: str = "", detail: str = "") -> LabStateChange:
    if kind not in KINDS:
        raise ValueError("Loại trạng thái không hợp lệ")
    c = LabStateChange(workspace_id=ws, kind=kind, target=target, actor=actor[:80], detail=detail)
    db.add(c)
    db.flush()
    return c
