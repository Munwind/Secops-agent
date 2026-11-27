"""Bảng dữ liệu. Mọi bảng nghiệp vụ có workspace_id để tách dữ liệu giữa các workspace.

Riêng `vulnerabilities` là kho threat intel dùng chung (dữ liệu công khai CISA KEV / OSV).
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_id() -> str:
    return uuid.uuid4().hex[:16]


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120))
    is_fixed: Mapped[bool] = mapped_column(Boolean, default=False)
    creator_ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_active: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    seeded: Mapped[bool] = mapped_column(Boolean, default=False)
    settings: Mapped[dict | None] = mapped_column(JSON, nullable=True)  # cài đặt của workspace, ví dụ ngưỡng thông báo sự cố


class Account(Base):
    """Tài khoản đăng nhập dashboard (analyst / trưởng nhóm ATTT)."""

    __tablename__ = "accounts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(80), unique=True)
    display_name: Mapped[str] = mapped_column(String(120), default="")
    password_hash: Mapped[str] = mapped_column(String(255), default="")
    role: Mapped[str] = mapped_column(String(20), default="lead")  # lead | analyst
    email: Mapped[str | None] = mapped_column(String(160), nullable=True)  # email công ty của người dùng
    failed_count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    key_hash: Mapped[str] = mapped_column(String(128))
    label: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


# ---------------------------------------------------------------- ví mẫu
class WalletUser(Base):
    __tablename__ = "wallet_users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(ForeignKey("workspaces.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(40))
    display_name: Mapped[str] = mapped_column(String(120))
    phone: Mapped[str] = mapped_column(String(20))
    password_hash: Mapped[str] = mapped_column(String(255))
    balance: Mapped[int] = mapped_column(Integer, default=0)
    usual_device: Mapped[str] = mapped_column(String(120), default="")
    usual_ip: Mapped[str] = mapped_column(String(64), default="")
    locked: Mapped[bool] = mapped_column(Boolean, default=False)
    token_version: Mapped[int] = mapped_column(Integer, default=0)
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (UniqueConstraint("workspace_id", "username"),)


class Beneficiary(Base):
    __tablename__ = "beneficiaries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    wallet_user_id: Mapped[int] = mapped_column(Integer, index=True)
    account_no: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class WalletTxn(Base):
    __tablename__ = "wallet_txns"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    wallet_user_id: Mapped[int] = mapped_column(Integer, index=True)
    to_account: Mapped[str] = mapped_column(String(40))
    amount: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Merchant(Base):
    __tablename__ = "merchants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    code: Mapped[str] = mapped_column(String(40))
    name: Mapped[str] = mapped_column(String(120))
    access_key: Mapped[str] = mapped_column(String(64))
    secret_key: Mapped[str] = mapped_column(String(64))


class Order(Base):
    __tablename__ = "orders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    order_code: Mapped[str] = mapped_column(String(40), index=True)
    merchant_id: Mapped[int] = mapped_column(Integer)
    wallet_user_id: Mapped[int] = mapped_column(Integer)
    amount: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | paid | failed
    last_request_id: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class BlockedIp(Base):
    __tablename__ = "blocked_ips"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    ip: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Notification(Base):
    """Thông báo tới người dùng ví hoặc merchant (sau khi trưởng nhóm duyệt)."""

    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    target_type: Mapped[str] = mapped_column(String(20))  # wallet_user | merchant
    target: Mapped[str] = mapped_column(String(80))
    message: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


# ---------------------------------------------------------------- Log & SecOps
class EventDaily(Base):
    """Số sự kiện theo ngày (giờ Việt Nam), tổng hợp trước khi log thô quá hạn bị xóa: dùng cho biểu đồ tháng/năm."""

    __tablename__ = "event_daily"
    __table_args__ = (UniqueConstraint("workspace_id", "day"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    day: Mapped[str] = mapped_column(String(10))  # YYYY-MM-DD theo giờ Việt Nam
    total: Mapped[int] = mapped_column(Integer, default=0)
    login_fail: Mapped[int] = mapped_column(Integer, default=0)
    blocked: Mapped[int | None] = mapped_column(Integer, default=0, nullable=True)  # request bị lớp bảo vệ chặn


class LogRow(Base):
    __tablename__ = "log_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32))
    ts: Mapped[datetime] = mapped_column(DateTime)
    source: Mapped[str] = mapped_column(String(20), default="momo-mini")  # momo-mini | api | upload
    upload_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    user: Mapped[str] = mapped_column(String(120), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    device: Mapped[str] = mapped_column(String(200), default="")
    method: Mapped[str] = mapped_column(String(10), default="")
    endpoint: Mapped[str] = mapped_column(String(300), default="")
    status: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[str] = mapped_column(String(20), default="")
    event_type: Mapped[str] = mapped_column(String(30), default="other")
    latency_ms: Mapped[float] = mapped_column(Float, default=0)
    extra: Mapped[dict] = mapped_column(JSON, default=dict)
    # Nhãn ẩn cho mô phỏng/đánh giá. Agent KHÔNG được đọc trường này.
    attack_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    processed: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (
        Index("ix_log_ws_ts", "workspace_id", "ts"),
        Index("ix_log_ws_processed", "workspace_id", "processed"),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)  # CVE-... hoặc GHSA-...
    aliases: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(20), default="osv")  # osv | kev | advisory
    title: Mapped[str] = mapped_column(Text, default="")
    details: Mapped[str] = mapped_column(Text, default="")
    affected: Mapped[list] = mapped_column(JSON, default=list)  # [{ecosystem, package, ranges, versions}]
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(200), default="")
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[str] = mapped_column(String(20), default="")
    kev_product: Mapped[str] = mapped_column(String(200), default="")
    published: Mapped[str] = mapped_column(String(40), default="")
    source_url: Mapped[str] = mapped_column(String(300), default="")
    summary_vi: Mapped[str] = mapped_column(Text, default="")
    ai_extracted: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[str] = mapped_column(String(40), default="service")
    internet_facing: Mapped[bool] = mapped_column(Boolean, default=False)
    payment_flow: Mapped[bool] = mapped_column(Boolean, default=False)
    components: Mapped[list] = mapped_column(JSON, default=list)  # [{name, version, ecosystem}]
    source: Mapped[str] = mapped_column(String(20), default="sample")  # sample | upload | api
    upload_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # exposure | anomaly
    status: Mapped[str] = mapped_column(String(20), default="open")  # open | dismissed | resolved
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(10), default="medium")
    score: Mapped[float] = mapped_column(Float, default=0)
    attack_type: Mapped[str] = mapped_column(String(40), default="")
    technique: Mapped[str] = mapped_column(String(20), default="")
    technique_name: Mapped[str] = mapped_column(String(120), default="")
    signal_key: Mapped[str] = mapped_column(String(200), default="", index=True)
    rule_id: Mapped[str] = mapped_column(String(40), default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    entities: Mapped[dict] = mapped_column(JSON, default=dict)  # {ips:[], users:[], merchants:[]}
    explanation: Mapped[str] = mapped_column(Text, default="")
    ai_status: Mapped[str] = mapped_column(String(20), default="done")  # done | pending | rule_only
    confidence: Mapped[float] = mapped_column(Float, default=0)
    # exposure
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vuln_id: Mapped[str] = mapped_column(String(80), default="")
    package: Mapped[str] = mapped_column(String(200), default="")
    version: Mapped[str] = mapped_column(String(60), default="")
    fixed_version: Mapped[str] = mapped_column(String(60), default="")
    due_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    remediation: Mapped[str] = mapped_column(Text, default="")
    upload_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="open")
    risk: Mapped[int] = mapped_column(Integer, default=0)
    summary: Mapped[str] = mapped_column(Text, default="")
    attack_chain: Mapped[str] = mapped_column(Text, default="")
    entities: Mapped[dict] = mapped_column(JSON, default=dict)
    related_vulns: Mapped[list] = mapped_column(JSON, default=list)
    techniques: Mapped[list] = mapped_column(JSON, default=list)
    risk_breakdown: Mapped[list | None] = mapped_column(JSON, default=list, nullable=True)
    ai_status: Mapped[str] = mapped_column(String(20), default="done")
    source: Mapped[str] = mapped_column(String(20), default="live")  # live | upload
    upload_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ActionProposal(Base):
    __tablename__ = "action_proposals"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    action: Mapped[str] = mapped_column(String(30))
    target: Mapped[str] = mapped_column(String(120))
    reason: Mapped[str] = mapped_column(Text)
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | approved | rejected | failed
    decided_by: Mapped[str] = mapped_column(String(80), default="")
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reject_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # quy trình hai bước: chuyên viên giám sát xác minh rồi mới chuyển trưởng nhóm duyệt. NULL hoặc "new" = chờ xác minh; "escalated" = đã chuyển
    stage: Mapped[str | None] = mapped_column(String(20), nullable=True)
    escalated_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    escalated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    triage_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    # bước Đội giám sát xác nhận, trước khi Đội điều tra; escalated_* là bước Đội điều tra chuyển Quản lý ATTT
    triaged_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AgentRun(Base):
    """Một lần tác tử gọi mô hình hoặc gọi công cụ (bảng quan sát tác tử). workspace_id rỗng = việc chung của hệ thống."""

    __tablename__ = "agent_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    ref: Mapped[str] = mapped_column(String(60), default="")          # đối tượng liên quan, ví dụ "incident:12"
    kind: Mapped[str] = mapped_column(String(10), default="llm")      # llm | tool
    agent: Mapped[str] = mapped_column(String(40), default="")
    task: Mapped[str] = mapped_column(String(40), default="")
    model: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(20), default="ok")
    latency_ms: Mapped[float] = mapped_column(Float, default=0)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    tokens_estimated: Mapped[bool] = mapped_column(Boolean, default=False)
    detail: Mapped[str] = mapped_column(String(300), default="")


class AuditEntry(Base):
    """Nhật ký kiểm toán: chỉ thêm, không có API sửa/xóa."""

    __tablename__ = "audit_entries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(40))
    proposal_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    evidence_ids: Mapped[list] = mapped_column(JSON, default=list)


class Upload(Base):
    __tablename__ = "uploads"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # deps | logs
    filename: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(30), default="processing")
    detected_format: Mapped[str] = mapped_column(String(40), default="")
    mapping: Mapped[dict] = mapped_column(JSON, default=dict)
    content: Mapped[str] = mapped_column(Text, default="")  # chỉ giữ khi chờ xác nhận định dạng
    message: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class DraftRule(Base):
    """Rule Sigma do tác tử soạn, chờ trưởng nhóm ATTT duyệt (US-8.2)."""

    __tablename__ = "draft_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    technique: Mapped[str] = mapped_column(String(20), default="")
    cve: Mapped[str] = mapped_column(String(40), default="")
    title: Mapped[str] = mapped_column(Text)
    level: Mapped[str] = mapped_column(String(10), default="medium")
    yaml_text: Mapped[str] = mapped_column(Text)
    spec: Mapped[dict] = mapped_column(JSON, default=dict)
    backtest: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="draft")  # draft | approved | rejected
    decided_by: Mapped[str] = mapped_column(String(80), default="")
    decided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    reject_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RuleSetting(Base):
    """Ngưỡng rule riêng của workspace, chỉ thay đổi qua quyết định đã duyệt."""

    __tablename__ = "rule_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    param: Mapped[str] = mapped_column(String(40))
    value: Mapped[int] = mapped_column(Integer)
    updated_by: Mapped[str] = mapped_column(String(80), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PreventionPolicy(Base):
    """Biện pháp phòng ngừa đang bật ở ví mẫu (vá ảo, siết đăng nhập, chờ với người thụ hưởng mới). Chỉ bật qua duyệt."""

    __tablename__ = "prevention_policies"
    __table_args__ = (UniqueConstraint("workspace_id", "kind", "target"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(30))  # virtual_patch | login_throttle | beneficiary_cooldown
    target: Mapped[str] = mapped_column(String(60), default="")  # CVE với vá ảo; "all" với chính sách chung
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    approved_by: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RateCounter(Base):
    __tablename__ = "rate_counters"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column(String(160), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
