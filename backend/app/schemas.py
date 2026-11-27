"""Schema chung (US-0.2). Agent, API và dashboard dùng chung các kiểu này.

`python -m app.export_schemas` xuất JSON Schema ra thư mục `schemas/` ở gốc repo.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
ActionType = Literal["block_ip", "lock_account", "revoke_sessions", "notify_user", "notify_merchant",
                     "enable_virtual_patch", "enable_login_throttle", "enable_beneficiary_cooldown", "block_recipient"]
ACTION_TYPES: tuple[str, ...] = ("block_ip", "lock_account", "revoke_sessions", "notify_user", "notify_merchant",
                                 "enable_virtual_patch", "enable_login_throttle", "enable_beneficiary_cooldown", "block_recipient")
# Biện pháp phòng ngừa (bật cho cả workspace sau khi duyệt), căn cứ MITRE M1050/M1051 (T1190), M1036 (T1110), M1018 (T1657), OWASP API2/API6:2023
PREVENTIVE = ("enable_virtual_patch", "enable_login_throttle", "enable_beneficiary_cooldown", "block_recipient")
# hành động -> loại chính sách lưu trong bảng prevention_policies
POLICY_KIND = {"enable_virtual_patch": "virtual_patch", "enable_login_throttle": "login_throttle",
               "enable_beneficiary_cooldown": "beneficiary_cooldown", "block_recipient": "recipient_block"}
EventType = Literal["login", "logout", "balance", "transfer", "beneficiary_add", "ipn", "order_view", "admin", "other"]


class LogEvent(BaseModel):
    """Một dòng log đã chuẩn hóa."""

    model_config = ConfigDict(extra="ignore")
    ts: datetime
    user: str = ""
    ip: str = ""
    device: str = ""
    method: str = ""
    endpoint: str = ""
    status: int = 0
    result: Literal["success", "fail", "error", ""] = ""
    event_type: EventType = "other"
    latency_ms: float = 0
    extra: dict = Field(default_factory=dict)


class AffectedRange(BaseModel):
    ecosystem: str = ""
    package: str = ""
    introduced: Optional[str] = None
    fixed: Optional[str] = None
    last_affected: Optional[str] = None
    versions: list[str] = Field(default_factory=list)


class Vulnerability(BaseModel):
    id: str
    aliases: list[str] = Field(default_factory=list)
    title: str = ""
    cvss: Optional[float] = None
    kev: bool = False
    kev_date_added: str = ""
    affected: list[AffectedRange] = Field(default_factory=list)
    summary_vi: str = ""
    source_url: str = ""
    published: str = ""


class Component(BaseModel):
    name: str
    version: str
    ecosystem: str = ""


class Asset(BaseModel):
    name: str
    kind: str = "service"
    internet_facing: bool = False
    payment_flow: bool = False
    components: list[Component] = Field(default_factory=list)


class Finding(BaseModel):
    id: Optional[int] = None
    kind: Literal["exposure", "anomaly"]
    title: str
    severity: Severity
    score: float = Field(ge=0, le=100)
    attack_type: str = ""
    technique: str = ""
    evidence_ids: list[int] = Field(default_factory=list)
    explanation: str = ""
    vuln_id: str = ""
    due_date: Optional[datetime] = None
    remediation: str = ""


class TimelineItem(BaseModel):
    ts: datetime
    text: str
    finding_id: Optional[int] = None
    evidence_ids: list[int] = Field(default_factory=list)


class Incident(BaseModel):
    id: Optional[int] = None
    title: str
    risk: int = Field(ge=0, le=100)
    summary: str = ""
    entities: dict = Field(default_factory=dict)
    timeline: list[TimelineItem] = Field(default_factory=list)
    related_vulns: list[str] = Field(default_factory=list)


class ActionProposal(BaseModel):
    action: ActionType
    target: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=5)
    evidence_ids: list[int] = Field(default_factory=list)


class AuditEntry(BaseModel):
    ts: datetime
    actor: str
    action: str
    proposal_id: Optional[int] = None
    detail: str = ""
    evidence_ids: list[int] = Field(default_factory=list)


# ------------------------------------------------------------- output của agent (LLM)
class TriageVerdict(BaseModel):
    """Log Anomaly Agent: phân loại một tín hiệu đáng ngờ."""

    signal_id: str
    is_attack: bool
    attack_type: str = ""
    technique: str = ""
    severity: Severity = "medium"
    confidence: float = Field(default=0.5, ge=0, le=1)
    explanation_vi: str = Field(min_length=5)
    # do code đặt sau bước phản biện, LLM không tự điền: confirmed | needs_validation | rejected
    verdict: str = "confirmed"
    open_question_vi: str = ""


class ReviewItem(BaseModel):
    """Tác tử phản biện: cố bác bỏ kết luận của tác tử phân tích cho một tín hiệu vùng xám."""

    signal_id: str
    upheld: bool
    confidence: float = Field(default=0.5, ge=0, le=1)
    missing_fact_vi: str = ""
    reason_vi: str = Field(min_length=5)


class ReviewBatch(BaseModel):
    reviews: list[ReviewItem]


class TriageBatch(BaseModel):
    verdicts: list[TriageVerdict]


class IncidentAnalysis(BaseModel):
    """Orchestrator: tóm tắt sự cố, chuỗi tấn công và đề xuất hành động."""

    title: str = Field(min_length=3, max_length=200)
    summary_vi: str = Field(min_length=10)
    attack_chain: str = ""
    risk_adjust: int = Field(default=0, ge=-20, le=20)
    actions: list[ActionProposal] = Field(default_factory=list, max_length=3)


class AdvisoryExtraction(BaseModel):
    """Threat Intel Agent: trích thông tin từ advisory văn bản tự do."""

    vendor: str = ""
    product: str = ""
    package: str = ""
    ecosystem: str = ""
    affected_ranges: list[AffectedRange] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    exploit_conditions: str = ""
    summary_vi: str = ""


class VulnSummary(BaseModel):
    summary_vi: str = Field(min_length=5)

    @field_validator("summary_vi")
    @classmethod
    def _max_words(cls, v: str) -> str:
        words = v.split()
        if len(words) > 60:
            v = " ".join(words[:60]) + "…"
        return v


class Remediation(BaseModel):
    """Exposure Agent: hướng xử lý cụ thể."""

    upgrade_to: str = ""
    workaround_vi: str = ""
    why_important_vi: str = ""
    remediation_vi: str = Field(min_length=5)


class FieldMapping(BaseModel):
    """Log Anomaly Agent: tự nhận diện trường của log định dạng lạ."""

    delimiter: str = ""
    regex: str = ""
    fields: dict[str, str | int] = Field(default_factory=dict)  # tên trường chuẩn -> tên cột hoặc chỉ số nhóm
    ts_format: str = ""
    note_vi: str = ""


ALL_SCHEMAS = {
    "LogEvent": LogEvent,
    "Vulnerability": Vulnerability,
    "Asset": Asset,
    "Finding": Finding,
    "Incident": Incident,
    "ActionProposal": ActionProposal,
    "AuditEntry": AuditEntry,
    "TriageBatch": TriageBatch,
    "ReviewBatch": ReviewBatch,
    "IncidentAnalysis": IncidentAnalysis,
    "AdvisoryExtraction": AdvisoryExtraction,
    "VulnSummary": VulnSummary,
    "Remediation": Remediation,
    "FieldMapping": FieldMapping,
}
