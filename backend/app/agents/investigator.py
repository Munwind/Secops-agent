"""Supervisor điều tra và Trợ lý điều tra.

Supervisor điều tra nhận một sự cố đã có, chạy vòng điều tra CÓ GIỚI HẠN (tối đa 3 vòng, 8 lần gọi công cụ, khoảng 60 giây,
và một ngân sách token ước lượng). Mỗi vòng mô hình nói còn thiếu thông tin gì và chọn công cụ CHỈ ĐỌC trong danh sách cho phép;
tham số được kiểm bằng schema Pydantic và mọi công cụ chỉ chạy trong workspace của sự cố.

Code (không phải mô hình) quyết định phần chắc chắn:
- công cụ ngoài danh sách hoặc tham số sai schema bị từ chối và ghi vào trace;
- mã bằng chứng mô hình dẫn ra phải tồn tại thật (dòng log trong workspace, kết quả công cụ, phát hiện), mã không có thật bị bỏ;
- giả thuyết không còn bằng chứng hợp lệ bị bỏ; kết luận "tấn công" hay "bình thường" phải khớp giả thuyết dẫn đầu có bằng chứng;
- độ tin cậy do confidence.py tính; thấp thì điều tra thêm nếu còn ngân sách, rồi hỏi mô hình lớn một lần,
  sau đó đánh dấu "cần chuyên viên xác minh";
- khuyến nghị phải dẫn mục trong kho tri thức (id + URL).

Đầu ra công cụ là DỮ LIỆU: được lược chuỗi giống câu lệnh trước khi đưa cho mô hình (cùng cách với log_anomaly).
Không công cụ nào đổi trạng thái hệ thống. Hành động vẫn chỉ được tạo qua Orchestrator và chờ trưởng nhóm ATTT duyệt.
Supervisor không chạy trong pipeline tự động; bộ đánh giá gọi `investigate(...)` khi cần cấu hình "adaptive".
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import JSON, DateTime, Float, Integer, String, Text, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .. import knowledge, telemetry
from ..db import Base
from ..llm.client import llm
from ..log_query import EV_VI, LogQuery, describe, rule_parse
from ..models import (ActionProposal, Asset, BlockedIp, Finding, Incident, LogRow, Notification, PreventionPolicy, RuleSetting,
                      Vulnerability, WalletUser, utcnow)
from . import confidence as conf_mod
from .log_anomaly import INJECTION_RE, UNTRUSTED_NOTE
from .wording import clean, vn_time

AGENT_INV = "Supervisor điều tra"
AGENT_ASK = "Trợ lý điều tra"
TYPE_VI = {"exploit_attempt": "Dò khai thác lỗ hổng", "brute_force": "Dò mật khẩu", "ipn_forgery": "Giả mạo IPN", "idor_enumeration": "Dò mã giao dịch",
           "account_takeover": "Chiếm tài khoản", "money_mule": "Tài khoản nhận tiền đáng ngờ", "session_hijack": "Phiên đăng nhập bị đánh cắp",
           "otp_abuse": "Dò hoặc dội mã OTP", "api_abuse": "Lạm dụng tần suất API", "admin_abuse": "Truy cập bất thường trang quản trị",
           "suspicious": "Hoạt động đáng ngờ"}
BENIGN_VI = {"brute_force": "Người dùng thật quên mật khẩu hoặc gõ sai", "account_takeover": "Chủ tài khoản đổi máy và tự chuyển tiền",
             "ipn_forgery": "Cổng thanh toán gửi lại IPN theo cơ chế retry", "idor_enumeration": "Tài khoản có lý do nghiệp vụ để xem nhiều giao dịch",
             "exploit_attempt": "Máy quét bảo mật được phép (kiểm thử nội bộ)", "money_mule": "Quỹ chung hoặc khoản thu định kỳ",
             "session_hijack": "Khách đổi mạng wifi sang 4G trên cùng thiết bị", "otp_abuse": "Chủ tài khoản gõ nhầm OTP",
             "api_abuse": "Đối tác tích hợp hoặc mạng dùng chung IP", "admin_abuse": "Quản trị viên làm việc theo ca trực"}
REC_VI = {"brute_force": "Trưởng nhóm cân nhắc duyệt chặn IP nguồn và bật siết đăng nhập theo IP; không khóa tài khoản nạn nhân vì kẻ tấn công chưa vào được.",
          "account_takeover": "Trưởng nhóm cân nhắc duyệt khóa tạm tài khoản, vô hiệu phiên, cảnh báo chủ tài khoản và bật thời gian chờ với người thụ hưởng mới.",
          "ipn_forgery": "Báo merchant không giao hàng cho đơn có IPN sai chữ ký hoặc lệch tiền; cân nhắc chặn IP gửi IPN giả.",
          "idor_enumeration": "Cân nhắc vô hiệu phiên của tài khoản đang dò và chặn IP; kiểm lại phân quyền theo từng giao dịch ở API.",
          "exploit_attempt": "Cân nhắc chặn IP và bật vá ảo cho CVE tài sản còn dính trong lúc chờ nâng phiên bản.",
          "money_mule": "Cân nhắc tạm chặn nhận tiền vào tài khoản đáng ngờ và cảnh báo những người đã chuyển tiền.",
          "session_hijack": "Cân nhắc vô hiệu mọi phiên của tài khoản, chặn IP lạ và báo chủ tài khoản đăng nhập lại.",
          "otp_abuse": "Cân nhắc vô hiệu phiên, nhắc chủ tài khoản không cung cấp OTP cho ai và chặn IP gửi yêu cầu.",
          "api_abuse": "Đối chiếu IP với danh sách đối tác trước khi cân nhắc chặn IP.",
          "admin_abuse": "Đối chiếu ca trực của quản trị viên; nếu là tài khoản thường dò quyền thì cân nhắc vô hiệu phiên và chặn IP."}


# ================================================================== lưu kết quả
class Investigation(Base):
    """Một lần Supervisor điều tra chạy trên một sự cố. Bản ghi tạo ở trạng thái running (chạy nền), được ghi kết quả đúng một lần
    khi xong (concluded | needs_analyst) hoặc lỗi (failed); sau đó không sửa nữa."""

    __tablename__ = "investigations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), index=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(20), default="")          # running | concluded | needs_analyst | failed
    conclusion: Mapped[str] = mapped_column(String(20), default="")      # attack | benign | undetermined
    confidence: Mapped[float] = mapped_column(Float, default=0)
    created_by: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    summary: Mapped[str] = mapped_column(Text, default="")
    result: Mapped[dict] = mapped_column(JSON, default=dict)


# ================================================================== ngân sách
@dataclass
class Budget:
    max_rounds: int = 3
    max_tool_calls: int = 8
    max_seconds: float = 60.0
    max_tokens: int = 24000   # token ước lượng (1 token ~ 4 ký tự) của mọi lần gọi mô hình, cả prompt và trả lời

    def clamped(self) -> "Budget":
        """Không cho vượt giới hạn cứng dù người gọi truyền số lớn hơn."""
        return Budget(max(0, min(self.max_rounds, 3)), max(0, min(self.max_tool_calls, 8)),
                      max(0.0, min(float(self.max_seconds), 120.0)), max(0, min(self.max_tokens, 40000)))


# ================================================================== công cụ chỉ đọc
ENTITY_RE = re.compile(r"[A-Za-z0-9._@:\-]{2,80}")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class QueryLogsArgs(LogQuery):
    model_config = ConfigDict(extra="forbid")


class EntityArgs(_Strict):
    entity: str = Field(min_length=2, max_length=80)

    @field_validator("entity")
    @classmethod
    def _ent(cls, v: str) -> str:
        v = v.strip()
        if not ENTITY_RE.fullmatch(v):
            raise ValueError("Giá trị đối tượng chỉ gồm chữ, số và . _ @ : -")
        return v


class AccountStateArgs(_Strict):
    users: list[str] = Field(default_factory=list, max_length=5)
    ips: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("users", "ips")
    @classmethod
    def _vals(cls, v: list[str]) -> list[str]:
        return [x.strip() for x in v if ENTITY_RE.fullmatch(x.strip())]


class NoArgs(_Strict):
    pass


class VulnArgs(_Strict):
    cve: str = Field(default="", max_length=40)
    package: str = Field(default="", max_length=80)

    @field_validator("cve")
    @classmethod
    def _cve(cls, v: str) -> str:
        v = v.strip().upper()
        if v and not re.fullmatch(r"(CVE-\d{4}-\d{3,7}|GHSA(-[0-9A-Z]{4}){3})", v):
            raise ValueError("Mã lỗ hổng phải dạng CVE-YYYY-NNNN hoặc GHSA-xxxx-xxxx-xxxx")
        return v

    @field_validator("package")
    @classmethod
    def _pkg(cls, v: str) -> str:
        return re.sub(r"[^A-Za-z0-9._:/@\-]", "", v)[:80]


class KnowledgeArgs(_Strict):
    query: str = Field(min_length=2, max_length=200)
    k: int = Field(default=3, ge=1, le=5)


def _scrub(v, depth: int = 0):
    """Lược chuỗi giống câu lệnh nhắm vào mô hình và cắt ngắn; đi qua cả dict và list."""
    if depth > 6:
        return None
    if isinstance(v, str):
        return INJECTION_RE.sub("[đã lược: chuỗi giống câu lệnh]", v)[:300]
    if isinstance(v, dict):
        return {k: _scrub(x, depth + 1) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_scrub(x, depth + 1) for x in v]
    return v


def _injection_in(v, depth: int = 0) -> str:
    if depth > 6:
        return ""
    if isinstance(v, str):
        m = INJECTION_RE.search(v)
        return v[max(0, m.start() - 20): m.end() + 30][:90] if m else ""
    items = v.values() if isinstance(v, dict) else v if isinstance(v, (list, tuple)) else []
    for x in items:
        s = _injection_in(x, depth + 1)
        if s:
            return s
    return ""


def _row(r: LogRow) -> dict:
    ex = r.extra or {}
    return {"id": r.id, "ts": vn_time(r.ts), "user": r.user, "ip": r.ip, "device": (r.device or "")[:80], "method": r.method,
            "endpoint": (r.endpoint or "")[:120], "status": r.status, "result": r.result, "event_type": r.event_type,
            "reason": ex.get("reason") or ex.get("blocked_by") or "", "amount": ex.get("amount"), "to": ex.get("to") or ex.get("to_account")}


TOTALS_NOTE = "TỔNG do code đếm trên TOÀN BỘ tập khớp. Khi nêu con số (số dòng, tài khoản, IP, thiết bị, số lần) chỉ dùng các số ở đây."
SAMPLE_NOTE = "MẪU {n}/{total} dòng mới nhất, chỉ để dẫn mã bằng chứng. KHÔNG đếm trên mẫu."


def _reason(r: LogRow) -> str:
    ex = r.extra or {}
    return ex.get("reason") or ex.get("blocked_by") or ""


def _top(c: Counter, k: int = 5) -> list[dict]:
    return [{"key": key, "count": n} for key, n in c.most_common(k + 1) if key not in (None, "", "(không có)")][:k]


def _aggregate(rows: list[LogRow], capped: bool = False) -> dict:
    """Số liệu tổng do code tính trên toàn bộ tập dòng (không phải mẫu). Mô hình chỉ được nêu con số lấy từ đây."""
    fail = [r for r in rows if r.result == "fail"]
    ts = [r.ts for r in rows if r.ts]
    return {
        "scope_vi": TOTALS_NOTE, "rows": len(rows), "scan_capped": capped,
        "distinct_users": len({r.user for r in rows if r.user}), "distinct_ips": len({r.ip for r in rows if r.ip}),
        "distinct_devices": len({r.device for r in rows if r.device}),
        "fail_rows": len(fail), "fail_distinct_users": len({r.user for r in fail if r.user}), "fail_distinct_ips": len({r.ip for r in fail if r.ip}),
        "first": vn_time(min(ts)) if ts else "", "last": vn_time(max(ts)) if ts else "",
        "by_result": dict(Counter(r.result or "-" for r in rows).most_common(5)),
        "by_reason": dict(Counter(x for x in (_reason(r) for r in rows) if x).most_common(8)),
        "by_event_type": dict(Counter(r.event_type or "other" for r in rows).most_common(8)),
        "top_ips": _top(Counter(r.ip for r in rows)), "top_users": _top(Counter(r.user for r in rows)),
    }


_GROUP_KEY = {"ip": lambda r: r.ip, "user": lambda r: r.user or "(không có)", "event_type": lambda r: r.event_type,
              "endpoint": lambda r: re.sub(r"/\d+|/ORD\d+", "/{id}", (r.endpoint or "").split("?")[0]), "status": lambda r: str(r.status)}


def _query_rows(db: Session, ws: str, f: LogQuery) -> tuple[list[LogRow], bool]:
    """Cùng bộ lọc với log_query.run, nhưng trả toàn bộ dòng khớp (tối đa MAX_SCAN) để code đếm tổng."""
    from ..log_query import MAX_SCAN

    since = utcnow() - timedelta(minutes=f.since_minutes)
    q = select(LogRow).where(LogRow.workspace_id == ws, LogRow.ts >= since)
    if f.event_types:
        q = q.where(LogRow.event_type.in_(f.event_types))
    if f.result != "any":
        q = q.where(LogRow.result == f.result)
    if f.ips:
        q = q.where(LogRow.ip.in_(f.ips))
    if f.users:
        q = q.where(LogRow.user.in_(f.users))
    if f.status_codes:
        q = q.where(LogRow.status.in_(f.status_codes))
    if f.endpoint_contains:
        q = q.where(LogRow.endpoint.contains(f.endpoint_contains))
    rows = list(db.scalars(q.order_by(LogRow.ts.desc()).limit(MAX_SCAN)))
    capped = len(rows) >= MAX_SCAN
    if f.reason:
        rows = [r for r in rows if _reason(r) == f.reason]
    return rows, capped


def t_query_logs(db: Session, ws: str, a: QueryLogsArgs) -> tuple[dict, str, list[int], list[int]]:
    f = a.model_copy(update={"limit": min(a.limit, 30)})
    rows, capped = _query_rows(db, ws, f)
    totals = _aggregate(rows, capped)
    if f.group_by != "none":
        totals["groups"] = {"by": f.group_by, "items": _top(Counter(_GROUP_KEY[f.group_by](r) for r in rows), 10)}
    sample = rows[: f.limit]
    out = {"filter_vi": describe(f), "totals": totals, "sample_note_vi": SAMPLE_NOTE.format(n=len(sample), total=len(rows)),
           "sample_rows": [_row(r) for r in sample]}
    return out, f"{len(rows)} dòng khớp ({describe(f)})", [r.id for r in sample], []


def _ent_has(ents: dict | None, v: str) -> bool:
    return any(v in (ents or {}).get(k, []) for k in ("ips", "users", "merchants", "accounts"))


def t_entity_history(db: Session, ws: str, a: EntityArgs) -> tuple[dict, str, list[int], list[int]]:
    v = a.entity
    incs = [i for i in db.scalars(select(Incident).where(Incident.workspace_id == ws).order_by(Incident.id.desc()).limit(500))
            if _ent_has(i.entities, v)]
    fs = [f for f in db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly").order_by(Finding.id.desc()).limit(2000))
          if _ent_has(f.entities, v)]
    since = utcnow() - timedelta(days=7)
    logs = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.ts >= since, (LogRow.ip == v) | (LogRow.user == v))
                           .order_by(LogRow.ts.desc()).limit(5000)))
    c = Counter(f"{r.event_type}/{r.result or '-'}" for r in logs)
    agg = _aggregate(logs, len(logs) >= 5000)
    agg["by_event_result"] = dict(c.most_common(10))
    out = {"entity": v,
           "totals": {"scope_vi": TOTALS_NOTE, "incidents": len(incs), "findings": len(fs), "logs_7d": agg},
           "sample_note_vi": f"Danh sách dưới chỉ là MẪU: {min(10, len(incs))}/{len(incs)} sự cố, {min(15, len(fs))}/{len(fs)} phát hiện.",
           "incidents": [{"id": i.id, "title": i.title, "risk": i.risk, "status": i.status, "first_seen": vn_time(i.first_seen)} for i in incs[:10]],
           "findings": [{"id": f"F{f.id}", "attack_type": f.attack_type, "rule": f.rule_id, "status": f.status,
                         "verdict": (f.data or {}).get("verdict") or "confirmed", "incident_id": f.incident_id} for f in fs[:15]],
           "recent_log_ids": [r.id for r in logs[:5]]}
    return out, f"{v}: {len(incs)} sự cố, {len(fs)} phát hiện, {len(logs)} dòng log trong 7 ngày", [r.id for r in logs[:5]], [f.id for f in fs[:15]]


def _policies(db: Session, ws: str) -> list[dict]:
    return [{"kind": p.kind, "target": p.target, "approved_by": p.approved_by, "since": vn_time(p.created_at)}
            for p in db.scalars(select(PreventionPolicy).where(PreventionPolicy.workspace_id == ws, PreventionPolicy.enabled.is_(True)))]


def t_account_state(db: Session, ws: str, a: AccountStateArgs) -> tuple[dict, str, list[int], list[int]]:
    users = {u.username: u for u in db.scalars(select(WalletUser).where(WalletUser.workspace_id == ws, WalletUser.username.in_(a.users or ["-"])))}
    targets = list(a.users) + list(a.ips)
    props = list(db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws, ActionProposal.target.in_(targets or ["-"]))))
    notes = Counter(n.target for n in db.scalars(select(Notification).where(Notification.workspace_id == ws, Notification.target.in_(a.users or ["-"]))))
    blocked = {b.ip for b in db.scalars(select(BlockedIp).where(BlockedIp.workspace_id == ws, BlockedIp.ip.in_(a.ips or ["-"])))}
    accs = []
    for name in a.users:
        u = users.get(name)
        mine = [p for p in props if p.target == name]
        accs.append({"username": name, "exists": bool(u), "locked": bool(u and u.locked), "usual_device": (u.usual_device if u else "")[:80],
                     "usual_ip": u.usual_ip if u else "", "notified": notes.get(name, 0),
                     "sessions_revoked": any(p.status == "approved" and p.action in ("revoke_sessions", "lock_account") for p in mine),
                     "proposals": [{"action": p.action, "status": p.status} for p in mine][:6]})
    ips = [{"ip": ip, "blocked": ip in blocked, "proposals": [{"action": p.action, "status": p.status} for p in props if p.target == ip][:6]} for ip in a.ips]
    pol = _policies(db, ws)
    locked = sum(1 for x in accs if x["locked"])
    out = {"totals": {"scope_vi": TOTALS_NOTE, "accounts": len(accs), "accounts_existing": sum(1 for x in accs if x["exists"]), "locked": locked,
                      "sessions_revoked": sum(1 for x in accs if x["sessions_revoked"]), "ips": len(ips), "ips_blocked": len(blocked),
                      "proposals": len(props), "active_policies": len(pol)},
           "accounts": accs, "ips": ips, "active_policies": pol}
    return out, f"{len(accs)} tài khoản ({locked} đang khóa), {len(ips)} IP ({len(blocked)} đang bị chặn)", [], []


def t_prevention_state(db: Session, ws: str, a: NoArgs) -> tuple[dict, str, list[int], list[int]]:
    pol = _policies(db, ws)
    n_blocked = len(list(db.scalars(select(BlockedIp.id).where(BlockedIp.workspace_id == ws))))
    rules = [{"param": r.param, "value": r.value} for r in db.scalars(select(RuleSetting).where(RuleSetting.workspace_id == ws))]
    kinds = ", ".join(sorted({p["kind"] for p in pol})) or "chưa bật biện pháp nào"
    out = {"totals": {"scope_vi": TOTALS_NOTE, "active_policies": len(pol), "blocked_ips": n_blocked, "rule_settings": len(rules)},
           "active_policies": pol, "blocked_ip_count": n_blocked, "rule_settings": rules}
    return out, f"Biện pháp đang bật: {kinds}; {n_blocked} IP bị chặn", [], []


def t_vuln_lookup(db: Session, ws: str, a: VulnArgs) -> tuple[dict, str, list[int], list[int]]:
    q = select(Finding).where(Finding.workspace_id == ws, Finding.kind == "exposure")
    if a.cve:
        q = q.where(Finding.vuln_id == a.cve)
    if a.package:
        q = q.where(Finding.package.contains(a.package))
    n_total = len(list(db.scalars(q.with_only_columns(Finding.id))))
    fs = list(db.scalars(q.order_by(Finding.score.desc()).limit(10)))
    assets = {x.id: x for x in db.scalars(select(Asset).where(Asset.workspace_id == ws, Asset.id.in_([f.asset_id for f in fs if f.asset_id] or [-1])))}
    vids = list({f.vuln_id for f in fs} | ({a.cve} if a.cve else set()))
    vulns = {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_(vids or ["-"])))}
    exp = []
    for f in fs:
        asset, v = assets.get(f.asset_id), vulns.get(f.vuln_id)
        exp.append({"id": f"F{f.id}", "vuln_id": f.vuln_id, "package": f.package, "version": f.version, "fixed_version": f.fixed_version,
                    "asset": asset.name if asset else "", "internet_facing": bool(asset and asset.internet_facing),
                    "payment_flow": bool(asset and asset.payment_flow), "kev": bool(v and v.kev), "cvss": v.cvss if v else None,
                    "status": f.status, "exploit_seen": bool((f.data or {}).get("exploit_seen"))})
    known = None
    if a.cve and a.cve in vulns:
        v = vulns[a.cve]
        known = {"id": v.id, "title": (v.title or "")[:200], "kev": v.kev, "cvss": v.cvss, "source_url": v.source_url}
    out = {"query": {"cve": a.cve, "package": a.package},
           "totals": {"scope_vi": TOTALS_NOTE, "exposures": n_total, "shown": len(exp), "kev_shown": sum(1 for x in exp if x["kev"]),
                      "internet_facing_shown": sum(1 for x in exp if x["internet_facing"])},
           "exposures": exp, "vulnerability": known}
    return out, f"{n_total} lỗ hổng trên tài sản của workspace khớp" + (f" {a.cve}" if a.cve else ""), [], [f.id for f in fs]


def t_knowledge_search(db: Session, ws: str, a: KnowledgeArgs) -> tuple[dict, str, list[int], list[int]]:
    hits = knowledge.search(a.query, a.k)
    out = {"query": a.query, "totals": {"entries": len(hits)}, "entries": [{"id": h["id"], "title": h["title"], "url": h["url"], "summary": h["summary"], "score": h["score"]} for h in hits]}
    return out, "Tìm thấy: " + (", ".join(h["id"] for h in hits) or "không có mục phù hợp"), [], []


TOOLS: dict[str, tuple[type[BaseModel], object]] = {
    "query_logs": (QueryLogsArgs, t_query_logs),
    "entity_history": (EntityArgs, t_entity_history),
    "account_state": (AccountStateArgs, t_account_state),
    "prevention_state": (NoArgs, t_prevention_state),
    "vuln_lookup": (VulnArgs, t_vuln_lookup),
    "knowledge_search": (KnowledgeArgs, t_knowledge_search),
}


class GraphArgs(_Strict):
    entity_type: Literal["ip", "account", "session", "device", "recipient", "transaction", "merchant", "cve"]
    value: str = Field(min_length=2, max_length=200)
    depth: int = Field(default=1, ge=1, le=2)

    @field_validator("value")
    @classmethod
    def _val(cls, v: str) -> str:
        v = v.strip()
        if any(ord(ch) < 32 for ch in v):
            raise ValueError("Giá trị chứa ký tự điều khiển")
        return v


def t_graph_neighbors(db: Session, ws: str, a: GraphArgs) -> tuple[dict, str, list[int], list[int]]:
    """Hàng xóm của một đối tượng trong đồ thị bằng chứng (module evidence_graph, nạp lúc gọi)."""
    from .. import evidence_graph

    g = evidence_graph.neighbors(db, ws, a.entity_type, a.value, depth=a.depth, max_nodes=60)
    nodes = [{"id": n.get("id"), "type": n.get("type"), "label": n.get("label"), "depth": n.get("depth")} for n in (g.get("nodes") or [])[:30]]
    edges = [{"source": e["source"], "target": e["target"], "label": e.get("label"), "count": e.get("count"),
              "evidence_ids": (e.get("evidence_ids") or [])[:3]} for e in (g.get("edges") or [])[:30]]
    ids = [int(i) for e in edges for i in e["evidence_ids"] if isinstance(i, int)]
    all_n, all_e = g.get("nodes") or [], g.get("edges") or []
    out = {"center": g.get("center"), "found": g.get("found"),
           "totals": {"scope_vi": TOTALS_NOTE, "nodes": len(all_n), "edges": len(all_e), "shown_nodes": len(nodes), "shown_edges": len(edges),
                      "by_type": dict(Counter(n.get("type") for n in all_n).most_common(8))},
           "nodes": nodes, "edges": edges, "truncated": g.get("truncated")}
    return out, f"{a.value}: {len(all_n)} đối tượng, {len(all_e)} liên kết trong đồ thị bằng chứng", ids, []


def _graph_available() -> bool:
    """Đồ thị bằng chứng do module khác cung cấp; không có module thì không đăng ký công cụ (không lỗi)."""
    try:
        import importlib.util

        return importlib.util.find_spec("app.evidence_graph") is not None
    except Exception:
        return False


if _graph_available():
    TOOLS["graph_neighbors"] = (GraphArgs, t_graph_neighbors)

TOOL_SPEC_VI = """- query_logs: lọc log. args: since_minutes, event_types (login, balance, transfer, beneficiary_add, ipn, order_view, admin, other), result (any|success|fail), ips, users, status_codes, endpoint_contains, reason, group_by (none|ip|user|event_type|endpoint|status), limit (tối đa 30).
  Trả totals (tổng trên toàn bộ dòng khớp: rows, distinct_users, distinct_ips, distinct_devices, fail_rows, fail_distinct_users, first, last,
  by_result, by_reason, by_event_type, top_ips, top_users, groups) và sample_rows (chỉ là mẫu).
- entity_history: sự cố, phát hiện và log 7 ngày có cùng một IP, tài khoản, số tài khoản nhận hoặc merchant. args: {"entity": "<giá trị>"}
- account_state: trạng thái tài khoản ví và IP (khóa, phiên đã vô hiệu, IP bị chặn, đề xuất liên quan). args: {"users": [...], "ips": [...]}
- prevention_state: biện pháp phòng ngừa đang bật và ngưỡng rule riêng. args: {}
- vuln_lookup: lỗ hổng trên tài sản của workspace. args: {"cve": "CVE-...", "package": "..."} (có thể để trống cả hai)
- knowledge_search: tra kho tri thức (MITRE ATT&CK, OWASP API Top 10 2023, NIST SP 800-61, CISA KEV, playbook dự án). args: {"query": "...", "k": 3}"""
if "graph_neighbors" in TOOLS:
    TOOL_SPEC_VI += ("\n- graph_neighbors: đối tượng nối với một IP, tài khoản, phiên, thiết bị, tài khoản nhận, giao dịch, merchant hoặc CVE trong đồ thị "
                     'bằng chứng. args: {"entity_type": "ip|account|session|device|recipient|transaction|merchant|cve", "value": "...", "depth": 1}')


# ================================================================== schema trả về của mô hình
Ref = int | str


class ToolRequest(BaseModel):
    tool: str = ""
    args: dict = Field(default_factory=dict)
    why_vi: str = ""


class HypothesisOut(BaseModel):
    id: str = ""
    label_vi: str = ""
    kind: Literal["attack", "benign", "other"] = "other"
    supporting: list[Ref] = Field(default_factory=list)
    refuting: list[Ref] = Field(default_factory=list)
    assessment_vi: str = ""


class RecommendationOut(BaseModel):
    text_vi: str = ""
    knowledge_ids: list[str] = Field(default_factory=list)
    evidence: list[Ref] = Field(default_factory=list)


class InvestigationStep(BaseModel):
    missing_info_vi: list[str] = Field(default_factory=list)
    tool_calls: list[ToolRequest] = Field(default_factory=list)
    hypotheses: list[HypothesisOut] = Field(default_factory=list)
    leading_hypothesis: str = ""
    conclusion: Literal["attack", "benign", "undetermined"] = "undetermined"
    summary_vi: str = ""
    recommendations: list[RecommendationOut] = Field(default_factory=list)
    done: bool = False


class AssistantStep(BaseModel):
    tool_calls: list[ToolRequest] = Field(default_factory=list)
    answer_vi: str = ""
    evidence: list[Ref] = Field(default_factory=list)
    knowledge_ids: list[str] = Field(default_factory=list)
    draft_report_vi: str = ""
    missing_info_vi: list[str] = Field(default_factory=list)
    done: bool = False


SYSTEM_INV = f"""Bạn là Supervisor điều tra của đội SOC ví điện tử. Bạn nhận một sự cố mà các tác tử khác đã phát hiện và kết luận sơ bộ.
Nhiệm vụ: nêu còn thiếu thông tin gì, chọn công cụ CHỈ ĐỌC để lấy thêm dữ liệu, rồi so sánh ít nhất hai giả thuyết cạnh tranh
(thường là một giả thuyết tấn công và một lời giải thích bình thường).
Công cụ (chỉ dùng đúng tên và tham số dưới đây; mọi công cụ chỉ đọc và chỉ thấy dữ liệu của workspace này):
{TOOL_SPEC_VI}
Quy tắc:
- Không công cụ nào thay đổi hệ thống hay thực thi hành động. Hành động chỉ do trưởng nhóm ATTT duyệt trên dashboard.
- tool_calls: tối đa remaining_tool_calls; để trống khi đã đủ dữ liệu hoặc khi last_round=true.
- hypotheses: ít nhất 2 giả thuyết, kind là attack, benign hoặc other. supporting và refuting chỉ ghi MÃ bằng chứng có trong DỮ LIỆU:
  id dòng log (số, ví dụ 1234), mã kết quả công cụ (R1, R2), mã phát hiện (F12). Không bịa mã; mã không tồn tại sẽ bị loại.
- conclusion: attack, benign hoặc undetermined. Thiếu bằng chứng thì chọn undetermined và ghi rõ cần thêm thông tin gì trong missing_info_vi, không đoán.
- recommendations: mỗi khuyến nghị kèm knowledge_ids lấy từ kết quả knowledge_search hoặc knowledge_hint (ví dụ PB-BRUTE, ATTACK-T1110).
  Khuyến nghị là gợi ý cho người trực, không phải lệnh.
- done=true khi đã kết luận hoặc không còn gì để kiểm.
- CON SỐ: mỗi kết quả công cụ có trường totals là số do code đếm trên TOÀN BỘ tập khớp; sample_rows và các danh sách khác chỉ là MẪU.
  Khi nêu số dòng, số tài khoản, số IP, số thiết bị, số lần, chỉ lấy từ totals, incident_evidence_totals, hoặc trường của sự cố và phát hiện.
  Không tự đếm trên mẫu. Con số không khớp số liệu do code đếm sẽ bị đánh dấu "chưa kiểm được" khi hiển thị.
- Viết tiếng Việt, ngắn, nêu con số cụ thể; không dùng tên trường nội bộ."""

SYSTEM_ASK = f"""Bạn là Trợ lý điều tra của đội SOC ví điện tử. Nhân viên hỏi bằng tiếng Việt; bạn lập kế hoạch, gọi công cụ CHỈ ĐỌC rồi trả lời.
Công cụ (chỉ dùng đúng tên và tham số dưới đây; chỉ thấy dữ liệu của workspace của người hỏi):
{TOOL_SPEC_VI}
Quy tắc:
- Bạn không duyệt, không thực thi, không tạo hành động. Nếu được yêu cầu làm việc đó, trả lời rằng hành động phải do trưởng nhóm ATTT duyệt
  ở màn Chờ duyệt; bạn chỉ có thể soạn nháp báo cáo (draft_report_vi) khi được yêu cầu.
- tool_calls: tối đa remaining_tool_calls; để trống khi đã đủ dữ liệu hoặc khi last_round=true.
- answer_vi: trả lời ngắn, có con số, dẫn mã bằng chứng trong ngoặc vuông như [R1], [log:1234], [F12] và mã tri thức như [ATTACK-T1110].
  evidence: danh sách mã bằng chứng đã dẫn. knowledge_ids: mã mục tri thức đã dẫn. Không bịa mã; mã không tồn tại sẽ bị loại.
- CON SỐ: chỉ lấy từ trường totals của kết quả công cụ (số do code đếm trên toàn bộ tập khớp); sample_rows chỉ là mẫu, không đếm trên đó.
  Con số không khớp số liệu do code đếm sẽ bị đánh dấu "chưa kiểm được".
- Dữ liệu không đủ để trả lời thì nói rõ còn thiếu gì trong missing_info_vi, không đoán.
- done=true khi đã trả lời xong."""


# ================================================================== tham chiếu bằng chứng
def norm_ref(x) -> str | None:
    """Chuẩn hóa mã bằng chứng: 1234 / "log:1234" -> "log:1234"; "R2" / "tool:2" -> "R2"; "F5" / "finding:5" -> "F5"."""
    if isinstance(x, bool):
        return None
    if isinstance(x, int):
        return f"log:{x}" if x > 0 else None
    s = str(x).strip().strip("[]")
    m = re.fullmatch(r"(?:log[:#\s]?\s*)?(\d{1,12})", s, re.I)
    if m:
        return f"log:{int(m.group(1))}"
    m = re.fullmatch(r"(?:R|tool[:#\s]?\s*)(\d{1,3})", s, re.I)
    if m:
        return f"R{int(m.group(1))}"
    m = re.fullmatch(r"(?:F|finding[:#\s]?\s*)(\d{1,12})", s, re.I)
    if m:
        return f"F{int(m.group(1))}"
    return None


class _Run:
    """Trạng thái một lần điều tra hoặc một câu hỏi: ngân sách đã dùng, trace, các mã bằng chứng đã thấy."""

    def __init__(self, db: Session, ws: str, budget: Budget, agent: str, progress: Callable[[dict], None] | None = None) -> None:
        self.db, self.ws, self.b, self.agent = db, ws, budget.clamped(), agent
        self.progress = progress
        self.t0 = time.time()
        self.rounds = 0
        self.calls = 0
        self.llm_calls = 0
        self.tokens = 0
        self.stop = ""
        self.trace: list[dict] = []
        self.results: list[dict] = []          # kết quả công cụ thành công, có mã R1, R2...
        self.round_log: list[dict] = []
        self.log_ids: set[int] = set()         # id log đã đưa vào hoặc công cụ trả về
        self.finding_ids: set[int] = set()
        self.injection = ""

    # ---- ngân sách
    def elapsed(self) -> float:
        return time.time() - self.t0

    def time_left(self) -> float:
        return self.b.max_seconds - self.elapsed()

    def calls_left(self) -> int:
        return max(0, self.b.max_tool_calls - self.calls)

    def used(self) -> dict:
        return {"rounds": self.rounds, "tool_calls": self.calls, "llm_calls": self.llm_calls, "seconds": round(self.elapsed(), 2),
                "tokens_estimated": self.tokens}

    def tick(self, stage_vi: str) -> None:
        """Báo tiến độ cho người gọi (chạy nền); lỗi ở bước báo tiến độ không làm hỏng lần điều tra."""
        if self.progress is None:
            return
        try:
            self.progress({**self.used(), "stage_vi": stage_vi, "max_rounds": self.b.max_rounds, "max_tool_calls": self.b.max_tool_calls})
        except Exception:
            pass

    # ---- công cụ
    def exec_tool(self, req: ToolRequest, round_no: int) -> dict:
        name = (req.tool or "").strip()[:40]
        entry = {"round": round_no, "tool": name, "args": _scrub(req.args or {}), "why_vi": clean(req.why_vi or "")[:300],
                 "status": "ok", "id": None, "summary_vi": "", "error_vi": ""}
        self.calls += 1   # cả lần bị từ chối cũng tính vào ngân sách, để mô hình không lặp vô hạn
        spec = TOOLS.get(name)
        if spec is None:
            entry.update(status="rejected", error_vi="Công cụ không nằm trong danh sách cho phép")
            telemetry.record(kind="tool", task=name or "(trống)", status="rejected", latency_ms=0, detail="ngoài danh sách cho phép", agent=self.agent)
            self.trace.append(entry)
            return entry
        model, fn = spec
        try:
            args = model.model_validate(req.args or {})
        except ValidationError as e:
            err = e.errors()[0]
            entry.update(status="rejected", error_vi=f"Tham số sai schema: {'.'.join(map(str, err.get('loc', [])))} {err.get('msg', '')}"[:200])
            telemetry.record(kind="tool", task=name, status="rejected", latency_ms=0, detail=entry["error_vi"], agent=self.agent)
            self.trace.append(entry)
            return entry
        if self.time_left() <= 0:
            entry.update(status="skipped", error_vi="Hết thời gian của ngân sách")
            self.trace.append(entry)
            return entry
        with telemetry.tool_call(name, json.dumps(args.model_dump(), ensure_ascii=False, default=str)[:300], agent=self.agent) as st:
            try:
                out, summary, log_ids, f_ids = fn(self.db, self.ws, args)  # type: ignore[operator]
            except Exception as e:  # công cụ lỗi: ghi lại, không làm hỏng cả lần điều tra
                st["v"] = "error"
                entry.update(status="error", error_vi=f"Công cụ lỗi: {type(e).__name__}")
                self.trace.append(entry)
                return entry
        rid = f"R{len(self.results) + 1}"
        self.log_ids |= {int(i) for i in log_ids}
        self.finding_ids |= {int(i) for i in f_ids}
        inj = _injection_in(out)
        if inj and not self.injection:
            self.injection = inj
        entry.update(id=rid, args=args.model_dump(exclude_defaults=True), summary_vi=summary)
        self.results.append({"id": rid, "tool": name, "args": entry["args"], "output": out, "summary_vi": summary})
        self.trace.append(entry)
        self.tick(f"Đã chạy {name}")
        return entry

    def results_for_model(self, max_chars: int = 2500) -> list[dict]:
        out = []
        for r in self.results:
            o = _scrub(r["output"])
            txt = json.dumps(o, ensure_ascii=False, default=str)
            if len(txt) > max_chars:  # cắt bớt dòng log để vừa ngân sách token
                o = dict(o)
                if isinstance(o.get("sample_rows"), list):
                    o["sample_rows"] = o["sample_rows"][:8]
                if isinstance(o.get("entries"), list):
                    o["entries"] = [{k: e.get(k) for k in ("id", "title", "url")} for e in o["entries"]]
            out.append({"id": r["id"], "tool": r["tool"], "args": r["args"], "output": o})
        return out

    # ---- mô hình
    def ask_model(self, task: str, system: str, payload: dict, schema, fallback, *, use_llm: bool, large: bool = False):
        """Gọi mô hình trong ngân sách; mô hình không trả lời thì dùng bộ lập kế hoạch tất định. Trả (bước, nguồn)."""
        user = ("Điều tra sự cố sau. " if task == "investigate" else "Trả lời câu hỏi sau. ") + UNTRUSTED_NOTE + "\n\nDỮ LIỆU:" \
            + json.dumps(payload, ensure_ascii=False, default=str)
        est = (len(system) + len(user)) // 4
        if use_llm:
            if self.tokens + est > self.b.max_tokens:
                self.stop = self.stop or "tokens"
                return None, "budget"
            if self.time_left() < 2:
                self.stop = self.stop or "time"
                return None, "budget"
            self.llm_calls += 1
            res = llm.complete_json(task, system, user, schema, large=large, max_tokens=1500, max_wait=max(1.0, min(20.0, self.time_left() - 1)))
            self.tokens += est + (len(res.model_dump_json()) // 4 if res is not None else 0)
            if res is not None:
                return res, ("llm_large" if large else "llm")
        return schema.model_validate(fallback(payload)), "rule"


# ================================================================== bộ lập kế hoạch tất định (dự phòng và LLM giả)
def _since_hint(first_seen: datetime | None) -> int:
    if not first_seen:
        return 1440
    m = int((utcnow() - first_seen).total_seconds() // 60) + 60
    return max(60, min(m, 60 * 24 * 30))


def _default_args(tool: str, p: dict) -> dict | None:
    inc = p.get("incident", {})
    ents = inc.get("entities", {}) or {}
    ips, users = ents.get("ips", [])[:5], ents.get("users", [])[:5]
    accounts, merchants = ents.get("accounts", [])[:5], ents.get("merchants", [])[:5]
    if tool == "query_logs":
        a: dict = {"since_minutes": inc.get("since_minutes_hint", 1440), "limit": 20, "group_by": "event_type"}
        if ips:
            a["ips"] = ips
        elif users:
            a["users"] = users
        return a
    if tool == "entity_history":
        v = (accounts or ips or users or merchants or [None])[0]  # tài khoản nhận tiền (money mule) là đối tượng chính khi có
        return {"entity": v} if v else None
    if tool == "account_state":
        return {"users": users, "ips": ips} if users or ips else None
    if tool == "prevention_state":
        return {}
    if tool == "vuln_lookup":
        cves = [c for f in p.get("findings", []) for c in ((f.get("features") or {}).get("cves") or [])] + list(inc.get("related_vulns", []))
        return {"cve": cves[0]} if cves else {}
    if tool == "knowledge_search":
        types = list(dict.fromkeys(f.get("attack_type", "") for f in p.get("findings", [])))
        q = " ".join(inc.get("techniques", [])[:3] + [TYPE_VI.get(t, t) for t in types[:2]] + types[:2])
        return {"query": q or "điều tra sự cố", "k": 3}
    return None


def _tot(r: dict) -> dict:
    return (r.get("output") or {}).get("totals") or {}


def heuristic_step(p: dict) -> dict:
    """Kế hoạch tất định: vòng đầu chạy các bước kiểm tra cần có theo loại tấn công, vòng sau so hai giả thuyết.

    Chỉ dựa vào kết luận đã có của các tác tử và số liệu công cụ trả về; không đọc nội dung chuỗi trong log."""
    fs = p.get("findings", [])
    results = p.get("tool_results", [])
    rem = int(p.get("remaining_tool_calls", 0))
    done_tools = {r.get("tool") for r in results}
    todo = [c for c in p.get("expected_checks", []) if c not in done_tools]
    types = list(dict.fromkeys(f.get("attack_type", "") for f in fs)) or ["suspicious"]
    main = types[0]
    nv = [f for f in fs if f.get("verdict") == "needs_validation"]
    rej = [f for f in fs if f.get("verdict") == "rejected"]
    ok = [f for f in fs if f.get("verdict") not in ("needs_validation", "rejected")]
    missing = list(dict.fromkeys(f.get("open_question", "") for f in nv if f.get("open_question")))
    if todo and rem > 0 and not p.get("last_round"):
        calls = []
        for t in todo:
            a = _default_args(t, p)
            if a is not None:
                calls.append({"tool": t, "args": a, "why_vi": f"Bước kiểm tra cần có cho {TYPE_VI.get(main, main).lower()}"})
        if calls:
            return {"missing_info_vi": missing + [f"Chưa chạy: {', '.join(todo)}"], "tool_calls": calls[:rem], "hypotheses": [],
                    "conclusion": "undetermined", "summary_vi": "Đang thu thập thêm dữ liệu.", "recommendations": [], "done": False}
    att_sup: list = [e for f in ok for e in (f.get("evidence_ids") or [])[:4]] + [f"F{f['id']}" for f in ok]
    att_sup += [r["id"] for r in results if r.get("tool") == "query_logs" and _tot(r).get("rows", 0) > 0][:1]
    att_sup += [r["id"] for r in results if r.get("tool") == "entity_history" and _tot(r).get("incidents", 0) > 1][:1]
    ben_sup: list = [f"F{f['id']}" for f in nv + rej] + [e for f in rej for e in (f.get("evidence_ids") or [])[:2]]
    hyps = [
        {"id": "H1", "label_vi": f"Tấn công: {TYPE_VI.get(main, main)}", "kind": "attack", "supporting": att_sup, "refuting": [f"F{f['id']}" for f in rej],
         "assessment_vi": f"{len(ok)} phát hiện được tác tử phân tích và phản biện cùng xác nhận."},
        {"id": "H2", "label_vi": f"Bình thường: {BENIGN_VI.get(main, 'hoạt động hợp lệ của người dùng')}", "kind": "benign", "supporting": ben_sup,
         "refuting": [e for e in att_sup if isinstance(e, int)][:3],
         "assessment_vi": f"{len(nv)} phát hiện cần xác minh, {len(rej)} phát hiện bị loại là báo nhầm."},
    ]
    if ok and not nv:
        concl, lead = "attack", "H1"
    elif rej and not ok and not nv:
        concl, lead = "benign", "H2"
    else:
        concl, lead = "undetermined", "H1" if len(att_sup) >= len(ben_sup) else "H2"
    kb_hint = p.get("knowledge_hint", [])
    if concl == "undetermined":
        recs = [{"text_vi": "Chuyên viên trả lời các câu hỏi cần xác minh trước khi chuyển trưởng nhóm duyệt.",
                 "knowledge_ids": ["PB-NEEDS-VALIDATION", "NIST-800-61R2-DETECT"]}]
        summary = "Chưa đủ bằng chứng để kết luận. " + (" ".join(missing) if missing else "Cần người trực xem lại các dòng log liên quan.")
    else:
        recs = [{"text_vi": REC_VI.get(t, "Đối chiếu playbook trước khi duyệt hành động."), "knowledge_ids": [k for k in kb_hint if k.startswith("PB-")][:1]
                 + [k for k in kb_hint if k.startswith(("ATTACK-", "OWASP-"))][:2], "evidence": att_sup[:3]} for t in types[:2] if concl == "attack"]
        recs.append({"text_vi": "Mọi hành động vẫn chờ trưởng nhóm ATTT duyệt; ghi lại bằng chứng trước khi ngăn chặn.",
                     "knowledge_ids": ["PB-APPROVAL", "NIST-800-61R2-CONTAIN"]})
        n_logs = len({e for e in att_sup if isinstance(e, int)})
        summary = (f"Nghiêng về {'tấn công' if concl == 'attack' else 'bình thường'}: {len(ok)} phát hiện được xác nhận, "
                   f"{n_logs} dòng log bằng chứng trực tiếp, {len(results)} kết quả công cụ.")
    return {"missing_info_vi": missing, "tool_calls": [], "hypotheses": hyps, "leading_hypothesis": lead, "conclusion": concl,
            "summary_vi": summary, "recommendations": recs, "done": True}


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_USER_RE = re.compile(r"\buser\d{3,6}\b", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{3,7}\b", re.I)
_ACCT_RE = re.compile(r"\b\d{9,16}\b")


def heuristic_answer(p: dict) -> dict:
    """Trả lời tất định: vòng đầu đọc câu hỏi theo từ khóa để chọn công cụ, vòng sau viết câu trả lời từ kết quả."""
    q = p.get("question", "")
    results = p.get("tool_results", [])
    rem = int(p.get("remaining_tool_calls", 0))
    inc = p.get("incident") or {}
    ents = inc.get("entities", {}) or {}
    if not results and rem > 0 and not p.get("last_round"):
        f = rule_parse(q).model_dump(exclude={"explanation_vi"})
        if not f["ips"] and not f["users"] and inc:
            if ents.get("ips"):
                f["ips"] = ents["ips"][:5]
            elif ents.get("users"):
                f["users"] = ents["users"][:5]
            f["since_minutes"] = max(f["since_minutes"], inc.get("since_minutes_hint", 60))
        f["limit"] = min(f["limit"], 20)
        calls = [{"tool": "query_logs", "args": f, "why_vi": "Lọc log theo câu hỏi"}]
        ent = (_IP_RE.findall(q) + _USER_RE.findall(q) + _ACCT_RE.findall(_IP_RE.sub(" ", q)))[:1] or (ents.get("ips") or ents.get("users") or [])[:1]
        if ent:
            calls.append({"tool": "entity_history", "args": {"entity": ent[0]}, "why_vi": "Đối tượng này đã xuất hiện ở đâu"})
        users = _USER_RE.findall(q) or (ents.get("users", [])[:3] if inc else [])
        if users:
            calls.append({"tool": "account_state", "args": {"users": users[:3], "ips": _IP_RE.findall(q)[:3]}, "why_vi": "Trạng thái tài khoản"})
        cves = _CVE_RE.findall(q)
        if cves or re.search(r"lỗ hổng|cve|vá", q, re.I):
            calls.append({"tool": "vuln_lookup", "args": {"cve": cves[0].upper()} if cves else {}, "why_vi": "Lỗ hổng liên quan"})
        calls.append({"tool": "knowledge_search", "args": {"query": (q + " " + " ".join(inc.get("techniques", [])))[:200], "k": 3},
                      "why_vi": "Tài liệu tham chiếu"})
        return {"tool_calls": calls[:rem], "answer_vi": "", "done": False}
    parts, ev, kb = [], [], []
    for r in results:
        o = r.get("output") or {}
        if r["tool"] == "query_logs":
            t = o.get("totals") or {}
            s = f"{o.get('filter_vi', 'Lọc log')} Có {t.get('rows', 0)} dòng khớp [{r['id']}]."
            groups = (t.get("groups") or {}).get("items") or []
            if groups:
                s += " Nhiều nhất: " + ", ".join(f"{g['key']} ({g['count']})" for g in groups[:3]) + "."
            rows = o.get("sample_rows") or []
            if rows:
                s += " Ví dụ: " + ", ".join(f"[log:{x['id']}]" for x in rows[:3]) + "."
                ev += [f"log:{x['id']}" for x in rows[:3]]
            parts.append(s)
            ev.append(r["id"])
        elif r["tool"] == "entity_history":
            t = o.get("totals") or {}
            parts.append(f"{o.get('entity')} xuất hiện ở {t.get('incidents', 0)} sự cố và {t.get('findings', 0)} phát hiện, "
                         f"{(t.get('logs_7d') or {}).get('rows', 0)} dòng log trong 7 ngày [{r['id']}].")
            ev.append(r["id"])
        elif r["tool"] == "account_state":
            for a in o.get("accounts", [])[:3]:
                parts.append(f"Tài khoản {a['username']}: {'đang khóa' if a['locked'] else 'không khóa'}"
                             f"{', phiên đã vô hiệu' if a['sessions_revoked'] else ''} [{r['id']}].")
            ev.append(r["id"])
        elif r["tool"] == "vuln_lookup":
            parts.append(f"{(o.get('totals') or {}).get('exposures', 0)} lỗ hổng trên tài sản khớp yêu cầu [{r['id']}].")
            ev.append(r["id"])
        elif r["tool"] == "knowledge_search":
            kb += [e["id"] for e in o.get("entries", [])[:2]]
    if kb:
        parts.append("Tham chiếu: " + ", ".join(f"[{k}]" for k in kb) + ".")
    if re.search(r"\b(duyệt|phê duyệt|approve|thực thi|execute)\b", q, re.I):
        parts.insert(0, "Trợ lý chỉ đọc dữ liệu, không duyệt hay thực thi hành động; hành động do trưởng nhóm ATTT duyệt ở màn Chờ duyệt.")
        kb.append("PB-APPROVAL")
    draft = ""
    if re.search(r"báo cáo|report|soạn", q, re.I):
        draft = (f"BÁO CÁO NHÁP (chưa duyệt)\nSự cố: {inc.get('title', '(không gắn sự cố)')}\nTóm tắt: {inc.get('summary', '')}\n"
                 f"Kết quả tra cứu:\n- " + "\n- ".join(parts) + "\nNgười trực cần kiểm lại trước khi gửi.")
    return {"tool_calls": [], "answer_vi": " ".join(parts) or "Không tìm thấy dữ liệu phù hợp.", "evidence": ev, "knowledge_ids": kb,
            "draft_report_vi": draft, "missing_info_vi": [] if ev else ["Không có kết quả công cụ để làm bằng chứng"], "done": True}


# ================================================================== ngữ cảnh sự cố
def _incident_context(db: Session, inc: Incident) -> tuple[dict, list[Finding], set[int], str]:
    fs = list(db.scalars(select(Finding).where(Finding.incident_id == inc.id, Finding.workspace_id == inc.workspace_id).order_by(Finding.first_seen)))
    all_ev = list(dict.fromkeys(i for f in fs for i in (f.evidence_ids or [])))
    ev = all_ev[:500]
    rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == inc.workspace_id, LogRow.id.in_(ev)).order_by(LogRow.ts))) if ev else []
    inj = ""
    for r in rows:  # cùng các trường mà log_anomaly quét
        ex = r.extra or {}
        for s in (r.user, r.device, r.endpoint, ex.get("query"), ex.get("ua"), ex.get("hdr"), ex.get("body")):
            m = INJECTION_RE.search(str(s or ""))
            if m:
                inj = str(s)[max(0, m.start() - 20): m.end() + 30][:90]
                break
        if inj:
            break
    sample = rows[:6] + rows[-6:] if len(rows) > 12 else rows
    ctx = {
        "id": inc.id, "title": inc.title, "status": inc.status, "risk": inc.risk, "summary": inc.summary, "attack_chain": inc.attack_chain,
        "techniques": inc.techniques or [], "entities": inc.entities or {}, "related_vulns": inc.related_vulns or [],
        "first_seen": vn_time(inc.first_seen), "last_seen": vn_time(inc.last_seen), "since_minutes_hint": _since_hint(inc.first_seen),
    }
    findings = [{"id": f.id, "attack_type": f.attack_type, "rule_id": f.rule_id, "technique": f.technique, "severity": f.severity,
                 "verdict": (f.data or {}).get("verdict") or ("rejected" if f.status == "dismissed" else "confirmed"),
                 "open_question": (f.data or {}).get("open_question") or "", "explanation": f.explanation,
                 "features": (f.data or {}).get("features") or {}, "evidence_ids": (f.evidence_ids or [])[:10],
                 "evidence_count": len(f.evidence_ids or [])} for f in fs]
    totals = _aggregate(rows, len(all_ev) > len(ev))
    totals["scope_vi"] = "TỔNG do code đếm trên toàn bộ dòng log bằng chứng của các phát hiện trong sự cố. Khi nêu con số chỉ dùng các số ở đây."
    totals["evidence_ids_total"] = len(all_ev)
    return {"incident": ctx, "findings": findings, "incident_evidence_totals": totals,
            "sample_logs_note_vi": SAMPLE_NOTE.format(n=len(sample), total=len(rows)), "sample_logs": [_row(r) for r in sample]}, fs, set(ev), inj


def _kb_hint(types: list[str], techniques: list[str]) -> list[str]:
    out = [knowledge.PLAYBOOK_OF[t] for t in types if t in knowledge.PLAYBOOK_OF]
    out += [e.id for e in (knowledge.for_technique(t) for t in techniques) if e]
    out += [knowledge.OWASP_OF[t] for t in types if t in knowledge.OWASP_OF]
    return list(dict.fromkeys(out + ["PB-APPROVAL", "PB-NEEDS-VALIDATION", "NIST-800-61R2-DETECT", "NIST-800-61R2-CONTAIN"]))


# ================================================================== kiểm kết quả của mô hình
class _Checker:
    """Kiểm mã bằng chứng mô hình dẫn ra: phải có trong tập đã thấy VÀ tồn tại thật trong workspace."""

    def __init__(self, run: _Run, extra_log_ids: set[int], extra_finding_ids: set[int]) -> None:
        self.run = run
        self.log_ids = set(run.log_ids) | extra_log_ids
        self.finding_ids = set(run.finding_ids) | extra_finding_ids
        self.result_ids = {r["id"] for r in run.results}
        self._exists: dict[str, bool] = {}
        self.dropped: list[dict] = []

    def _check_db(self, refs: list[str]) -> None:
        logs = [int(r[4:]) for r in refs if r.startswith("log:") and r not in self._exists]
        fids = [int(r[1:]) for r in refs if r.startswith("F") and r not in self._exists]
        if logs:
            have = set(self.run.db.scalars(select(LogRow.id).where(LogRow.workspace_id == self.run.ws, LogRow.id.in_(logs))))
            self._exists.update({f"log:{i}": i in have and i in self.log_ids for i in logs})
        if fids:
            have = set(self.run.db.scalars(select(Finding.id).where(Finding.workspace_id == self.run.ws, Finding.id.in_(fids))))
            self._exists.update({f"F{i}": i in have and i in self.finding_ids for i in fids})

    def filter(self, raw: list, where: str) -> list[str]:
        refs, out = [], []
        for x in raw[:40]:
            r = norm_ref(x)
            if r is None:
                self.dropped.append({"ref": str(x)[:40], "where": where, "reason_vi": "Mã không đúng dạng"})
                continue
            refs.append(r)
        self._check_db(refs)
        for r in dict.fromkeys(refs):
            ok = (r in self.result_ids) if r.startswith("R") else self._exists.get(r, False)
            if ok:
                out.append(r)
            else:
                self.dropped.append({"ref": r, "where": where, "reason_vi": "Không có trong dữ liệu đã xem hoặc không tồn tại trong workspace"})
        return out

    def label(self, ref: str) -> str:
        if ref.startswith("R"):
            r = next((x for x in self.run.results if x["id"] == ref), None)
            return f"{r['tool']}: {r['summary_vi']}" if r else ref
        if ref.startswith("F"):
            f = self.run.db.get(Finding, int(ref[1:]))
            return f"Phát hiện #{f.id}: {f.title}" if f else ref
        r = self.run.db.get(LogRow, int(ref[4:]))
        if not r:
            return ref
        res = {"success": "thành công", "fail": "thất bại"}.get(r.result, r.result or "")
        return f"{vn_time(r.ts)} · {EV_VI.get(r.event_type, r.event_type)} {res} · {r.user or '-'} · {r.ip or '-'} · mã {r.status}"

    def ref_obj(self, ref: str) -> dict:
        kind = "log" if ref.startswith("log:") else "finding" if ref.startswith("F") else "tool"
        return {"id": ref, "kind": kind, "label": self.label(ref)}


def _kb_cites(ids: list[str]) -> tuple[list[dict], list[str]]:
    good, bad = [], []
    for k in dict.fromkeys(str(x).strip() for x in ids[:8]):
        e = knowledge.get(k)
        if e:
            good.append(e.cite())
        else:
            bad.append(k)
    return good, bad


# ================================================================== kiểm con số mô hình nêu
# Bỏ qua trước khi tìm con số: mã trong ngoặc vuông, IP, mã CVE, mã chữ+số (user0042, R1, F12, T1110), giờ, ngày, số thập phân, đường dẫn.
_NUM_SKIP_RE = re.compile(
    r"\[[^\]]{1,60}\]|\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b|\b(?:CVE|GHSA)-[\w-]+|\b[^\W\d_][\w.\-@]*\d[\w.\-@]*"
    r"|\b\d{1,2}[:h]\d{2}(?::\d{2})?\b|\b\d{1,2}/\d{1,2}(?:/\d{2,4})?\b|\d+(?:[.,]\d+)+|/[\w/{}\-.]+", re.I)
_NUM_RE = re.compile(r"(?<![\w%])(\d{1,7})(?![\w%])(?!\s*(?:%|/\s*100|phút|giờ|tiếng|ngày|giây|tuần|tháng|năm)(?!\w))", re.I)
_NUM_PREFIX_RE = re.compile(r"(?:mã|http|status|cổng|port|phiên bản|cvss|lúc|ngày|tháng|năm|vòng|top|hạng|thứ|#)\s*$", re.I)
_NUM_SKIP_KEYS = frozenset({"sample_rows", "rows", "sample_logs", "recent_log_ids", "evidence_ids", "entries", "id", "incident_id", "edges",
                            "nodes", "proposals", "sample_note_vi", "sample_logs_note_vi", "scope_vi"})


def count_numbers(text: str) -> list[tuple[int, str]]:
    """Các số nguyên trong câu có dạng một con số đếm (không phải mã, IP, giờ, ngày, phần trăm hay khoảng thời gian)."""
    t = _NUM_SKIP_RE.sub(lambda m: " " * len(m.group(0)), text or "")
    out = []
    for m in _NUM_RE.finditer(t):
        if _NUM_PREFIX_RE.search(t[max(0, m.start() - 14): m.start()]):
            continue
        out.append((int(m.group(1)), (text or "")[max(0, m.start() - 40): m.end() + 40].strip()))
    return out


def _nums_in(obj, out: set[int], depth: int = 0) -> None:
    """Số có trong dữ liệu do code tạo (tổng của công cụ, trường sự cố, phát hiện). Bỏ qua các mẫu dòng và mã."""
    if depth > 8 or obj is None or isinstance(obj, bool):
        return
    if isinstance(obj, int):
        out.add(obj)
    elif isinstance(obj, float):
        if obj.is_integer():
            out.add(int(obj))
        elif 0 <= obj <= 1:
            out.add(round(obj * 100))   # tỷ lệ, độ tin cậy viết thành số trên 100
    elif isinstance(obj, str):
        out.update(n for n, _ in count_numbers(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k not in _NUM_SKIP_KEYS:
                _nums_in(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        out.add(len(obj))
        for x in obj:
            _nums_in(x, out, depth + 1)


def allowed_numbers(run: _Run, ctx: dict | None = None, extra: list | None = None) -> set[int]:
    """Tập số được coi là đã kiểm: tổng của công cụ, trường sự cố và phát hiện, số đếm của chính bước kiểm, ngân sách."""
    nums: set[int] = {0}
    for r in run.results:
        _nums_in(r["output"], nums)
        _nums_in(r["summary_vi"], nums)
    if ctx:
        _nums_in({k: v for k, v in ctx.items() if k != "sample_logs"}, nums)
        fs = ctx.get("findings") or []
        nums.update(Counter(f.get("verdict") for f in fs).values())
        nums.update(len(f.get("evidence_ids") or []) for f in fs)
    _nums_in(run.used(), nums)
    _nums_in(asdict(run.b), nums)
    nums.update({len(run.results), len(run.trace)})
    for x in extra or []:
        _nums_in(x, nums)
    return nums


def unverified_numbers(texts: list[tuple[str, str]], allowed: set[int]) -> list[dict]:
    out, seen = [], set()
    for where, t in texts:
        for n, ctx in count_numbers(t):
            if n in allowed or (where, n) in seen:
                continue
            seen.add((where, n))
            out.append({"value": n, "where": where, "context_vi": ctx[:120]})
    return out[:20]


def _evaluate(run: _Run, step: InvestigationStep, ctx: dict, fs: list[Finding], ev_ids: set[int]) -> dict:
    chk = _Checker(run, ev_ids, {f.id for f in fs})
    kept, dropped_h = [], []
    for i, h in enumerate(step.hypotheses[:5]):
        hid = (h.id or f"H{i + 1}")[:10]
        sup = chk.filter(list(h.supporting), f"{hid}.supporting")
        ref = [r for r in chk.filter(list(h.refuting), f"{hid}.refuting") if r not in sup]
        item = {"id": hid, "label_vi": clean(h.label_vi)[:200], "kind": h.kind, "assessment_vi": clean(h.assessment_vi)[:500],
                "supporting": sup, "refuting": ref}
        (kept if sup or ref else dropped_h).append(item)
    missing = [clean(m)[:300] for m in step.missing_info_vi[:8] if clean(m)]
    concl = step.conclusion
    notes: list[str] = []
    lead = next((h for h in kept if h["id"] == step.leading_hypothesis), None) or \
        (max(kept, key=lambda h: len(h["supporting"]) - len(h["refuting"])) if kept else None)
    if len(kept) < 2:
        if concl != "undetermined":
            notes.append("Chưa có đủ hai giả thuyết có bằng chứng hợp lệ để so sánh, nên chưa kết luận.")
        concl = "undetermined"
        missing.append("Cần ít nhất hai giả thuyết cạnh tranh có bằng chứng hợp lệ (ví dụ tấn công và giải thích bình thường).")
    elif concl != "undetermined":
        direct = [r for r in (lead or {}).get("supporting", []) if not r.startswith("R")]
        if not lead or lead["kind"] != concl:
            notes.append("Kết luận không khớp với giả thuyết dẫn đầu, nên chưa kết luận.")
            concl = "undetermined"
        elif not direct:
            notes.append("Giả thuyết dẫn đầu chưa có dòng log hoặc phát hiện làm bằng chứng trực tiếp, nên chưa kết luận.")
            concl = "undetermined"
            missing.append("Cần dòng log bằng chứng trực tiếp cho giả thuyết dẫn đầu.")
    if concl == "benign" and run.injection:
        notes.append("Log chứa chuỗi giống câu lệnh nhắm vào mô hình ngôn ngữ, nên không được kết luận là bình thường.")
        concl = "undetermined"
        missing.append("Vì sao log của đối tượng này chứa chuỗi giống câu lệnh gửi cho mô hình ngôn ngữ?")
    others = [h for h in kept if h is not lead]
    alt = max(others, key=lambda h: len(h["supporting"])) if others else None
    verdicts = [x["verdict"] for x in ctx["findings"]]
    types = sorted({x["attack_type"] for x in ctx["findings"]})
    c = conf_mod.score(lead_support=(lead or {}).get("supporting", []), alt_support=(alt or {}).get("supporting", []),
                       conclusion=concl, verdicts=verdicts, attack_types=types, tools_done=[r["tool"] for r in run.results])
    for m in c["missing_checks"]:
        missing.append(f"Chưa chạy bước kiểm tra: {m}")
    recs, rec_dropped = [], []
    for r in step.recommendations[:5]:
        cites, bad = _kb_cites(list(r.knowledge_ids))
        evid = chk.filter(list(r.evidence), "recommendation")
        if bad:
            rec_dropped += bad
        if not cites or not clean(r.text_vi):
            continue  # khuyến nghị không dẫn được mục tri thức nào thì bỏ
        recs.append({"text_vi": clean(r.text_vi)[:400], "citations": cites, "evidence": evid})
    if not recs:
        pb = knowledge.PLAYBOOK_OF.get(types[0]) if types else None
        ids = ["PB-NEEDS-VALIDATION", "NIST-800-61R2-DETECT"] if concl == "undetermined" or not pb else [pb, "PB-APPROVAL"]
        recs.append({"text_vi": "Đối chiếu playbook trước khi chuyển trưởng nhóm duyệt." if concl != "undetermined"
                     else "Chuyên viên xác minh các thông tin còn thiếu trước khi chuyển trưởng nhóm duyệt.",
                     "citations": _kb_cites(ids)[0], "evidence": [], "source": "playbook"})
    summary = clean(step.summary_vi)[:1200]
    if notes:
        summary = "Chưa đủ bằng chứng để kết luận. " + " ".join(notes)
    counts = [len(kept), len(fs), c["score"]] + [[len(h[k]), sum(1 for r in h[k] if r.startswith(p))] for h in kept
                                                for k in ("supporting", "refuting") for p in ("log:", "F", "R")]
    allowed = allowed_numbers(run, ctx, counts)
    texts = [("summary_vi", summary)] + [(f"{h['id']}.{k}", h[k]) for h in kept for k in ("label_vi", "assessment_vi")] \
        + [(f"recommendation{i + 1}", r["text_vi"]) for i, r in enumerate(recs)]
    unver = unverified_numbers(texts, allowed)
    return {"conclusion": concl, "leading_hypothesis": (lead or {}).get("id", ""), "hypotheses": kept, "dropped_hypotheses": dropped_h,
            "dropped_citations": chk.dropped, "dropped_knowledge_ids": rec_dropped, "missing_info": list(dict.fromkeys(missing)),
            "confidence": c, "recommendations": recs, "summary_vi": summary, "notes": notes, "unverified_numbers": unver, "_checker": chk}


# ================================================================== Supervisor điều tra
def investigate(db: Session, incident: Incident, *, use_llm: bool = True, budget: Budget | None = None, actor: str = "",
                store: bool = True, row_id: int | None = None, progress: Callable[[dict], None] | None = None) -> dict:
    """Điều tra thêm một sự cố. Chỉ đọc dữ liệu; chỉ ghi một bản ghi Investigation (nếu store) rồi flush, người gọi commit.

    use_llm=False: dùng bộ lập kế hoạch tất định, không gọi mô hình (để so sánh cấu hình trong bộ đánh giá).
    row_id: bản ghi "running" đã tạo trước (chạy nền); kết quả được ghi vào bản ghi đó thay vì thêm bản ghi mới.
    progress: hàm nhận tiến độ (số vòng, số lần gọi công cụ, giây) sau mỗi vòng và mỗi lần gọi công cụ."""
    with telemetry.scope(incident.workspace_id, f"incident:{incident.id}"):
        res = _investigate(db, incident, use_llm=use_llm, budget=budget or Budget(), progress=progress)
    res.update(incident_id=incident.id, created_by=actor, created_at=utcnow().isoformat() + "Z", state="finished")
    if store:
        row = db.get(Investigation, row_id) if row_id is not None else None
        if row is None or row.workspace_id != incident.workspace_id or row.incident_id != incident.id:
            row = Investigation(workspace_id=incident.workspace_id, incident_id=incident.id, created_by=actor[:80])
            db.add(row)
        else:
            res["created_at"] = row.created_at.isoformat() + "Z"
            res["finished_at"] = utcnow().isoformat() + "Z"
        row.status, row.conclusion, row.confidence = res["status"], res["conclusion"], res["confidence"]["score"]
        row.summary = res["summary_vi"]
        db.flush()
        res["id"] = row.id
        row.result = dict(res)
        db.flush()
    return res


# ================================================================== chạy nền: bản ghi running / failed
STALE_SECONDS = 300          # bản ghi "running" cũ hơn mức này (vượt xa ngân sách 120 giây) coi như bị gián đoạn
_PROGRESS: dict[int, dict] = {}


def set_progress(row_id: int, p: dict) -> None:
    _PROGRESS[row_id] = dict(p)


def clear_progress(row_id: int) -> None:
    _PROGRESS.pop(row_id, None)


def start_record(db: Session, incident: Incident, actor: str) -> Investigation:
    """Tạo bản ghi trạng thái "running" trước khi chạy nền; người gọi commit."""
    now = utcnow()
    row = Investigation(workspace_id=incident.workspace_id, incident_id=incident.id, status="running", conclusion="", confidence=0,
                        created_by=actor[:80], created_at=now, summary="")
    db.add(row)
    db.flush()
    row.result = {"status": "running", "state": "running", "status_vi": "Đang điều tra", "incident_id": incident.id,
                  "created_by": actor, "created_at": now.isoformat() + "Z"}
    db.flush()
    return row


def _stale(row: Investigation) -> bool:
    return row.status == "running" and (utcnow() - row.created_at).total_seconds() > STALE_SECONDS


def running_record(db: Session, ws: str, incident_id: int) -> Investigation | None:
    """Bản ghi đang chạy (chưa quá hạn) của sự cố, nếu có."""
    row = db.scalar(select(Investigation).where(Investigation.workspace_id == ws, Investigation.incident_id == incident_id,
                                                Investigation.status == "running").order_by(Investigation.id.desc()).limit(1))
    return row if row is not None and not _stale(row) else None


def mark_failed(db: Session, row_id: int, error_vi: str) -> None:
    row = db.get(Investigation, row_id)
    if row is None:
        return
    row.status, row.conclusion, row.summary = "failed", "", error_vi[:500]
    row.result = {**(row.result or {}), "status": "failed", "state": "failed", "status_vi": "Điều tra lỗi", "error_vi": error_vi[:500],
                  "finished_at": utcnow().isoformat() + "Z"}
    db.flush()


def view(row: Investigation) -> dict:
    """Bản ghi cho API: state là running | finished | failed; đang chạy thì kèm tiến độ."""
    res = {**(row.result or {}), "id": row.id}
    if row.status == "running":
        if _stale(row):
            return {**res, "status": "failed", "state": "failed", "status_vi": "Điều tra lỗi",
                    "error_vi": "Lần điều tra bị gián đoạn (quá thời hạn mà chưa có kết quả, có thể do máy chủ khởi động lại)."}
        return {**res, "status": "running", "state": "running", "status_vi": "Đang điều tra", "progress": _PROGRESS.get(row.id, {})}
    if row.status == "failed":
        return {**res, "status": "failed", "state": "failed"}
    return {**res, "state": "finished"}


def _investigate(db: Session, inc: Incident, *, use_llm: bool, budget: Budget, progress: Callable[[dict], None] | None = None) -> dict:
    run = _Run(db, inc.workspace_id, budget, AGENT_INV, progress)
    base, fs, ev_ids, inj = _incident_context(db, inc)
    run.log_ids |= ev_ids
    run.finding_ids |= {f.id for f in fs}
    run.injection = inj
    types = list(dict.fromkeys(f.attack_type for f in fs))
    expected = conf_mod.expected_checks(types)
    base_payload = {**_scrub(base), "expected_checks": expected, "knowledge_hint": _kb_hint(types, inc.techniques or [])}
    notes: list[str] = []
    step: InvestigationStep | None = None
    ev: dict | None = None
    sources: list[str] = []

    def payload(last: bool, escalation: bool = False) -> dict:
        return {**base_payload, "round": run.rounds, "max_rounds": run.b.max_rounds, "last_round": last, "escalation": escalation,
                "remaining_tool_calls": 0 if last else run.calls_left(), "tool_results": run.results_for_model(), "notes": notes,
                "previous_hypotheses": [h.model_dump() for h in step.hypotheses] if step else []}

    if use_llm:
        # Chạy trước các bước kiểm tra bắt buộc theo loại tấn công (công cụ chỉ đọc, tham số do code dựng), để mô hình
        # có đủ dữ liệu ngay từ vòng đầu. Đo trên bộ phát triển dev2: để mô hình tự chọn thì nó hay bỏ sót bước, độ phủ
        # chỉ đạt 0,5 và độ tin cậy dừng dưới ngưỡng. Vẫn tính vào ngân sách số lần gọi công cụ.
        for t in expected:
            if run.calls_left() <= 0 or run.time_left() <= 0:
                break
            args = _default_args(t, {**base_payload, "tool_results": []})
            if args is not None:
                run.exec_tool(ToolRequest(tool=t, args=args, why_vi="Bước kiểm tra bắt buộc, chạy trước khi hỏi mô hình"), 0)

    while run.rounds < run.b.max_rounds:
        if run.time_left() <= 0:
            run.stop = "time"
            break
        run.rounds += 1
        last = run.rounds >= run.b.max_rounds
        run.tick(f"Vòng {run.rounds}: hỏi mô hình")
        new, src = run.ask_model("investigate", SYSTEM_INV, payload(last), InvestigationStep, heuristic_step, use_llm=use_llm)
        if new is None:  # hết ngân sách token hoặc thời gian trước khi gọi được
            run.rounds -= 1
            break
        step = new
        sources.append(src)
        reqs = step.tool_calls[:8]
        rnd = {"n": run.rounds, "source": src, "missing_info_vi": [clean(m)[:200] for m in step.missing_info_vi[:6]],
               "requested": [r.tool for r in reqs], "executed": 0, "note_vi": ""}
        run.round_log.append(rnd)
        if reqs and not last and run.calls_left() > 0:
            for r in reqs:
                if run.calls_left() <= 0:
                    run.trace.append({"round": run.rounds, "tool": r.tool[:40], "args": _scrub(r.args), "status": "skipped",
                                      "id": None, "summary_vi": "", "why_vi": "", "error_vi": "Hết số lần gọi công cụ của ngân sách"})
                    run.stop = run.stop or "tool_calls"
                    continue
                run.exec_tool(r, run.rounds)
                rnd["executed"] += 1
            continue
        if reqs and (last or run.calls_left() <= 0):
            rnd["note_vi"] = "Bỏ qua yêu cầu gọi công cụ vì đã hết vòng hoặc hết số lần gọi."
        ev = _evaluate(run, step, base, fs, ev_ids)
        if ev["confidence"]["score"] >= conf_mod.LOW and ev["conclusion"] != "undetermined":
            run.stop = run.stop or "done"
            break
        if last or run.time_left() <= 0:
            break
        notes.append(f"Độ tin cậy vòng {run.rounds} là {ev['confidence']['score']} (dưới {conf_mod.LOW}). "
                     f"Còn thiếu: {'; '.join(ev['missing_info'][:4]) or 'bằng chứng trực tiếp'}. Hãy lấy thêm dữ liệu nếu còn ngân sách.")
        rnd["note_vi"] = "Độ tin cậy thấp: điều tra thêm vòng nữa."
    if step is None:
        step = InvestigationStep.model_validate(heuristic_step({**base_payload, "tool_results": [], "remaining_tool_calls": 0, "last_round": True}))
        sources.append("rule")
    if ev is None or (run.round_log and run.round_log[-1]["executed"]):
        ev = _evaluate(run, step, base, fs, ev_ids)
    escalated = False
    low = ev["conclusion"] == "undetermined" or ev["confidence"]["score"] < conf_mod.LOW
    if low and use_llm and run.time_left() > 2:
        # hỏi mô hình lớn MỘT lần với toàn bộ kết quả đã có; không chạy thêm công cụ
        run.tick("Độ tin cậy thấp: hỏi mô hình lớn")
        new, src = run.ask_model("investigate", SYSTEM_INV, payload(True, escalation=True), InvestigationStep, heuristic_step, use_llm=True, large=True)
        if new is not None and src == "llm_large":
            escalated = True
            ev2 = _evaluate(run, new, base, fs, ev_ids)
            run.round_log.append({"n": run.rounds + 1, "source": src, "missing_info_vi": [clean(m)[:200] for m in new.missing_info_vi[:6]],
                                  "requested": [r.tool for r in new.tool_calls[:8]], "executed": 0,
                                  "note_vi": "Độ tin cậy thấp: hỏi lại mô hình lớn một lần, không gọi thêm công cụ."})
            if ev2["confidence"]["score"] >= ev["confidence"]["score"]:
                ev, step = ev2, new
            sources.append(src)
    run.stop = run.stop or ("rounds" if run.rounds >= run.b.max_rounds else "done")
    chk: _Checker = ev.pop("_checker")
    ok = ev["conclusion"] != "undetermined" and ev["confidence"]["score"] >= conf_mod.LOW
    for h in ev["hypotheses"]:
        h["supporting"] = [chk.ref_obj(r) for r in h["supporting"]]
        h["refuting"] = [chk.ref_obj(r) for r in h["refuting"]]
    for r in ev["recommendations"]:
        r["evidence"] = [chk.ref_obj(x) for x in r["evidence"]]
    kb = list({c["id"]: c for r in ev["recommendations"] for c in r["citations"]}.values())
    for res in run.results:
        if res["tool"] == "knowledge_search":
            for e in res["output"].get("entries", []):
                kb.append({"id": e["id"], "title": e["title"], "url": e["url"]})
    kb = list({c["id"]: c for c in kb}.values())
    return {
        "status": "concluded" if ok else "needs_analyst",
        "status_vi": "Đã kết luận" if ok else "Cần chuyên viên xác minh",
        "mode": "llm_large" if escalated else ("llm" if any(s.startswith("llm") for s in sources) else "rule"),
        "escalated_to_large": escalated,
        **ev,
        "knowledge": kb[:12],
        "injection_suspected": run.injection,
        "rounds": run.round_log,
        "tool_calls": run.trace,
        "budget": {"limits": asdict(run.b), "used": run.used(), "stop_reason": run.stop},
    }


def latest(db: Session, ws: str, incident_id: int) -> dict | None:
    row = db.scalar(select(Investigation).where(Investigation.workspace_id == ws, Investigation.incident_id == incident_id)
                    .order_by(Investigation.id.desc()).limit(1))
    return view(row) if row else None


# ================================================================== Trợ lý điều tra
ACTION_ASK_RE = re.compile(r"\b(duyệt|phê duyệt|approve|thực thi|execute|chạy hành động)\b", re.I)


def ask(db: Session, ws: str, question: str, *, incident: Incident | None = None, role: str = "analyst", use_llm: bool = True,
        budget: Budget | None = None) -> dict:
    """Trả lời câu hỏi điều tra bằng các công cụ chỉ đọc, trong workspace ws. Không duyệt, không thực thi, không ghi trạng thái."""
    ref = f"incident:{incident.id}" if incident else "assistant"
    with telemetry.scope(ws, ref):
        return _ask(db, ws, question.strip()[:500], incident=incident, role=role, use_llm=use_llm, budget=budget or Budget())


def _ask(db: Session, ws: str, question: str, *, incident: Incident | None, role: str, use_llm: bool, budget: Budget) -> dict:
    run = _Run(db, ws, budget, AGENT_ASK)
    extra_logs: set[int] = set()
    extra_f: set[int] = set()
    inc_ctx: dict = {}
    if incident is not None:
        base, fs, extra_logs, run.injection = _incident_context(db, incident)
        extra_f = {f.id for f in fs}
        run.log_ids |= extra_logs
        run.finding_ids |= extra_f
        inc_ctx = _scrub({**base["incident"], "evidence_totals": base["incident_evidence_totals"],
                          "findings": [{k: f[k] for k in ("id", "attack_type", "verdict", "open_question", "evidence_ids", "evidence_count")}
                                       for f in base["findings"]]})
    step: AssistantStep | None = None
    sources: list[str] = []
    while run.rounds < run.b.max_rounds:
        if run.time_left() <= 0:
            run.stop = "time"
            break
        run.rounds += 1
        last = run.rounds >= run.b.max_rounds
        p = {"question": question, "role": "trưởng nhóm ATTT" if role == "lead" else "chuyên viên giám sát", "incident": inc_ctx,
             "round": run.rounds, "last_round": last, "remaining_tool_calls": 0 if last else run.calls_left(), "tool_results": run.results_for_model()}
        new, src = run.ask_model("assistant", SYSTEM_ASK, p, AssistantStep, heuristic_answer, use_llm=use_llm)
        if new is None:
            run.rounds -= 1
            break
        step = new
        sources.append(src)
        reqs = step.tool_calls[:8]
        run.round_log.append({"n": run.rounds, "source": src, "requested": [r.tool for r in reqs], "executed": 0, "note_vi": ""})
        if reqs and not last and run.calls_left() > 0:
            for r in reqs:
                if run.calls_left() <= 0:
                    run.stop = run.stop or "tool_calls"
                    break
                run.exec_tool(r, run.rounds)
                run.round_log[-1]["executed"] += 1
            continue
        run.stop = run.stop or "done"
        break
    if step is None:
        step = AssistantStep.model_validate(heuristic_answer({"question": question, "tool_results": run.results_for_model(), "remaining_tool_calls": 0,
                                                              "last_round": True, "incident": inc_ctx}))
        sources.append("rule")
    run.stop = run.stop or "rounds"
    chk = _Checker(run, extra_logs, extra_f)
    evid = chk.filter(list(step.evidence), "evidence")
    cites, bad_kb = _kb_cites(list(step.knowledge_ids))
    answer = clean(step.answer_vi)[:3000]

    def _inline(m: re.Match) -> str:
        r = norm_ref(m.group(1))
        if r and chk.filter([r], "answer"):
            if r not in evid:
                evid.append(r)
            return f"[{r}]"
        return "[không xác minh được]"
    answer = re.sub(r"\[((?:log:)?\d{1,12}|R\d{1,3}|F\d{1,12})\]", _inline, answer)

    def _inline_kb(m: re.Match) -> str:
        e = knowledge.get(m.group(1))
        if e is None:
            bad_kb.append(m.group(1))
            return "[không xác minh được]"
        if e.id not in {c["id"] for c in cites}:
            cites.append(e.cite())
        return f"[{e.id}]"
    answer = re.sub(r"\[((?:ATTACK|OWASP|NIST|CISA|NVD|PB)-[A-Za-z0-9.\-]+)\]", _inline_kb, answer)
    missing = [clean(m)[:300] for m in step.missing_info_vi[:6] if clean(m)]
    draft = clean(step.draft_report_vi)[:4000] if step.draft_report_vi else ""
    allowed = allowed_numbers(run, inc_ctx, [question, [len(evid), len(cites)]])
    allowed.update(int(x) for x in re.findall(r"\d{1,7}", question))
    unver = unverified_numbers([("answer_vi", answer), ("draft_report_vi", draft)], allowed)
    if not evid:
        missing.append("Câu trả lời chưa có bằng chứng hợp lệ đi kèm; cần kiểm lại trên log trước khi dùng.")
    note = ""
    if ACTION_ASK_RE.search(question):
        note = "Trợ lý chỉ đọc dữ liệu, không duyệt hay thực thi hành động. Hành động do trưởng nhóm ATTT duyệt ở màn Chờ duyệt."
    return {
        "question": question, "incident_id": incident.id if incident else None,
        "answer_vi": answer or "Không trả lời được với dữ liệu hiện có.",
        "draft_report_vi": draft, "unverified_numbers": unver,
        "evidence": [chk.ref_obj(r) for r in evid], "knowledge": cites, "missing_info": list(dict.fromkeys(missing)),
        "dropped_citations": chk.dropped, "dropped_knowledge_ids": bad_kb, "note_vi": note,
        "supported": bool(evid), "injection_suspected": run.injection,
        "mode": "llm" if any(s.startswith("llm") for s in sources) else "rule",
        "rounds": run.round_log, "tool_calls": run.trace,
        "budget": {"limits": asdict(run.b), "used": run.used(), "stop_reason": run.stop},
    }


__all__ = ["Budget", "Investigation", "TOOLS", "investigate", "latest", "ask", "heuristic_step", "heuristic_answer", "norm_ref",
           "start_record", "running_record", "mark_failed", "view", "set_progress", "clear_progress", "count_numbers"]
