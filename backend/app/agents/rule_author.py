"""Tác tử soạn rule (US-8.2): đề xuất rule Sigma cho kỹ thuật / CVE chưa có rule, chạy thử trên log, chờ người duyệt.

LLM chỉ đề xuất điều kiện phát hiện. Code dựng YAML Sigma, kiểm tên trường, chạy thử (backtest) tất định.
Rule chỉ có hiệu lực (được tính vào tỷ lệ phủ) khi trưởng nhóm ATTT duyệt.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import timedelta
from typing import Literal

import yaml
from fastapi import HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..llm.client import llm
from ..models import DraftRule, Finding, LogRow, Vulnerability, utcnow
from .wording import clean

FIELDS = {"event_type", "result", "status", "endpoint", "method", "device", "user", "ip",
          "extra.reason", "extra.new_device", "extra.sig_valid", "extra.amount_match", "extra.duplicate", "extra.otp_verified"}
MODS = {"equals", "contains", "startswith", "endswith", "re"}


class Cond(BaseModel):
    field: str
    op: Literal["equals", "contains", "startswith", "endswith", "re"] = "equals"
    values: list[str | int | bool] = Field(min_length=1, max_length=10)

    @field_validator("field")
    @classmethod
    def _f(cls, v: str) -> str:
        if v not in FIELDS:
            raise ValueError(f"trường không hỗ trợ: {v}")
        return v


class RuleDraftOut(BaseModel):
    title: str = Field(min_length=5, max_length=120)
    description: str = Field(min_length=10, max_length=400)
    level: Literal["low", "medium", "high", "critical"] = "medium"
    conditions: list[Cond] = Field(min_length=1, max_length=6)
    falsepositives: list[str] = Field(default_factory=list, max_length=4)


SYSTEM = """Bạn là kỹ sư phát hiện (detection engineer) của SOC một ví điện tử. Soạn MỘT rule phát hiện cho kỹ thuật tấn công hoặc CVE được giao,
chạy trên log đã chuẩn hóa. Các trường log có thể dùng: event_type (login, transfer, beneficiary_add, ipn, order_view, balance, admin, other),
result (success/fail), status (mã HTTP), endpoint, method, device, user, ip, extra.reason, extra.new_device, extra.sig_valid, extra.amount_match,
extra.duplicate, extra.otp_verified. Mỗi điều kiện: field, op (equals, contains, startswith, endswith, re), values (các giá trị, khớp một là đủ).
Các điều kiện kết hợp bằng AND. Ưu tiên điều kiện cụ thể để ít báo nhầm. Viết title, description, falsepositives bằng tiếng Việt.
Chỉ dùng dấu hiệu có thể thấy trong log HTTP/ứng dụng; không bịa trường mới."""


def _val(ev: dict, field: str):
    if field.startswith("extra."):
        return (ev.get("extra") or {}).get(field[6:])
    return ev.get(field)


def _match(c: Cond, v) -> bool:
    if v is None:
        return False
    for want in c.values:
        if c.op == "equals":
            if isinstance(want, bool) or isinstance(v, bool):
                if bool(v) == bool(want) and isinstance(v, bool) == isinstance(want, bool):
                    return True
            elif str(v).lower() == str(want).lower():
                return True
        else:
            sv, sw = str(v).lower(), str(want).lower()
            if (c.op == "contains" and sw in sv) or (c.op == "startswith" and sv.startswith(sw)) or (c.op == "endswith" and sv.endswith(sw)):
                return True
            if c.op == "re":
                try:
                    if re.search(str(want), str(v), re.I):
                        return True
                except re.error:
                    return False
    return False


def to_sigma(d: RuleDraftOut, technique: str, cve: str, author: str = "Tác tử soạn rule (chờ duyệt)") -> str:
    sel = {}
    for c in d.conditions:
        key = c.field if c.op == "equals" else f"{c.field}|{c.op}"
        sel[key] = c.values[0] if len(c.values) == 1 else list(c.values)
    tags = []
    if technique:
        tags.append("attack." + technique.lower())
    if cve:
        tags.append("cve." + cve.lower().removeprefix("cve-"))
    doc = {"title": d.title, "id": str(uuid.uuid4()), "status": "experimental", "description": d.description,
           "author": author, "logsource": {"product": "secops-normalized"},
           "detection": {"selection": sel, "condition": "selection"}, "falsepositives": d.falsepositives or ["Chưa rõ"],
           "level": d.level, "tags": tags}
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)


def backtest(db: Session, ws: str, d: RuleDraftOut, hours: int = 24) -> dict:
    since = utcnow() - timedelta(hours=hours)
    rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.ts >= since).limit(50000)))
    ev = lambda r: {"event_type": r.event_type, "result": r.result, "status": r.status, "endpoint": r.endpoint, "method": r.method,  # noqa: E731
                    "device": r.device, "user": r.user, "ip": r.ip, "extra": r.extra or {}}
    matched = [r.id for r in rows if all(_match(c, _val(ev(r), c.field)) for c in d.conditions)]
    known = set()
    for f in db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.status == "open")):
        known.update(f.evidence_ids or [])
    in_inc = [i for i in matched if i in known]
    return {"hours": hours, "scanned": len(rows), "matched": len(matched), "in_known_incidents": len(in_inc),
            "outside_incidents": len(matched) - len(in_inc), "sample_ids": matched[:20]}


TEMPLATE_MARK = "Bản nháp tất định, chưa qua mô hình"
TEMPLATE_AUTHOR = "Tác tử soạn rule - mẫu tất định, chưa qua mô hình (chờ duyệt)"


class DraftUnmappable(HTTPException):
    """Không có mẫu tất định cho yêu cầu và mô hình không sẵn sàng: lỗi phía yêu cầu (422), không phải lỗi máy chủ.

    Là HTTPException nên API trả 422 với thông báo này mà không cần sửa api/dashboard.py.
    """

    def __init__(self, msg: str):
        super().__init__(422, msg)

    def __str__(self) -> str:
        return str(self.detail)


# Mẫu theo kỹ thuật ATT&CK mà hệ thống đang phát hiện (detect.RULE_DEFAULTS). Điều kiện kết hợp AND, xét từng dòng log;
# phần đếm theo cửa sổ thời gian (ví dụ >= 5 lần trong 5 phút) không biểu diễn được ở rule nháp này nên ghi rõ trong mô tả.
# Giá trị dạng "sig:<tên>" lấy regex từ detect.EXPLOIT_SIGS để rule nháp và tầng phát hiện dùng cùng chữ ký.
_TECH_TEMPLATES: dict[str, dict] = {
    "T1110": {"title": "Đăng nhập thất bại (dấu hiệu dò mật khẩu)", "level": "medium",
              "desc": "Dòng log đăng nhập thất bại. Cần đếm theo IP hoặc tài khoản trong cửa sổ thời gian mới kết luận dò mật khẩu.",
              "conds": [("event_type", "equals", ["login"]), ("result", "equals", ["fail"])],
              "fp": ["Người dùng thật nhập sai mật khẩu"]},
    "T1190": {"title": "Payload khai thác ứng dụng web trong URL", "level": "high",
              "desc": "Đường dẫn request chứa mẫu payload khai thác phổ biến (path traversal, SQL injection, JNDI, đọc file hệ thống).",
              "conds": [("endpoint", "re", ["sig:Path traversal", "sig:SQL injection", "sig:Log4Shell JNDI lookup", "sig:Đọc file hệ thống"])],
              "fp": ["Quét bảo mật nội bộ có cho phép"]},
    "T1213": {"title": "Xem đơn hàng hoặc giao dịch bị từ chối (dò mã đối tượng)", "level": "medium",
              "desc": "Truy cập dữ liệu đơn hàng/giao dịch bị từ chối hoặc không tồn tại; nhiều mã khác nhau từ một tài khoản là dấu hiệu BOLA/IDOR.",
              "conds": [("event_type", "equals", ["order_view"]), ("status", "equals", [403, 404])],
              "fp": ["Ứng dụng gọi lại mã đơn đã hết hạn"]},
    "T1078": {"title": "Đăng nhập thành công từ thiết bị mới", "level": "medium",
              "desc": "Đăng nhập thành công trên thiết bị chưa từng thấy của tài khoản; cần xét giao dịch ngay sau đó mới kết luận chiếm tài khoản.",
              "conds": [("event_type", "equals", ["login"]), ("result", "equals", ["success"]), ("extra.new_device", "equals", [True])],
              "fp": ["Người dùng đổi điện thoại"]},
    "T1657": {"title": "IPN sai chữ ký (giả mạo thông báo thanh toán)", "level": "critical",
              "desc": "Thông báo thanh toán IPN có chữ ký không hợp lệ: dấu hiệu kẻ gian tự gửi IPN để nhận hàng không trả tiền.",
              "conds": [("event_type", "equals", ["ipn"]), ("extra.sig_valid", "equals", [False])],
              "fp": ["Đối tác cấu hình sai khóa ký"]},
    "T1550.004": {"title": "Dùng lại phiên đã bị thu hồi", "level": "high",
                  "desc": "Request dùng token phiên đã bị thu hồi; dấu hiệu token bị đánh cắp vẫn đang được dùng.",
                  "conds": [("extra.reason", "equals", ["session_revoked"])],
                  "fp": ["Ứng dụng cũ giữ token sau khi người dùng đăng xuất"]},
    "T1621": {"title": "Nhập sai OTP khi xác thực giao dịch", "level": "high",
              "desc": "Xác thực OTP thất bại; nhiều lần liên tiếp vào một tài khoản là dấu hiệu dò OTP hoặc dội yêu cầu OTP.",
              "conds": [("result", "equals", ["fail"]), ("extra.reason", "equals", ["otp_invalid"])],
              "fp": ["Người dùng gõ nhầm OTP"]},
    "T1499": {"title": "Request bị giới hạn tần suất (HTTP 429)", "level": "medium",
              "desc": "Request bị từ chối vì vượt giới hạn tần suất; nhiều dòng từ một IP là dấu hiệu cào dữ liệu hoặc làm cạn tài nguyên.",
              "conds": [("status", "equals", [429])],
              "fp": ["Tích hợp đối tác gọi dồn sau sự cố mạng"]},
}

# Mẫu theo CVE: chỉ những CVE có dấu hiệu nhìn thấy được trong đường dẫn request
_CVE_TEMPLATES: dict[str, dict] = {
    "CVE-2021-44228": {"title": "Log4Shell: chuỗi JNDI lookup trong request", "level": "critical",
                       "desc": "Đường dẫn chứa chuỗi ${jndi: (kể cả dạng mã hóa URL) của Log4Shell.",
                       "conds": [("endpoint", "re", ["sig:Log4Shell JNDI lookup"])]},
    "CVE-2021-45046": {"title": "Log4j: chuỗi JNDI lookup trong request", "level": "critical",
                       "desc": "Đường dẫn chứa chuỗi ${jndi: (bản vá 2.15.0 chưa đủ).",
                       "conds": [("endpoint", "re", ["sig:Log4Shell JNDI lookup"])]},
    "CVE-2022-22965": {"title": "Spring4Shell: tham số class.module.classLoader", "level": "critical",
                       "desc": "Request chứa tham số class.module.classLoader dùng để ghi file qua data binding của Spring.",
                       "conds": [("endpoint", "re", ["sig:Spring4Shell classLoader"])]},
    "CVE-2017-5638": {"title": "Apache Struts: biểu thức OGNL trong request", "level": "critical",
                      "desc": "Biểu thức OGNL (%{ hoặc #_memberAccess) trong URL. Payload gốc nằm ở header Content-Type; "
                              "log chuẩn hóa không lưu header này nên rule chỉ bắt được biến thể lọt vào URL.",
                      "conds": [("endpoint", "re", [r"(%\{|%25%7b|_memberAccess|ognl)"])]},
    "CVE-2021-41773": {"title": "Apache HTTP Server: path traversal dạng .%2e", "level": "high",
                       "desc": "Đường dẫn chứa .%2e/ hoặc %2e%2e/ để đi ra ngoài thư mục Alias.",
                       "conds": [("endpoint", "re", [r"(\.%2e/|%2e%2e/|%%32%65)"])]},
}

# Từ khóa trong mô tả lỗ hổng (bảng Vulnerability) -> chữ ký payload sẵn có trong detect.EXPLOIT_SIGS
_VULN_KEYWORDS = [
    (re.compile(r"\bjndi\b", re.I), "Log4Shell JNDI lookup"),
    (re.compile(r"path traversal|directory traversal", re.I), "Path traversal"),
    (re.compile(r"sql injection", re.I), "SQL injection"),
    (re.compile(r"command injection", re.I), "Command injection"),
    (re.compile(r"server[- ]side request forgery|\bssrf\b", re.I), "SSRF tới metadata/nội bộ"),
    (re.compile(r"cross[- ]site scripting|\bxss\b", re.I), "XSS"),
    (re.compile(r"template injection|\bssti\b", re.I), "Template injection"),
]


def _sig(name: str) -> str:
    from .detect import EXPLOIT_SIGS

    for n, rx, _ in EXPLOIT_SIGS:
        if n == name:
            return rx.pattern
    raise KeyError(name)


def _build(spec: dict, technique: str, cve: str, why: str) -> RuleDraftOut:
    conds = [{"field": f, "op": op, "values": [_sig(v[4:]) if isinstance(v, str) and v.startswith("sig:") else v for v in vals]}
             for f, op, vals in spec["conds"]]
    desc = f"{TEMPLATE_MARK}. {spec['desc']} Nguồn mẫu: {why}."
    return RuleDraftOut.model_validate({
        "title": f"{spec['title']} ({cve or technique})"[:120], "description": desc[:400], "level": spec.get("level", "medium"),
        "conditions": conds, "falsepositives": spec.get("fp", ["Quét bảo mật nội bộ có cho phép"])})


def template_draft(db: Session | None, technique: str = "", cve: str = "") -> RuleDraftOut:
    """Bản nháp tất định khi mô hình không sẵn sàng. Không ánh xạ được -> DraftUnmappable (422) thay vì lỗi máy chủ."""
    technique, cve = (technique or "").strip().upper(), (cve or "").strip().upper()
    if cve in _CVE_TEMPLATES:
        return _build(_CVE_TEMPLATES[cve], technique, cve, f"mẫu dựng sẵn cho {cve}")
    if cve and db is not None:
        v = db.get(Vulnerability, cve)
        text = f"{v.title} {v.details}" if v else ""
        for rx, sig in _VULN_KEYWORDS:
            m = rx.search(text)
            if m:
                spec = {"title": f"Payload {sig} trong request", "level": "high",
                        "desc": f"Mô tả {cve} nêu dạng lỗi '{m.group(0)}'; rule dùng chữ ký {sig} chung của hệ thống, không đặc thù riêng cho CVE này.",
                        "conds": [("endpoint", "re", ["sig:" + sig])]}
                return _build(spec, technique, cve, "từ khóa trong mô tả lỗ hổng")
    tech = technique if technique in _TECH_TEMPLATES else technique.split(".")[0]
    if tech in _TECH_TEMPLATES:
        return _build(_TECH_TEMPLATES[tech], technique, cve, f"mẫu kỹ thuật {tech}")
    raise DraftUnmappable(
        f"Mô hình đang không sẵn sàng và chưa có mẫu tất định cho {cve or technique or 'yêu cầu này'}. "
        f"Có mẫu cho kỹ thuật {', '.join(sorted(_TECH_TEMPLATES))} (gồm kỹ thuật con) và CVE {', '.join(sorted(_CVE_TEMPLATES))}. "
        "Thử lại khi mô hình hoạt động hoặc soạn rule thủ công.")


def draft(db: Session, ws: str, technique: str = "", cve: str = "") -> DraftRule:
    examples = []
    if technique:
        for f in db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.technique == technique).limit(3)):
            for r in db.scalars(select(LogRow).where(LogRow.id.in_((f.evidence_ids or [])[:4]))):
                examples.append({"event_type": r.event_type, "endpoint": r.endpoint, "method": r.method, "status": r.status,
                                 "result": r.result, "device": r.device[:60], "extra": r.extra})
    payload = {"technique": technique, "cve": cve, "example_logs": examples[:8]}
    res = llm.complete_json("rule_draft", SYSTEM, "Soạn rule.\n\nDỮ LIỆU:" + json.dumps(payload, ensure_ascii=False, default=str),
                            RuleDraftOut, max_tokens=900, max_wait=30)
    source, author = "llm", "Tác tử soạn rule (chờ duyệt)"
    if res is None:  # mô hình tắt / mạch ngắt / trả rỗng hoặc sai schema: dùng mẫu tất định, ghi rõ nguồn cho người duyệt
        res = template_draft(db, technique, cve)
        source, author = "template", TEMPLATE_AUTHOR
    res.title, res.description = clean(res.title), clean(res.description)
    res = RuleDraftOut.model_validate(res.model_dump())  # cùng một lớp kiểm cho cả hai nguồn, sau khi chuẩn hóa câu chữ
    bt = backtest(db, ws, res)
    dr = DraftRule(workspace_id=ws, technique=technique, cve=cve, title=res.title, level=res.level,
                   yaml_text=to_sigma(res, technique, cve, author=author), spec={**res.model_dump(), "source": source}, backtest=bt)
    db.add(dr)
    db.flush()
    return dr


def approved_rules(db: Session, ws: str) -> list[dict]:
    out = []
    for d in db.scalars(select(DraftRule).where(DraftRule.workspace_id == ws, DraftRule.status == "approved")):
        out.append({"file": f"draft-{d.id}", "id": f"draft-{d.id}", "title": d.title, "level": d.level,
                    "techniques": [d.technique.upper()] if d.technique else [], "cves": [d.cve.upper()] if d.cve else [], "source": "draft"})
    return out

