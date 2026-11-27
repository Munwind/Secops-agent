"""Luồng xử lý log bằng LangGraph: load → detect (rule) → triage (LLM) → persist → correlate (Orchestrator).

Dùng chung cho log của ví mẫu, log gửi qua API và log tải lên.
"""
from __future__ import annotations

import logging
import threading
from collections import defaultdict
from datetime import timedelta
from typing import Any, TypedDict

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import events as bus
from ..models import ActionProposal, AuditEntry, Finding, Incident, LogRow, utcnow
from .detect import Signal, run_rules
from .log_anomaly import technique_name, triage
from .orchestrator import correlate

log = logging.getLogger("pipeline")
_locks: dict[str, threading.Lock] = defaultdict(threading.Lock)
CONTEXT = timedelta(minutes=15)
MERGE_GAP = timedelta(minutes=10)


def row_to_event(r: LogRow) -> dict:
    # Cố ý KHÔNG đưa attack_id vào sự kiện cho agent
    return {"id": r.id, "ts": r.ts, "user": r.user, "ip": r.ip, "device": r.device, "method": r.method,
            "endpoint": r.endpoint, "status": r.status, "result": r.result, "event_type": r.event_type,
            "latency_ms": r.latency_ms, "extra": r.extra or {}}


class State(TypedDict, total=False):
    db: Any
    ws_id: str
    upload_id: int | None
    use_llm: bool
    new_ids: set
    events: list
    signals: list
    verdicts: dict
    findings: list
    incidents: list


# ------------------------------------------------------------------ các node
def node_load(st: State) -> State:
    db: Session = st["db"]
    ws, up = st["ws_id"], st.get("upload_id")
    if up:
        rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.upload_id == up)))
        st["new_ids"] = {r.id for r in rows}
    else:
        new_rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.processed.is_(False),
                                                       LogRow.upload_id.is_(None)).order_by(LogRow.id).limit(5000)))
        st["new_ids"] = {r.id for r in new_rows}
        if not new_rows:
            st["events"] = []
            return st
        lo = min(r.ts for r in new_rows) - CONTEXT
        hi = max(r.ts for r in new_rows)
        rows = list(db.scalars(select(LogRow).where(LogRow.workspace_id == ws, LogRow.upload_id.is_(None),
                                                   LogRow.ts >= lo, LogRow.ts <= hi)))
    st["events"] = [row_to_event(r) for r in rows]
    return st


def ws_thresholds(db: Session, ws: str) -> dict:
    from ..models import RuleSetting

    return {r.param: r.value for r in db.scalars(select(RuleSetting).where(RuleSetting.workspace_id == ws))}


def node_detect(st: State) -> State:
    new = st.get("new_ids", set())
    sigs = run_rules(st.get("events", []), ws_thresholds(st["db"], st["ws_id"]))
    st["signals"] = [s for s in sigs if new.intersection(s.evidence_ids)]
    return st


def _existing(db: Session, ws: str, s: Signal, upload_id: int | None) -> Finding | None:
    q = select(Finding).where(Finding.workspace_id == ws, Finding.signal_key == s.key)
    q = q.where(Finding.upload_id == upload_id) if upload_id else q.where(Finding.upload_id.is_(None))
    for f in db.scalars(q.order_by(Finding.id.desc()).limit(3)):
        if f.last_seen and f.last_seen >= s.first_ts - MERGE_GAP:
            return f
    return None


def node_triage(st: State) -> State:
    db: Session = st["db"]
    fresh, updated, retri = [], [], []
    for s in st.get("signals", []):
        f = _existing(db, st["ws_id"], s, st.get("upload_id"))
        if f is not None:
            old_feat = (f.data or {}).get("features")
            n_re = (f.data or {}).get("retriage", 0)
            f.evidence_ids = list(dict.fromkeys((f.evidence_ids or []) + s.evidence_ids))[:300]
            f.last_seen = max(f.last_seen, s.last_ts)
            f.data = {**(f.data or {}), "features": s.features}
            # Đặc trưng thay đổi (vd: sau các lần sai thì người dùng đăng nhập được) -> phân loại lại, tối đa MAX_RETRIAGE lần
            if old_feat != s.features and n_re < MAX_RETRIAGE and not _has_approved(db, f):
                retri.append((f, s))
            ents = f.entities or {}
            f.entities = {k: sorted(set(ents.get(k, [])) | set(s.entities.get(k, [])))[:30]
                          for k in sorted({"ips", "users", "merchants"} | set(ents) | set(s.entities))}
            updated.append(f)
        else:
            fresh.append(s)
    by_id = {e["id"]: e for e in st.get("events", [])}
    use_llm = st.get("use_llm", True)
    import time as _time

    from ..config import settings as _settings

    # mốc chờ mô hình: quá mốc thì lưu kết quả playbook/rule ngay (pending), job nền hỏi lại sau
    dl = _time.time() + _settings.detect_llm_deadline if _settings.detect_llm_deadline > 0 else None
    st["verdicts"] = triage(fresh, by_id, use_llm=use_llm, deadline=dl) if fresh else {}
    if retri and use_llm:
        res = triage([s for _, s in retri], by_id)
        for f, s in retri:
            v, ai_status = res[s.sid]
            if ai_status == "done":
                apply_verdict(db, f, s, v)
    st["signals"] = fresh
    st["findings"] = updated
    return st


MAX_RETRIAGE = 3


def apply_verdict(db: Session, f: Finding, s: Signal, v) -> None:
    """Áp kết luận mới của LLM lên một phát hiện đã có (phân loại lại)."""
    f.data = {**(f.data or {}), "retriage": (f.data or {}).get("retriage", 0) + 1, "verdict_features": s.features,
              "verdict": getattr(v, "verdict", "confirmed"), "open_question": getattr(v, "open_question_vi", "")}
    was_open = f.status == "open"
    f.status = "open" if v.is_attack else "dismissed"
    f.explanation, f.ai_status, f.confidence = v.explanation_vi, "done", v.confidence
    f.title = _title(v.attack_type if v.is_attack else "", s)
    if v.is_attack:
        f.attack_type, f.severity, f.technique = v.attack_type, v.severity, v.technique
        f.technique_name = technique_name(v.technique)
    else:
        f.attack_type, f.technique, f.technique_name = "benign", "", ""
        if was_open:
            _withdraw(db, f)


def retriage_pending(db: Session, limit: int = 10) -> int:
    """Job nền: đánh giá lại phát hiện mà LLM chưa trả lời (pending) hoặc có thêm dữ liệu sau lần kết luận."""
    from datetime import datetime as _dt

    from .detect import Signal as _Sig

    since = utcnow() - timedelta(hours=6)
    todo = []
    for f in db.scalars(select(Finding).where(Finding.kind == "anomaly", Finding.status.in_(("open", "dismissed")),
                                              Finding.last_seen >= since).order_by(Finding.id.desc()).limit(300)):
        d = f.data or {}
        if d.get("retriage", 0) >= MAX_RETRIAGE or _has_approved(db, f):
            continue
        if f.ai_status == "pending" or (d.get("verdict_features") is not None and d.get("features") != d.get("verdict_features")):
            todo.append(f)
        if len(todo) >= limit:
            break
    n = 0
    for f in todo:
        ids = (f.evidence_ids or [])[:300]
        rows = list(db.scalars(select(LogRow).where(LogRow.id.in_(ids))))
        by_id = {r.id: row_to_event(r) for r in rows}
        parts = f.signal_key.split(":", 2)
        s = _Sig(rule=f.rule_id, entity_type=parts[1] if len(parts) > 2 else "ip", entity=parts[2] if len(parts) > 2 else "",
                 first_ts=f.first_seen or _dt.utcnow(), last_ts=f.last_seen or _dt.utcnow(), evidence_ids=ids,
                 features=(f.data or {}).get("features") or {}, entities=f.entities or {})
        from .. import telemetry

        with telemetry.scope(f.workspace_id, f"finding:{f.id}"):
            v, st = triage([s], by_id)[s.sid]
        if st != "done":
            break  # LLM vẫn bận: thử lại ở lượt sau
        apply_verdict(db, f, s, v)
        if f.status == "open" and f.incident_id:
            inc = db.get(Incident, f.incident_id)
            if inc:
                from .orchestrator import analyze

                analyze(db, inc)
        n += 1
        db.commit()
        bus.publish(f.workspace_id, "update", {"findings": [f.id]})
    return n


def _has_approved(db: Session, f: Finding) -> bool:
    if not f.incident_id:
        return False
    return db.scalar(select(ActionProposal.id).where(ActionProposal.incident_id == f.incident_id,
                                                     ActionProposal.status == "approved").limit(1)) is not None


def _withdraw(db: Session, f: Finding) -> None:
    """Phát hiện bị agent loại trừ sau khi có thêm dữ liệu: đóng sự cố nếu không còn phát hiện mở, hủy đề xuất đang chờ."""
    inc_id, f.incident_id = f.incident_id, None
    if not inc_id:
        return
    db.flush()
    if db.scalar(select(Finding.id).where(Finding.incident_id == inc_id, Finding.status == "open").limit(1)):
        return
    inc = db.get(Incident, inc_id)
    if inc is None:
        return
    inc.status = "dismissed"
    from sqlalchemy import update as _update

    # UPDATE có điều kiện: đề xuất trưởng nhóm vừa duyệt cùng lúc thì không bị hủy đè lên
    db.execute(_update(ActionProposal).where(ActionProposal.incident_id == inc_id, ActionProposal.status == "pending")
               .values(status="cancelled", reject_reason="Hành vi bình thường sau khi có thêm log", decided_by="Hệ thống", decided_at=utcnow())
               .execution_options(synchronize_session="fetch"))
    db.add(AuditEntry(workspace_id=inc.workspace_id, actor="Orchestrator", action="auto_dismiss", incident_id=inc_id,
                      detail=f"Đóng sự cố #{inc_id}: {f.explanation}", evidence_ids=(f.evidence_ids or [])[:20]))


def node_persist(st: State) -> State:
    db: Session = st["db"]
    out: list[Finding] = list(st.get("findings", []))
    for s in st.get("signals", []):
        v, ai_status = st["verdicts"][s.sid]
        f = Finding(
            workspace_id=st["ws_id"], kind="anomaly", status="open" if v.is_attack else "dismissed",
            title=_title(v.attack_type if v.is_attack else "", s), severity=v.severity, score=round(v.confidence * 100, 1),
            attack_type=v.attack_type if v.is_attack else "benign", technique=v.technique if v.is_attack else "",
            technique_name=technique_name(v.technique) if v.is_attack else "", signal_key=s.key, rule_id=s.rule,
            evidence_ids=s.evidence_ids, entities=s.entities, explanation=v.explanation_vi, ai_status=ai_status,
            confidence=v.confidence, upload_id=st.get("upload_id"), first_seen=s.first_ts, last_seen=s.last_ts,
            data={"features": s.features, "signal_id": s.sid, "verdict_features": s.features if ai_status == "done" else None,
                  "verdict": getattr(v, "verdict", "confirmed"), "open_question": getattr(v, "open_question_vi", "")},
        )
        db.add(f)
        out.append(f)
    db.flush()
    if not st.get("upload_id") and st.get("new_ids"):
        ids = list(st["new_ids"])
        for i in range(0, len(ids), 500):
            db.execute(update(LogRow).where(LogRow.id.in_(ids[i:i + 500])).values(processed=True))
    st["findings"] = out
    return st


def node_correlate(st: State) -> State:
    db: Session = st["db"]
    st["incidents"] = correlate(db, st["ws_id"], [f for f in st.get("findings", []) if f.status == "open"],
                                use_llm=st.get("use_llm", True))
    return st


_TITLES = {"brute_force": "Dò mật khẩu hàng loạt", "ipn_forgery": "Giả mạo IPN thanh toán",
           "idor_enumeration": "Dò mã giao dịch qua API", "account_takeover": "Dấu hiệu chiếm tài khoản",
           "exploit_attempt": "Dò khai thác lỗ hổng", "money_mule": "Tài khoản nhận tiền đáng ngờ",
           "session_hijack": "Phiên đăng nhập bị đánh cắp", "otp_abuse": "Dò hoặc dội mã OTP", "kerberoasting": "Kerberoasting tài khoản dịch vụ",
           "dcsync": "DCSync: kéo mật khẩu từ AD", "ticket_forgery": "Vé Kerberos giả mạo", "ransomware": "Mã hóa tệp trên máy chủ",
           "ioc_match": "Khớp IOC", "api_abuse": "Lạm dụng tần suất API", "admin_abuse": "Truy cập bất thường trang quản trị", "suspicious": "Hoạt động đáng ngờ"}


def _title(at: str, s: Signal) -> str:
    if not at:
        return f"Đã loại trừ ({s.rule}): {s.entity}"
    return f"{_TITLES.get(at, at)}: {s.entity}"


# ------------------------------------------------------------------ đồ thị
def _build_graph():
    try:
        from langgraph.graph import END, StateGraph
    except Exception:  # pragma: no cover - fallback khi thiếu langgraph
        return None
    g = StateGraph(State)
    g.add_node("load", node_load)
    g.add_node("detect", node_detect)
    g.add_node("triage", node_triage)
    g.add_node("persist", node_persist)
    g.add_node("correlate", node_correlate)
    g.set_entry_point("load")
    g.add_edge("load", "detect")
    g.add_edge("detect", "triage")
    g.add_edge("triage", "persist")
    g.add_edge("persist", "correlate")
    g.add_edge("correlate", END)
    return g.compile()


_graph = _build_graph()


def _run_sequential(st: State) -> State:
    for fn in (node_load, node_detect, node_triage, node_persist, node_correlate):
        st = fn(st)
    return st


def run(db: Session, ws_id: str, *, upload_id: int | None = None, use_llm: bool = True) -> dict:
    from .. import telemetry

    with _locks[ws_id], telemetry.scope(ws_id):
        st: State = {"db": db, "ws_id": ws_id, "upload_id": upload_id, "use_llm": use_llm}
        st = _graph.invoke(st) if _graph is not None else _run_sequential(st)
        db.commit()
    findings = st.get("findings", [])
    incidents = st.get("incidents", [])
    if findings or incidents:
        bus.publish(ws_id, "update", {"findings": [f.id for f in findings], "incidents": [i.id for i in incidents]})
    return {"new_events": len(st.get("new_ids", ())), "findings": len(findings), "incidents": [i.id for i in incidents]}
