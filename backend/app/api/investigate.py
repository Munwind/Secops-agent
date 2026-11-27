"""API Supervisor điều tra và Trợ lý điều tra.

- POST /api/incidents/{iid}/investigate: bắt đầu điều tra thêm một sự cố (chỉ đọc) ở luồng nền, trả ngay 202
  {status: "running", state: "running", id, incident_id, already_running}. Nếu sự cố đang có lần điều tra chạy dở thì trả lại
  bản ghi đó (already_running=true), không chạy lần thứ hai.
- GET  /api/incidents/{iid}/investigation: bản ghi điều tra gần nhất, có state = running | finished | failed;
  đang chạy thì kèm progress (số vòng, số lần gọi công cụ, giây đã dùng); lỗi thì kèm error_vi.
- POST /api/assistant/ask: hỏi trợ lý bằng tiếng Việt, có thể gắn một sự cố (đồng bộ, trong ngân sách 3 vòng / 8 công cụ / 60 giây).
Mọi endpoint cần đăng nhập, chỉ thấy dữ liệu của workspace người gọi, và ghi nhật ký kiểm toán.
Không endpoint nào duyệt hay thực thi hành động.
"""
from __future__ import annotations

import logging
import threading

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..agents import investigator  # đăng ký bảng investigations trước khi init_db gọi create_all
from ..db import get_db, session_scope
from ..models import AuditEntry, Incident
from ..security import rate_limiter
from .deps import Ctx, current

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api", tags=["investigate"])
RATE = (20, 60)  # tối đa 20 lần điều tra hoặc câu hỏi mỗi phút mỗi workspace (giữ quota mô hình)
_LOCK = threading.Lock()                      # khóa ngắn quanh bước "kiểm có lần đang chạy rồi tạo bản ghi"
_RUNNING: dict[tuple[str, int], int] = {}     # (workspace, sự cố) -> id bản ghi đang chạy trong tiến trình này


def _incident(db: Session, ws: str, iid: int) -> Incident:
    i = db.get(Incident, iid)
    if not i or i.workspace_id != ws:
        raise HTTPException(404, "Không có sự cố")
    return i


def _limit(ws: str) -> None:
    if not rate_limiter.hit(f"investigate:{ws}", *RATE):
        raise HTTPException(429, "Quá nhiều yêu cầu điều tra trong một phút, vui lòng thử lại sau")


def _accepted(row_id: int, iid: int, already: bool) -> JSONResponse:
    return JSONResponse(status_code=202, content={"status": "running", "state": "running", "status_vi": "Đang điều tra", "id": row_id,
                                                  "incident_id": iid, "already_running": already})


def _worker(ws: str, iid: int, row_id: int, actor: str) -> None:
    """Chạy trong luồng nền với phiên DB riêng; telemetry.scope do investigator.investigate đặt. Lỗi được ghi là failed, không ném ra."""
    try:
        with session_scope() as db:
            inc = db.get(Incident, iid)
            if inc is None or inc.workspace_id != ws:
                raise LookupError("Sự cố không còn tồn tại")
            res = investigator.investigate(db, inc, actor=actor, row_id=row_id, progress=lambda p: investigator.set_progress(row_id, p))
            c = res["confidence"]
            db.add(AuditEntry(workspace_id=ws, actor=actor, action="investigate", incident_id=iid,
                              detail=(f"Điều tra thêm: {res['status_vi']}, kết luận {res['conclusion']}, độ tin cậy {c['score']} ({c['level']}), "
                                      f"{res['budget']['used']['tool_calls']} lần gọi công cụ, {res['budget']['used']['rounds']} vòng")[:500]))
    except Exception as e:  # lỗi trong lần điều tra: ghi bản ghi failed và nhật ký kiểm toán
        log.exception("Điều tra nền lỗi (sự cố %s): %s", iid, e)
        try:
            with session_scope() as db:
                investigator.mark_failed(db, row_id, f"Điều tra lỗi: {type(e).__name__}. Có thể chạy lại.")
                db.add(AuditEntry(workspace_id=ws, actor=actor, action="investigate", incident_id=iid,
                                  detail=f"Điều tra thêm lỗi: {type(e).__name__}"[:500]))
        except Exception:  # pragma: no cover - DB lỗi tiếp: bản ghi running sẽ tự thành failed khi quá hạn
            log.exception("Không ghi được trạng thái lỗi của lần điều tra %s", row_id)
    finally:
        investigator.clear_progress(row_id)
        with _LOCK:
            if _RUNNING.get((ws, iid)) == row_id:
                _RUNNING.pop((ws, iid), None)


@router.post("/incidents/{iid}/investigate", status_code=202)
def investigate_incident(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    inc = _incident(db, ctx.ws_id, iid)
    _limit(ctx.ws_id)
    actor = ctx.display_name or ctx.username
    key = (ctx.ws_id, inc.id)
    with _LOCK:
        rid = _RUNNING.get(key)
        if rid is None:  # tiến trình khác (nhiều worker) có thể đang chạy: kiểm cả bản ghi running chưa quá hạn trong DB
            row = investigator.running_record(db, ctx.ws_id, inc.id)
            rid = row.id if row is not None else None
        if rid is not None:
            return _accepted(rid, inc.id, True)
        row = investigator.start_record(db, inc, actor)
        db.add(AuditEntry(workspace_id=ctx.ws_id, actor=actor, action="investigate", incident_id=inc.id,
                          detail=f"Bắt đầu điều tra thêm (lần #{row.id}, chạy nền)"))
        db.commit()
        rid = row.id
        _RUNNING[key] = rid
    threading.Thread(target=_worker, args=(ctx.ws_id, inc.id, rid, actor), daemon=True, name=f"investigate-{rid}").start()
    return _accepted(rid, inc.id, False)


@router.get("/incidents/{iid}/investigation")
def get_investigation(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    inc = _incident(db, ctx.ws_id, iid)
    res = investigator.latest(db, ctx.ws_id, inc.id)
    if res is None:
        raise HTTPException(404, "Sự cố chưa được điều tra thêm")
    return res


class AskIn(BaseModel):
    question: str = Field(min_length=3, max_length=500)
    incident_id: int | None = None


@router.post("/assistant/ask")
def assistant_ask(body: AskIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    inc = _incident(db, ctx.ws_id, body.incident_id) if body.incident_id is not None else None
    _limit(ctx.ws_id)
    res = investigator.ask(db, ctx.ws_id, body.question, incident=inc, role=ctx.role, budget=investigator.Budget())
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="assistant_ask",
                      incident_id=inc.id if inc else None,
                      detail=(f"Hỏi trợ lý: {body.question.strip()[:200]} · {len(res['tool_calls'])} lần gọi công cụ, "
                              f"{len(res['evidence'])} bằng chứng, {res['budget']['used']['seconds']} giây")[:500]))
    db.commit()
    return res
