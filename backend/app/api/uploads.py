from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..ingest import confirm_mapping, ingest_deps, ingest_log_file
from ..models import Upload
from ..parsers.deps import DepsError
from ..parsers.logs import LogParseError
from ..security import rate_limiter
from . import serial
from .deps import Ctx, current

router = APIRouter(prefix="/api/uploads", tags=["Tải dữ liệu"])


async def _read(file: UploadFile | None, text: str, max_bytes: int) -> tuple[str, str]:
    if file is not None:
        raw = await file.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise HTTPException(413, f"File quá lớn: tối đa {max_bytes // 1_000_000} MB.")
        try:
            return file.filename or "upload", raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise HTTPException(400, "File phải là văn bản UTF-8.")
    if not text.strip():
        raise HTTPException(400, "Hãy chọn file hoặc dán nội dung.")
    if len(text.encode()) > max_bytes:
        raise HTTPException(413, f"Nội dung quá lớn: tối đa {max_bytes // 1_000_000} MB.")
    return "", text


@router.post("/deps")
async def upload_deps(file: UploadFile | None = File(default=None), text: str = Form(default=""), filename: str = Form(default=""),
                      payment_flow: bool = Form(default=False), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    if not rate_limiter.hit(f"up:{ctx.ws_id}", 30, 3600):
        raise HTTPException(429, "Tối đa 30 lần tải mỗi giờ")
    fn, content = await _read(file, text, 1_000_000)
    try:
        return ingest_deps(db, ctx.ws_id, filename or fn or "dependencies", content, payment_flow=payment_flow)
    except DepsError as e:
        db.rollback()
        raise HTTPException(400, str(e))


@router.post("/logs")
async def upload_logs(file: UploadFile | None = File(default=None), text: str = Form(default=""), filename: str = Form(default=""),
                      ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    if not rate_limiter.hit(f"up:{ctx.ws_id}", 30, 3600):
        raise HTTPException(429, "Tối đa 30 lần tải mỗi giờ")
    fn, content = await _read(file, text, 5_000_000)
    try:
        return ingest_log_file(db, ctx.ws_id, filename or fn or "log.txt", content)
    except LogParseError as e:
        db.rollback()
        raise HTTPException(400, str(e))


class ConfirmIn(BaseModel):
    mapping: dict


@router.post("/{uid}/confirm")
def confirm(uid: int, body: ConfirmIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    up = db.get(Upload, uid)
    if not up or up.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có file")
    if up.status != "needs_confirmation":
        raise HTTPException(409, "File không chờ xác nhận")
    try:
        return confirm_mapping(db, ctx.ws_id, up, body.mapping)
    except Exception as e:
        db.rollback()
        raise HTTPException(400, f"Ánh xạ trường không hợp lệ: {str(e)[:200]}")


@router.get("")
def list_uploads(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return [{"id": u.id, "kind": u.kind, "filename": u.filename, "status": u.status, "format": u.detected_format,
             "message": u.message, "result": u.result, "created_at": serial.iso(u.created_at)}
            for u in db.scalars(select(Upload).where(Upload.workspace_id == ctx.ws_id).order_by(Upload.id.desc()).limit(50))]
