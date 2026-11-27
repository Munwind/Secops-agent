"""API công khai /api/v1 cho hệ thống bên ngoài (US-12.1). Xác thực bằng header X-API-Key."""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_db
from ..ingest import ingest_deps
from ..models import Asset, Finding, Incident
from ..agents.exposure import scan_assets
from ..parsers.deps import DepsError
from . import serial
from .deps import api_key_ws

router = APIRouter(prefix="/api/v1", tags=["API công khai"])


class LogIn(BaseModel):
    ts: datetime | str
    ip: str = ""
    user: str = ""
    endpoint: str = ""
    method: str = ""
    status: int = 0
    result: str = ""
    device: str = ""
    event_type: str = ""
    extra: dict = Field(default_factory=dict)


class LogsIn(BaseModel):
    logs: list[LogIn] = Field(min_length=1, max_length=1000)


@router.post("/logs", summary="Gửi log (tối đa 1.000 dòng mỗi lần)", status_code=202,
             description="Trả về ngay sau khi nhận log (202); phân tích chạy nền. Thêm `?wait=true` để chờ kết quả phân tích.")
def post_logs(body: LogsIn, wait: bool = False, ws: str = Depends(api_key_ws), db: Session = Depends(get_db)):
    from ..ingest import ingest_api_logs

    recs = [l.model_dump() for l in body.logs]
    for r in recs:
        if isinstance(r["ts"], datetime):
            r["ts"] = r["ts"].isoformat()
    return ingest_api_logs(db, ws, recs, wait=wait)


class ComponentIn(BaseModel):
    name: str
    version: str
    ecosystem: str = Field(description="npm | PyPI | Maven | Go")


class SbomIn(BaseModel):
    asset_name: str = "Tài sản gửi qua API"
    internet_facing: bool = True
    payment_flow: bool = False
    components: Optional[list[ComponentIn]] = None
    filename: Optional[str] = Field(default=None, description="Hoặc gửi nguyên file: package.json, requirements.txt, pom.xml, go.mod")
    content: Optional[str] = None


@router.post("/sbom", summary="Gửi SBOM (danh sách component hoặc nguyên file phụ thuộc)")
def post_sbom(body: SbomIn, ws: str = Depends(api_key_ws), db: Session = Depends(get_db)):
    if body.content:
        try:
            return ingest_deps(db, ws, body.filename or "dependencies", body.content, source="api", asset_name=body.asset_name,
                               internet_facing=body.internet_facing, payment_flow=body.payment_flow)
        except DepsError as e:
            raise HTTPException(400, str(e))
    if not body.components:
        raise HTTPException(400, "Cần components hoặc content")
    a = Asset(workspace_id=ws, name=body.asset_name, kind="project", internet_facing=body.internet_facing,
              payment_flow=body.payment_flow, components=[c.model_dump() for c in body.components[:2000]], source="api")
    db.add(a)
    db.flush()
    created = scan_assets(db, ws, [a], online=True, ai_top=2)
    db.commit()
    return {"asset_id": a.id, "components": len(a.components), "findings": [serial.finding(f) for f in created]}


@router.get("/incidents", summary="Lấy danh sách sự cố")
def get_incidents(ws: str = Depends(api_key_ws), db: Session = Depends(get_db)):
    return [serial.incident(i) for i in db.scalars(select(Incident).where(Incident.workspace_id == ws).order_by(Incident.updated_at.desc()).limit(200))]


@router.get("/findings", summary="Lấy danh sách phát hiện")
def get_findings(kind: str = "", ws: str = Depends(api_key_ws), db: Session = Depends(get_db)):
    q = select(Finding).where(Finding.workspace_id == ws)
    if kind:
        q = q.where(Finding.kind == kind)
    return [serial.finding(f) for f in db.scalars(q.order_by(Finding.id.desc()).limit(500))]
