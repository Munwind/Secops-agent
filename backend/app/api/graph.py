"""API đồ thị bằng chứng và so sánh phương án ứng phó. Chỉ đọc, trong workspace của người đăng nhập."""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .. import evidence_graph, response_options
from ..db import get_db
from .deps import Ctx, current

router = APIRouter(prefix="/api", tags=["graph"])

EntityType = Literal["ip", "account", "session", "device", "recipient", "transaction", "merchant", "cve", "asset", "finding", "incident"]


@router.get("/graph/incident/{iid}")
def graph_incident(iid: int, depth: int = Query(2, ge=1, le=3), max_nodes: int = Query(150, ge=10, le=evidence_graph.MAX_NODES_CAP),
                   ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Đồ thị đối tượng quanh một sự cố: IP, tài khoản, phiên, thiết bị, tài khoản nhận, giao dịch, merchant, CVE, phát hiện."""
    out = evidence_graph.incident_graph(db, ctx.ws_id, iid, depth=depth, max_nodes=max_nodes)
    if out is None:
        raise HTTPException(404, "Không có sự cố")
    return out


@router.get("/graph/entity")
def graph_entity(type: EntityType, value: str = Query(..., min_length=1, max_length=200), depth: int = Query(1, ge=1, le=3),
                 max_nodes: int = Query(100, ge=10, le=evidence_graph.MAX_NODES_CAP),
                 ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Hàng xóm của một đối tượng trong đồ thị bằng chứng (lần từ đối tượng này sang đối tượng khác)."""
    if type == "incident":
        if not value.isdigit():
            raise HTTPException(422, "Mã sự cố phải là số")
        out = evidence_graph.incident_graph(db, ctx.ws_id, int(value), depth=depth, max_nodes=max_nodes)
        if out is None:
            raise HTTPException(404, "Không có sự cố")
        return {**out, "found": True}
    return evidence_graph.neighbors(db, ctx.ws_id, type, value.strip(), depth=depth, max_nodes=max_nodes)


@router.get("/graph/chains")
def graph_chains(max_hops: int = Query(4, ge=2, le=6), limit: int = Query(20, ge=1, le=50), incident_id: int | None = None,
                 ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Cặp sự cố không chung đối tượng trực tiếp nhưng nối với nhau qua nhiều bước trong log."""
    return evidence_graph.chains(db, ctx.ws_id, max_hops=max_hops, limit=limit, incident_id=incident_id)


@router.get("/incidents/{iid}/options")
def incident_options(iid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """So sánh phương án ứng phó theo 4 tiêu chí. Không thực thi gì; trưởng nhóm ATTT quyết định."""
    out = response_options.options(db, ctx.ws_id, iid)
    if out is None:
        raise HTTPException(404, "Không có sự cố")
    return out
