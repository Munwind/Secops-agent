"""API vòng đời vá lỗ hổng: bảng theo trạng thái, chuyển trạng thái, quét lại xác minh, không vá được + biện pháp tạm,
chuyển quản lý (MM) quyết, SLA, thay SBOM của tài sản. Logic nghiệp vụ ở app/patch_flow.py.

Phân quyền: Đội giám sát xem, ghi chú, đánh dấu PoC; Đội điều tra chạy quy trình; Quản lý ATTT xác nhận lên Production, bật biện pháp
chạy thật (vá ảo, chặn IP), quyết định của quản lý, mở lại, đặt hạn vá muộn hơn chính sách.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import events as bus
from .. import patch_flow as pf
from .. import vuln_score as vs
from ..db import get_db
from ..models import Asset, AuditEntry, Finding, Upload, Vulnerability
from ..parsers import deps as deps_parser
from ..parsers.deps import DepsError
from ..security import rate_limiter
from . import serial
from .deps import Ctx, current, require_lead, require_tier2
from .uploads import _read

router = APIRouter(prefix="/api", tags=["vulns"])


def _actor(ctx: Ctx) -> str:
    return ctx.display_name or ctx.username


def _finding(db: Session, ctx: Ctx, fid: int) -> Finding:
    f = db.get(Finding, fid)
    if not f or f.workspace_id != ctx.ws_id or f.kind != "exposure":
        raise HTTPException(404, "Không có lỗ hổng")
    return f


def _item(db: Session, f: Finding, v: Vulnerability | None = None) -> dict:
    pr = vs.rescore(db, f, v)   # điểm ưu tiên kèm bảng cách tính (CVSS, KEV, phơi nhiễm, đang bị dò, EPSS, gợi ý đã duyệt)
    return {**serial.finding(f), "priority": pr, "ai_score": (f.data or {}).get("ai_score"), "patch": pf.view(db, f, v)}


def _done(db: Session, ctx: Ctx, f: Finding, extra: dict | None = None) -> dict:
    db.commit()
    bus.publish(ctx.ws_id, "update", {"findings": [f.id]})
    return {**_item(db, f), **(extra or {})}


def _run(db: Session, fn, *a, **k):
    try:
        return fn(*a, **k)
    except pf.FlowError as e:
        db.rollback()
        raise HTTPException(e.code, str(e))


# ------------------------------------------------------------------ đọc
@router.get("/vulns/board", summary="Lỗ hổng theo vòng đời vá")
def board(state: str = "", ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """state: lọc theo một hoặc nhiều trạng thái, cách nhau dấu phẩy (new, assigned, dev_test, wait_cr, production,
    wait_rescan, closed, mitigated, escalated_mm, risk_accepted)."""
    fs = list(db.scalars(select(Finding).where(Finding.workspace_id == ctx.ws_id, Finding.kind == "exposure")
                         .order_by(Finding.score.desc()).limit(1000)))
    vulns = {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_({f.vuln_id for f in fs} or {""})))}
    items = [_item(db, f, vulns.get(f.vuln_id)) for f in fs]
    db.commit()  # lưu điểm vừa tính lại để danh sách khác (Tổng quan, API) sắp đúng
    items.sort(key=lambda it: -(it["priority"]["score"] or 0))
    counts: dict[str, int] = {}
    for it in items:
        counts[it["patch"]["state"]] = counts.get(it["patch"]["state"], 0) + 1
    want = {s for s in state.split(",") if s}
    return {"items": [it for it in items if not want or it["patch"]["state"] in want],
            "counts": counts, "states": [{"code": c, "vi": v} for c, v in pf.STATES],
            "mitigation_kinds": [{"kind": k, **v} for k, v in pf.MITIGATION_KINDS.items()],
            "reason_codes": [{"code": k, "vi": v} for k, v in pf.REASON_CODES.items()],
            "severity_note": "Mức nghiêm trọng theo thang CVSS v3.1 của FIRST (Thấp 0,1–3,9; Trung bình 4,0–6,9; Cao 7,0–8,9; "
                             "Nghiêm trọng 9,0–10,0), cộng bối cảnh khai thác: KEV, PoC công khai, RCE, 0-day. "
                             "Nghiêm trọng kèm RCE, PoC hoặc KEV là khẩn (hạn vá tối đa 7 ngày, giả định của đội)."}


class ScoreDecisionIn(BaseModel):
    accept: bool
    note: str = Field(default="", max_length=300)


@router.post("/vulns/{fid}/score-suggest", summary="Tác tử Exposure gợi ý chỉnh điểm ưu tiên (chờ Đội điều tra hoặc Quản lý ATTT chấp nhận)")
def score_suggest(fid: int, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    from .. import telemetry

    if not rate_limiter.hit(f"vscore:{ctx.ws_id}", 30, 3600):
        raise HTTPException(429, "Tối đa 30 lần gợi ý điểm mỗi giờ")
    f = _finding(db, ctx, fid)
    with telemetry.scope(ctx.ws_id, f"finding:{f.id}"):
        ai = vs.suggest(db, f, ctx.display_name or ctx.username)
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="vuln_score_suggest",
                      detail=f"Tác tử gợi ý chỉnh điểm {f.vuln_id}: {ai.get('adjust', 0):+d} ({'; '.join(ai.get('reasons_vi') or [])[:200]})"))
    return _done(db, ctx, f)


@router.post("/vulns/{fid}/score-decision", summary="Đội điều tra hoặc Quản lý ATTT chấp nhận hoặc bác gợi ý chỉnh điểm")
def score_decision(fid: int, body: ScoreDecisionIn, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    try:
        vs.decide(db, f, body.accept, ctx.display_name or ctx.username, body.note)
    except ValueError as e:
        raise HTTPException(409, str(e))
    ai = (f.data or {}).get("ai_score") or {}
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=ctx.display_name or ctx.username, action="vuln_score_decision",
                      detail=f"{'Chấp nhận' if body.accept else 'Bác'} gợi ý chỉnh điểm {f.vuln_id} ({ai.get('adjust', 0):+d})."
                             + (f" Ghi chú: {body.note.strip()}" if body.note.strip() else "")))
    return _done(db, ctx, f)


@router.post("/vulns/epss/sync", summary="Tra EPSS (FIRST) cho các CVE đang có")
def epss_sync(ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    n = vs.sync_epss(db)
    db.commit()
    return {"updated": n, "source": vs.EPSS_SOURCE}


@router.get("/vulns/sla", summary="SLA vá: quá hạn theo trạng thái, chờ CR, chờ quét lại")
def sla(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return pf.sla(db, ctx.ws_id)


@router.get("/vulns/escalations", summary="Mục không vá được và không có biện pháp tạm, chờ Quản lý ATTT quyết")
def escalations(ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    fs = db.scalars(select(Finding).where(Finding.workspace_id == ctx.ws_id, Finding.kind == "exposure").order_by(Finding.score.desc()))
    return [_item(db, f) for f in fs if pf.get_patch(f)["state"] == "escalated_mm"]


@router.get("/vulns/{fid}", summary="Chi tiết một lỗ hổng kèm vòng đời")
def detail(fid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return _item(db, _finding(db, ctx, fid))


@router.get("/vulns/{fid}/timeline", summary="Dòng thời gian xử lý của một lỗ hổng")
def timeline(fid: int, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    p = pf.get_patch(f)
    out = [{**h, "source": "patch"} for h in p.get("history", [])]
    # quyết định qua nút cũ (/api/findings/{id}/decision) chỉ có trong audit log
    legacy = f"{f.vuln_id} trong {f.package} {f.version}"
    for a in db.scalars(select(AuditEntry).where(AuditEntry.workspace_id == ctx.ws_id, AuditEntry.action.like("vuln_%"),
                                                 AuditEntry.detail.like(f"%{legacy}")).order_by(AuditEntry.id)):
        out.append({"ts": serial.iso(a.ts), "actor": a.actor, "action": a.action, "from": None, "to": None, "note": a.detail, "source": "audit"})
    out.sort(key=lambda x: x.get("ts") or "")
    return {"id": f.id, "state": p["state"], "state_vi": pf.STATE_VI.get(p["state"]), "events": out}


# ------------------------------------------------------------------ chuyển trạng thái
class TransitionIn(BaseModel):
    action: str = Field(description="assign | start_dev | request_cr | deploy | request_rescan | close | back | update | reopen | note")
    note: str = Field(default="", max_length=500)
    owner: str = Field(default="", max_length=120)
    due: str = Field(default="", description="YYYY-MM-DD")
    impact: str = Field(default="", max_length=500)
    compat: str = Field(default="", max_length=500)
    cr_id: str = Field(default="", max_length=80)
    cr_link: str = Field(default="", max_length=300)
    window_start: str = ""
    window_end: str = ""


@router.post("/vulns/{fid}/transition", summary="Chuyển trạng thái vòng đời vá")
def transition(fid: int, body: TransitionIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    a, t = _actor(ctx), ctx.tier
    if body.action == "assign":
        _run(db, pf.assign, db, f, a, t, body.owner, body.due, body.impact, body.compat, body.note)
    elif body.action == "reopen":
        _run(db, pf.reopen, db, f, a, t, body.note)
    elif body.action == "note":
        _run(db, pf.add_note, db, f, a, body.note)
    else:
        _run(db, pf.step, db, f, a, t, body.action, note=body.note, impact=body.impact, compat=body.compat,
             cr_id=body.cr_id, cr_link=body.cr_link, window_start=body.window_start, window_end=body.window_end)
    return _done(db, ctx, f)


@router.post("/vulns/{fid}/rescan", summary="Quét lại tài sản theo SBOM đang giữ; ở 'Chờ quét lại' thì đóng nếu hết bản lỗi")
def rescan(fid: int, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    scan = _run(db, pf.rescan, db, f, _actor(ctx), ctx.tier)
    return _done(db, ctx, f, {"scan": scan})


class MitigationIn(BaseModel):
    kind: str = Field(description="virtual_patch | ip_block | ips | firewall | endpoint | waf")
    target: str = Field(default="", max_length=400, description="IP (ip_block, cách nhau dấu phẩy) hoặc mô tả rule")
    owner: str = Field(default="", max_length=120)
    evidence: str = Field(default="", max_length=300, description="Link bằng chứng http(s), bắt buộc với biện pháp ghi nhận thủ công")
    note: str = Field(default="", max_length=300)


class CannotPatchIn(BaseModel):
    reason_code: str = Field(description="incompatible | no_fix | business")
    reason: str = Field(max_length=500)
    mitigations: list[MitigationIn] = Field(default_factory=list, max_length=6)


@router.post("/vulns/{fid}/cannot-patch", summary="Không vá được: lý do + biện pháp tạm; không có biện pháp thì chuyển quản lý quyết")
def cannot_patch(fid: int, body: CannotPatchIn, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    res = _run(db, pf.cannot_patch, db, f, _actor(ctx), ctx.tier, body.reason_code, body.reason, [m.model_dump() for m in body.mitigations])
    return _done(db, ctx, f, res)


@router.post("/vulns/{fid}/mitigations/{idx}/apply", summary="Quản lý ATTT bật biện pháp tạm chạy thật (vá ảo, chặn IP) do Đội điều tra đề xuất")
def apply_mitigation(fid: int, idx: int, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    result = _run(db, pf.apply_mitigation, db, f, _actor(ctx), ctx.tier, idx)
    return _done(db, ctx, f, {"result": result})


class MmDecisionIn(BaseModel):
    decision: str = Field(description="accept_risk | force_patch")
    reason: str = Field(default="", max_length=500)
    until: str = Field(default="", description="YYYY-MM-DD, bắt buộc khi accept_risk (≤ 90 ngày, KEV ≤ 30 ngày)")
    owner: str = Field(default="", max_length=120, description="bắt buộc khi force_patch")
    due: str = Field(default="", description="YYYY-MM-DD, tùy chọn khi force_patch")


@router.post("/vulns/{fid}/mm-decision", summary="Quyết định của Quản lý ATTT cho mục đã chuyển MM")
def mm_decision(fid: int, body: MmDecisionIn, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    _run(db, pf.mm_decision, db, f, _actor(ctx), ctx.tier, body.decision, body.reason, body.until, body.owner, body.due)
    return _done(db, ctx, f)


class PocIn(BaseModel):
    url: str = Field(default="", max_length=300, description="Link PoC công khai; để trống để bỏ đánh dấu (Đội điều tra)")
    note: str = Field(default="", max_length=300)


@router.post("/vulns/{fid}/poc", summary="Đánh dấu có PoC công khai (đặt tay, kèm link nguồn)")
def poc(fid: int, body: PocIn, ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    f = _finding(db, ctx, fid)
    _run(db, pf.set_poc, db, f, _actor(ctx), ctx.tier, body.url, body.note)
    return _done(db, ctx, f)


# ------------------------------------------------------------------ SBOM của tài sản
@router.post("/assets/{aid}/sbom", summary="Tải lên hoặc thay SBOM của một tài sản đã có (dùng cho quét lại)")
async def replace_sbom(aid: int, file: UploadFile | None = File(default=None), text: str = Form(default=""),
                       filename: str = Form(default=""), online: bool = Form(default=True),
                       ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    """Đọc file phụ thuộc như /api/uploads/deps (package.json, requirements.txt, pom.xml, go.mod...) nhưng thay
    danh sách thư viện của tài sản có sẵn thay vì tạo tài sản mới. Chạy so khớp để tìm lỗ hổng mới; không tự đóng mục nào."""
    from ..agents.exposure import scan_assets

    a = db.get(Asset, aid)
    if not a or a.workspace_id != ctx.ws_id:
        raise HTTPException(404, "Không có tài sản")
    if not rate_limiter.hit(f"up:{ctx.ws_id}", 30, 3600):
        raise HTTPException(429, "Tối đa 30 lần tải mỗi giờ")
    fn, content = await _read(file, text, 1_000_000)
    name = filename or fn or "dependencies"
    try:
        kind, comps = deps_parser.parse(name, content)
    except DepsError as e:
        raise HTTPException(400, str(e))
    up = Upload(workspace_id=ctx.ws_id, kind="deps", filename=name[:200], detected_format=kind, status="processing")
    db.add(up)
    db.flush()
    before = len(a.components or [])
    a.components, a.upload_id = comps, up.id
    created = scan_assets(db, ctx.ws_id, [a], online=online, ai_top=0, upload_id=up.id)
    up.status = "done"
    up.result = {"components": len(comps), "findings": len(created), "asset_id": a.id, "replaced": before}
    up.message = f"Thay SBOM của {a.name}: {before} → {len(comps)} thư viện ({kind}); {len(created)} lỗ hổng mới."
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="asset_sbom_replace", detail=up.message))
    db.commit()
    bus.publish(ctx.ws_id, "update", {"assets": [a.id]})
    return {"upload_id": up.id, "asset_id": a.id, "format": kind, "components": len(comps), "new_findings": [f.id for f in created],
            "message": up.message}
