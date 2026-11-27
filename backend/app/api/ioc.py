"""API kho IOC: tra cứu, lọc, thêm/xóa IOC riêng của workspace (Đội điều tra trở lên), xuất CSV/STIX, trạng thái nguồn."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..intel import ioc as store  # import để bảng ioc_indicators, ioc_feed_state được tạo lúc khởi động
from ..models import AuditEntry, Incident, utcnow
from .deps import Ctx, current, require_lead, require_tier2

router = APIRouter(prefix="/api", tags=["ioc"])
MAX_DAYS = 365


def _actor(ctx: Ctx) -> str:
    return ctx.display_name or ctx.username


def _scope_filter(q, ctx: Ctx, scope: str):
    if scope == "global":
        return q.where(store.Ioc.workspace_id == store.GLOBAL)
    if scope == "workspace":
        return q.where(store.Ioc.workspace_id == ctx.ws_id)
    return q.where(store.Ioc.workspace_id.in_([store.GLOBAL, ctx.ws_id]))


def _query(ctx: Ctx, q: str, type: str, source: str, scope: str, active: str):
    now = utcnow()
    stmt = _scope_filter(select(store.Ioc), ctx, scope)
    if type:
        stmt = stmt.where(store.Ioc.type == type)
    if source:
        stmt = stmt.where(store.Ioc.source == source)
    if q.strip():
        like = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(store.Ioc.value).like(like), func.lower(store.Ioc.description).like(like)))
    if active == "true":
        stmt = stmt.where(or_(store.Ioc.expires_at.is_(None), store.Ioc.expires_at > now))
    elif active == "false":
        stmt = stmt.where(store.Ioc.expires_at.is_not(None), store.Ioc.expires_at <= now)
    return stmt


@router.get("/ioc")
def list_ioc(q: str = "", type: str = "", source: str = "", scope: str = Query("all", pattern="^(all|global|workspace)$"),
             active: str = Query("true", pattern="^(true|false|all)$"), limit: int = Query(100, ge=1, le=500),
             offset: int = Query(0, ge=0), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Danh sách IOC (chung + riêng của workspace), lọc theo kiểu, nguồn, phạm vi, còn hiệu lực, từ khóa."""
    store.ensure_loaded(db)
    stmt = _query(ctx, q, type, source, scope, active)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(store.Ioc.workspace_id.desc(), store.Ioc.last_seen.desc(), store.Ioc.id.desc())
                      .offset(offset).limit(limit))
    now = utcnow()
    return {"total": total, "items": [store.as_dict(i, now) for i in rows], "types": store.TYPE_VI}


@router.get("/ioc/lookup")
def lookup(value: str = Query(min_length=1, max_length=500), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Giá trị có phải IOC đã biết không (dùng cho Truy vết). Tra cả IOC đã hết hạn để biết lịch sử."""
    store.ensure_loaded(db)
    v = value.strip()
    typ = store.detect_type(v)
    obs = {"ip": "ip", "cidr": "", "domain": "domain", "url": "url", "md5": "hash", "sha1": "hash", "sha256": "hash",
           "user_agent": "user_agent"}.get(typ, "")
    active = store.match_value(store.build_index(db, ctx.ws_id), obs, v) if obs else []
    now = utcnow()
    # khớp chính xác (kể cả đã hết hạn) để trả lịch sử
    exact = []
    try:
        norm = store.normalize(typ, v) if typ else ""
    except ValueError:
        norm = ""
    if norm:
        stmt = _scope_filter(select(store.Ioc), ctx, "all").where(store.Ioc.type == typ, store.Ioc.value == norm)
        exact = [store.as_dict(i, now) for i in db.scalars(stmt)]
    act_ids = {r["id"] for r in active}
    seen = set()
    matches = []
    for i in db.scalars(select(store.Ioc).where(store.Ioc.id.in_(act_ids))) if act_ids else []:
        matches.append(store.as_dict(i, now))
        seen.add(i.id)
    matches += [x for x in exact if x["id"] not in seen]
    return {"value": v, "type": typ, "known": bool(active), "ever_listed": bool(matches), "matches": matches}


class IocIn(BaseModel):
    value: str = Field(min_length=1, max_length=500)
    type: str = Field(default="", max_length=16)
    confidence: int = Field(default=70, ge=0, le=100)
    tags: list[str] = Field(default_factory=list, max_length=20)
    description: str = Field(default="", max_length=1000)
    expires_days: int | None = Field(default=30, ge=1, le=MAX_DAYS)  # None = không hết hạn
    incident_id: int | None = None


def _incident(db: Session, ws: str, iid: int | None) -> Incident | None:
    if iid is None:
        return None
    i = db.get(Incident, iid)
    if not i or i.workspace_id != ws:
        raise HTTPException(404, "Không có sự cố")
    return i


def _add(db: Session, ctx: Ctx, body: IocIn, source: str) -> tuple[store.Ioc, bool]:
    typ = body.type or store.detect_type(body.value)
    if typ not in store.TYPES:
        raise HTTPException(422, f"Kiểu IOC không hỗ trợ: {typ}")
    exp = utcnow() + timedelta(days=body.expires_days) if body.expires_days else None
    try:
        return store.upsert(db, ctx.ws_id, typ, body.value, source=source, confidence=body.confidence, tags=body.tags,
                            description=body.description, expires_at=exp, created_by=_actor(ctx), incident_id=body.incident_id)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e


@router.post("/ioc")
def add_ioc(body: IocIn, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    """Thêm IOC riêng của workspace (Đội điều tra trở lên). Đã có thì gia hạn và gộp nhãn."""
    _incident(db, ctx.ws_id, body.incident_id)
    i, created = _add(db, ctx, body, "incident" if body.incident_id else "analyst")
    db.flush()
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="ioc_add" if created else "ioc_update",
                      incident_id=body.incident_id,
                      detail=f"{'Thêm' if created else 'Cập nhật'} IOC {i.type} {i.value} (độ tin cậy {i.confidence}, "
                             f"hết hạn {i.expires_at.date().isoformat() if i.expires_at else 'không'})"))
    db.commit()
    store.bump()
    return {"created": created, "ioc": store.as_dict(i)}


@router.delete("/ioc/{ioc_id}")
def remove_ioc(ioc_id: int, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    """Xóa IOC riêng của workspace (Đội điều tra trở lên). IOC chung từ nguồn công khai không xóa được."""
    i = db.get(store.Ioc, ioc_id)
    if not i or i.workspace_id not in (ctx.ws_id, store.GLOBAL):
        raise HTTPException(404, "Không có IOC")
    if i.workspace_id == store.GLOBAL:
        raise HTTPException(403, "IOC từ nguồn công khai không xóa được; nguồn tự cho hết hạn khi mục rời danh sách")
    detail = f"Xóa IOC {i.type} {i.value} (nguồn {i.source})"
    iid = i.incident_id
    db.delete(i)
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="ioc_remove", incident_id=iid, detail=detail))
    db.commit()
    store.bump()
    return {"ok": True}


class BulkIn(BaseModel):
    kinds: list[str] = Field(default_factory=lambda: ["ips"])  # khóa trong entities của sự cố
    values: list[str] = Field(default_factory=list, max_length=200)  # chọn tay; rỗng = lấy hết theo kinds
    confidence: int = Field(default=80, ge=0, le=100)
    expires_days: int | None = Field(default=30, ge=1, le=MAX_DAYS)
    tags: list[str] = Field(default_factory=list, max_length=20)


BULK_KINDS = {"ips": "ip", "domains": "domain", "urls": "url", "hashes": "", "user_agents": "user_agent", "iocs": ""}


@router.post("/ioc/from-incident/{iid}")
def add_from_incident(iid: int, body: BulkIn, ctx: Ctx = Depends(require_tier2), db: Session = Depends(get_db)):
    """Đưa thực thể của sự cố vào danh sách IOC (Đội điều tra trở lên). Chỉ lấy thực thể kiểu IOC được (IP, tên miền, URL, hash, UA)."""
    inc = _incident(db, ctx.ws_id, iid)
    ents = inc.entities or {}
    cand: list[tuple[str, str]] = []
    for k in body.kinds:
        if k not in BULK_KINDS:
            raise HTTPException(422, f"Không hỗ trợ loại thực thể {k}; dùng: {', '.join(BULK_KINDS)}")
        for v in ents.get(k, []) or []:
            cand.append((BULK_KINDS[k] or store.detect_type(str(v)), str(v)))
    if body.values:
        want = {v.strip() for v in body.values}
        cand = [c for c in cand if c[1] in want]
    added, updated, skipped = [], [], []
    tags = sorted(set(body.tags) | {f"incident-{iid}"})
    for typ, v in dict.fromkeys(cand):
        if typ == "ip":
            try:
                a = ipaddress.ip_address(v)
                if a.is_loopback or a.is_unspecified:
                    skipped.append({"value": v, "reason": "IP loopback/không xác định"})
                    continue
            except ValueError:
                pass
        try:
            i, created = store.upsert(db, ctx.ws_id, typ, v, source="incident", confidence=body.confidence, tags=tags,
                                      description=f"Từ sự cố #{iid}: {inc.title[:200]}",
                                      expires_at=utcnow() + timedelta(days=body.expires_days) if body.expires_days else None,
                                      created_by=_actor(ctx), incident_id=iid)
        except ValueError as e:
            skipped.append({"value": v, "reason": str(e)})
            continue
        (added if created else updated).append(f"{i.type} {i.value}")
    if added or updated:
        db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="ioc_bulk_add", incident_id=iid,
                          detail=f"Đưa {len(added)} IOC mới, cập nhật {len(updated)} IOC từ sự cố #{iid}: "
                                 + ", ".join((added + updated)[:30])))
    db.commit()
    store.bump()
    return {"added": added, "updated": updated, "skipped": skipped}


def _stix_pattern(i: store.Ioc) -> str:
    v = i.value.replace("\\", "\\\\").replace("'", "\\'")
    if i.type in ("ip", "cidr"):
        return f"[{'ipv6-addr' if ':' in i.value else 'ipv4-addr'}:value = '{v}']"
    if i.type == "domain":
        return f"[domain-name:value = '{v}']"
    if i.type == "url":
        return f"[url:value = '{v}']"
    if i.type in ("md5", "sha1", "sha256"):
        algo = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[i.type]
        obj = "x509-certificate" if "tls-cert" in (i.tags or []) else "file"
        return f"[{obj}:hashes.'{algo}' = '{v}']"
    return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{v}']"


def _ts(d) -> str:
    return (d or utcnow()).strftime("%Y-%m-%dT%H:%M:%S.000Z")


@router.get("/ioc/export")
def export_ioc(format: str = Query("csv", pattern="^(csv|stix)$"), q: str = "", type: str = "", source: str = "",
               scope: str = Query("workspace", pattern="^(all|global|workspace)$"),
               active: str = Query("true", pattern="^(true|false|all)$"), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Xuất IOC: CSV hoặc STIX 2.1 rút gọn (bundle chỉ gồm indicator). Mặc định chỉ IOC riêng của workspace."""
    store.ensure_loaded(db)
    rows = list(db.scalars(_query(ctx, q, type, source, scope, active).order_by(store.Ioc.id).limit(20000)))
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="ioc_export",
                      detail=f"Xuất {len(rows)} IOC dạng {format} (phạm vi {scope})"))
    db.commit()
    now = utcnow()
    stamp = now.strftime("%Y%m%d")
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["type", "value", "scope", "source", "confidence", "tags", "first_seen", "last_seen", "expires_at", "active", "description"])
        for i in rows:
            d = store.as_dict(i, now)
            # chặn CSV injection khi mở bằng bảng tính
            val = d["value"] if d["value"][:1] not in ("=", "+", "-", "@") else "'" + d["value"]
            w.writerow([d["type"], val, d["scope"], d["source"], d["confidence"], ";".join(d["tags"]), d["first_seen"],
                        d["last_seen"], d["expires_at"] or "", d["active"], d["description"]])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": f'attachment; filename="ioc-{stamp}.csv"'})
    objs = []
    for i in rows:
        ind = {"type": "indicator", "spec_version": "2.1",
               "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'ioc:{i.workspace_id}:{i.type}:{i.value}')}",
               "created": _ts(i.first_seen), "modified": _ts(i.last_seen), "name": f"{store.TYPE_VI.get(i.type, i.type)} {i.value}"[:200],
               "description": i.description or "", "pattern": _stix_pattern(i), "pattern_type": "stix",
               "valid_from": _ts(i.first_seen), "confidence": i.confidence, "labels": list(i.tags or []),
               "x_source": i.source, "x_scope": "global" if i.workspace_id == store.GLOBAL else "workspace"}
        if i.expires_at:
            ind["valid_until"] = _ts(i.expires_at)
        objs.append(ind)
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
    return PlainTextResponse(json.dumps(bundle, ensure_ascii=False, indent=1), media_type="application/json",
                             headers={"Content-Disposition": f'attachment; filename="ioc-{stamp}.stix.json"'})


@router.get("/ioc/feeds")
def feeds(ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    """Trạng thái nguồn IOC công khai: lần đồng bộ gần nhất, số mục, lỗi."""
    return store.feed_status(db, ctx.ws_id)


@router.post("/ioc/feeds/sync")
def feeds_sync(offline: bool = False, ctx: Ctx = Depends(require_lead), db: Session = Depends(get_db)):
    """Đồng bộ nguồn ngay (Quản lý ATTT). offline=true: nạp lại bản chụp trong repo."""
    res = store.sync_ioc(db, online=not offline)
    db.add(AuditEntry(workspace_id=ctx.ws_id, actor=_actor(ctx), action="ioc_feed_sync",
                      detail="Đồng bộ nguồn IOC: " + ", ".join(f"{k} {v.get('source')} {v.get('count')}" for k, v in res.items())))
    db.commit()
    return res
