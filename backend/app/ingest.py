"""Xử lý dữ liệu do người dùng đưa vào: file phụ thuộc, file log, log/SBOM qua API (US-4.2, 5.3, 12.1)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from .agents import pipeline
from .agents.exposure import scan_assets
from .models import Asset, LogRow, Upload
from .parsers import deps as deps_parser
from .parsers import logs as log_parser
from .schemas import FieldMapping


def ingest_deps(db: Session, ws: str, filename: str, content: str, *, source: str = "upload", asset_name: str = "",
                internet_facing: bool = True, payment_flow: bool = False) -> dict:
    kind, comps = deps_parser.parse(filename, content)
    up = Upload(workspace_id=ws, kind="deps", filename=filename[:200], detected_format=kind, status="processing")
    db.add(up)
    db.flush()
    a = Asset(workspace_id=ws, name=asset_name or f"{filename} (tải lên)", kind="project", internet_facing=internet_facing,
              payment_flow=payment_flow, components=comps, source=source, upload_id=up.id)
    db.add(a)
    db.flush()
    created = scan_assets(db, ws, [a], online=True, ai_top=2, upload_id=up.id)
    up.status = "done"
    up.result = {"components": len(comps), "findings": len(created), "kev": sum(1 for f in created if (f.data or {}).get("kev")),
                 "asset_id": a.id}
    up.message = f"Đọc {len(comps)} thư viện ({kind}); {len(created)} lỗ hổng đánh trúng."
    db.commit()
    return {"upload_id": up.id, "asset_id": a.id, "format": kind, "components": len(comps), "findings": [f.id for f in created],
            "message": up.message}


def _store_events(db: Session, ws: str, events: list[dict], *, source: str, upload_id: int | None) -> int:
    rows = [LogRow(workspace_id=ws, source=source, upload_id=upload_id, processed=upload_id is not None, **e) for e in events]
    db.add_all(rows)
    db.flush()
    return len(rows)


def ingest_log_file(db: Session, ws: str, filename: str, content: str) -> dict:
    lines = log_parser.read_lines(content)
    fmt, info = log_parser.detect_format(lines)
    up = Upload(workspace_id=ws, kind="logs", filename=filename[:200], detected_format=fmt, status="processing")
    db.add(up)
    db.flush()
    if fmt.startswith("unknown"):
        mp = log_parser.propose_mapping(lines, fmt, info)
        preview = log_parser.apply_mapping(lines[:10], mp)
        up.status, up.mapping, up.content = "needs_confirmation", mp.model_dump(), content
        up.message = "Định dạng chưa có sẵn. Hệ thống đã đề xuất cách đọc các cột, vui lòng xác nhận trước khi phân tích."
        db.commit()
        return {"upload_id": up.id, "status": up.status, "format": fmt, "mapping": up.mapping,
                "preview": [{**p, "ts": p["ts"].isoformat()} for p in preview], "message": up.message}
    events = log_parser.parse_known(fmt, info, lines)
    return _analyze_upload(db, ws, up, events)


def confirm_mapping(db: Session, ws: str, up: Upload, mapping: dict) -> dict:
    mp = FieldMapping.model_validate(mapping)
    events = log_parser.apply_mapping(up.content.splitlines(), mp)
    up.mapping, up.content = mp.model_dump(), ""
    return _analyze_upload(db, ws, up, events)


def _analyze_upload(db: Session, ws: str, up: Upload, events: list[dict]) -> dict:
    if not events:
        up.status, up.message = "error", "Không đọc được dòng log hợp lệ nào (thiếu thời gian hoặc sai định dạng)."
        db.commit()
        return {"upload_id": up.id, "status": up.status, "message": up.message}
    n = _store_events(db, ws, events, source="upload", upload_id=up.id)
    db.commit()
    res = pipeline.run(db, ws, upload_id=up.id)
    up.status = "done"
    up.result = {"events": n, "findings": res["findings"], "incidents": res["incidents"]}
    up.message = f"Đã phân tích {n} dòng log; {res['findings']} phát hiện, {len(res['incidents'])} sự cố."
    db.commit()
    return {"upload_id": up.id, "status": "done", "format": up.detected_format, "events": n, **res, "message": up.message}


def ingest_api_logs(db: Session, ws: str, records: list[dict], *, wait: bool = False) -> dict:
    """Log gửi qua API đi đúng luồng như log của ví mẫu (pipeline live)."""
    events, bad = [], 0
    for r in records:
        n = log_parser._norm({k: r.get(k) for k in ("ts", "ip", "user", "endpoint", "method", "status", "result", "device", "event_type")} | {"extra": r.get("extra") or {}})
        if n:
            events.append(n)
        else:
            bad += 1
    n = _store_events(db, ws, events, source="api", upload_id=None)
    db.commit()
    if not n:
        return {"accepted": 0, "rejected": bad, "status": "done", "findings": 0, "incidents": []}
    if not wait:
        # Nhận log xong trả lời ngay; phân tích chạy nền, sự cố hiện trên dashboard qua SSE
        import threading

        from .db import session_scope

        def _bg():
            with session_scope() as s2:
                pipeline.run(s2, ws)

        threading.Thread(target=_bg, daemon=True).start()
        return {"accepted": n, "rejected": bad, "status": "processing"}
    res = pipeline.run(db, ws)
    return {"accepted": n, "rejected": bad, "status": "done", "findings": res["findings"], "incidents": res["incidents"]}
