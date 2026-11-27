"""API vận hành: trạng thái chịu lỗi của hệ thống (LLM, cầu dao, key, hàng đợi, tác vụ nền).

Không bao giờ trả giá trị API key; chỉ trả số lượng key và trạng thái.
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from ..config import settings
from ..llm.client import llm
from .deps import Ctx, current

log = logging.getLogger("ops")
router = APIRouter(prefix="/api", tags=["ops"])

# lần chạy gần nhất của từng tác vụ nền, ghi bằng listener của APScheduler
_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()
_listening = [False]


def _iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z") if ts else None


def _on_job(ev) -> None:
    with _jobs_lock:
        d = _jobs.setdefault(ev.job_id, {"runs": 0, "errors": 0})
        d["runs"] += 1
        d["last_run"] = time.time()
        if getattr(ev, "exception", None) is not None:
            d["errors"] += 1
            d["last_error"] = type(ev.exception).__name__
            d["last_error_at"] = time.time()


def attach_scheduler_listener() -> None:
    """Gắn listener một lần. Gọi khi module được nạp; lỗi (thiếu APScheduler...) không làm hỏng API."""
    if _listening[0]:
        return
    try:
        from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED

        from ..scheduler import sched

        sched.add_listener(_on_job, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
        _listening[0] = True
    except Exception as e:  # pragma: no cover
        log.debug("Không gắn được listener của scheduler: %s", e)


def _scheduler_status() -> dict:
    try:
        from ..scheduler import sched
    except Exception:  # pragma: no cover
        return {"enabled": settings.scheduler_enabled, "running": False, "jobs": []}
    jobs = []
    if sched.running:
        for j in sched.get_jobs():
            with _jobs_lock:
                d = dict(_jobs.get(j.id, {}))
            nxt = getattr(j, "next_run_time", None)
            jobs.append({"id": j.id, "next_run": nxt.isoformat() if nxt else None, "last_run": _iso(d.get("last_run")),
                         "runs": d.get("runs", 0), "errors": d.get("errors", 0), "last_error": d.get("last_error", ""),
                         "last_error_at": _iso(d.get("last_error_at"))})
    return {"enabled": settings.scheduler_enabled, "running": bool(sched.running), "tracking": _listening[0], "jobs": jobs}


@router.get("/ops/status")
def ops_status(ctx: Ctx = Depends(current)):
    """Trạng thái vận hành cho người trực: LLM có đang dùng được không, hay hệ thống đang chạy chế độ chỉ rule."""
    s = llm.status()
    reasons = []
    if s["mode"] == "off":
        reasons.append("LLM đang tắt (LLM_MODE=off)")
    elif s["mode"] == "nvidia":
        if not s["keys"]["keys"]:
            reasons.append("Không có API key")
        if s["circuit"]["state"] == "open":
            reasons.append(f"Cầu dao mở sau {s['circuit']['consecutive_failures']} lỗi liên tiếp, thử lại sau {s['circuit']['retry_in_s']}s")
        if s["keys"]["keys"] and s["keys"]["dead"] + s["keys"]["cooling"] >= s["keys"]["keys"]:
            reasons.append("Mọi API key đang bị giới hạn hoặc bị từ chối")
    return {
        "llm": {"mode": s["mode"], "model": s["model"], "model_large": s["model_large"], "busy": s["busy"],
                "circuit": s["circuit"], "keys": s["keys"], "queue": s["queue"], "timeouts": s["timeouts"],
                "last_error": s["stats"]["last_error"], "last_error_at": _iso(s["stats"]["last_error_at"]),
                "counters": {k: s["stats"][k] for k in ("calls", "cache_hits", "errors", "rejected_schema", "busy", "timeouts", "retries", "circuit_open")}},
        "degraded": bool(s["degraded"]),
        "degraded_reasons": reasons,
        "degraded_note": "Chế độ suy giảm: phát hiện bằng rule và playbook vẫn chạy; tín hiệu vùng xám giữ thành cảnh báo và được đánh giá lại khi LLM trở lại."
        if s["degraded"] else "",
        "scheduler": _scheduler_status(),
    }


attach_scheduler_listener()
