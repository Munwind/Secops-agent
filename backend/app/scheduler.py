"""Tác vụ nền chạy trong cùng tiến trình (Render free chỉ đủ 1 service): APScheduler."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from apscheduler.schedulers.background import BackgroundScheduler
from sqlalchemy import select

from .agents import pipeline
from .agents.exposure import fill_pending_remediation
from .agents.threat_intel import summarize_pending
from .config import settings
from .db import session_scope
from .intel.sync import sync_all
from .llm.client import llm, low_priority
from .models import LogRow, Workspace, utcnow
from .target import traffic
from .workspace import cleanup_expired

log = logging.getLogger("scheduler")
_pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="detect")
sched = BackgroundScheduler(timezone="UTC", job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": 30})


def active_workspaces(minutes: int = 60) -> list[str]:
    with session_scope() as db:
        since = utcnow() - timedelta(minutes=minutes)
        return [w.id for w in db.scalars(select(Workspace).where((Workspace.last_active >= since) | (Workspace.is_fixed.is_(True))))]


def job_detect() -> None:
    with session_scope() as db:
        ws_ids = list(db.scalars(select(LogRow.workspace_id).where(LogRow.processed.is_(False)).distinct()))
    def one(ws: str) -> None:
        try:
            with session_scope() as db, low_priority():
                pipeline.run(db, ws)
        except Exception as e:
            log.exception("pipeline %s lỗi: %s", ws, e)

    # mỗi workspace một luồng: giám khảo này không phải chờ traffic nền của workspace khác
    list(_pool.map(one, ws_ids))


def job_traffic() -> None:
    for ws in active_workspaces():
        try:
            traffic.tick(ws)
        except Exception as e:
            log.warning("traffic %s lỗi: %s", ws, e)


def job_intel() -> None:
    with session_scope() as db:
        sync_all(db, online=True)


def job_epss() -> None:
    """Tra EPSS của FIRST cho các CVE đang có (điểm cập nhật mỗi ngày). Lỗi mạng thì giữ bản cũ."""
    from .vuln_score import sync_epss

    with session_scope() as db:
        sync_epss(db)


def job_ioc() -> None:
    """Đồng bộ IOC công khai (abuse.ch Feodo Tracker, SSL Blacklist; CC0). Lỗi mạng thì giữ bản cũ."""
    from .intel.ioc import sync_ioc

    with session_scope() as db:
        sync_ioc(db, online=True)


def job_retriage() -> None:
    if not llm.has_spare(0.7):
        return
    with session_scope() as db, low_priority():
        pipeline.retriage_pending(db, limit=6)


def job_reopen_expired_risk() -> None:
    """Hết hạn chấp nhận rủi ro thì lỗ hổng tự mở lại, ghi nhật ký."""
    from .models import AuditEntry, Finding

    today = utcnow().strftime("%Y-%m-%d")
    with session_scope() as db:
        for f in db.scalars(select(Finding).where(Finding.kind == "exposure", Finding.status == "accepted")):
            if (f.data or {}).get("accept_until", "9999") < today:
                f.status = "open"
                db.add(AuditEntry(workspace_id=f.workspace_id, actor="Hệ thống", action="vuln_reopen",
                                  detail=f"Hết hạn chấp nhận rủi ro, mở lại {f.vuln_id} trong {f.package}"))


def job_ai_backfill() -> None:
    if not llm.has_spare(0.3):
        return
    with session_scope() as db, low_priority():
        summarize_pending(db, limit=4)
    with session_scope() as db, low_priority():
        fill_pending_remediation(db, limit=3)


def start() -> None:
    sched.add_job(job_detect, "interval", seconds=2, id="detect")
    if settings.traffic_enabled:
        sched.add_job(job_traffic, "interval", seconds=10, id="traffic")
    if settings.intel_sync_enabled:
        sched.add_job(job_intel, "interval", hours=1, id="intel", next_run_time=utcnow() + timedelta(seconds=20))
        sched.add_job(job_ioc, "interval", hours=1, id="ioc", next_run_time=utcnow() + timedelta(seconds=40))
        sched.add_job(job_epss, "interval", hours=12, id="epss", next_run_time=utcnow() + timedelta(seconds=60))
    sched.add_job(job_ai_backfill, "interval", minutes=2, id="ai_backfill")
    sched.add_job(job_retriage, "interval", seconds=20, id="retriage")
    sched.add_job(cleanup_expired, "interval", hours=6, id="cleanup")
    sched.add_job(job_reopen_expired_risk, "interval", hours=1, id="reopen_risk")
    sched.start()


def stop() -> None:
    if sched.running:
        sched.shutdown(wait=False)
