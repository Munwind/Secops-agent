"""Hệ thống đa tác tử SecOps: backend FastAPI (một service gộp: API + agent + ví mẫu + tác vụ nền)."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from . import events as bus
from .api import admin, dashboard, graph, investigate, ioc, observability, ops, public, uploads, vulns
from .config import settings
from .db import init_db, session_scope
from .intel.sync import status as intel_status
from .intel.sync import sync_all
from .llm.client import llm
from .models import Vulnerability
from .target.middleware import MomoLogMiddleware
from .target.momo import router as momo_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("main")


def bootstrap(start_scheduler: bool = True) -> None:
    init_db()
    with session_scope() as db:
        if (db.scalar(select(func.count()).select_from(Vulnerability)) or 0) == 0:
            log.info("Nạp snapshot lỗ hổng: %s", sync_all(db, online=False))
        else:
            intel_status.update(kev_source="db", osv_source="db")
    from .workspace import ensure_fixed_workspace

    ensure_fixed_workspace()
    if start_scheduler and settings.scheduler_enabled:
        from . import scheduler

        scheduler.start()


@asynccontextmanager
async def lifespan(app: FastAPI):
    bus.bind_loop(asyncio.get_running_loop())
    bootstrap()
    log.info("LLM mode: %s, model: %s", llm.mode, settings.llm_model)
    yield
    from . import scheduler

    scheduler.stop()


app = FastAPI(
    title="Hệ thống đa tác tử SecOps: API",
    version="1.0.0",
    description="Agent AI phân tích lỗ hổng, log và đề xuất phản ứng; con người duyệt trước khi hành động. "
                "API công khai ở nhóm `/api/v1` (header `X-API-Key`).",
    lifespan=lifespan,
)
origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins or ["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])
app.add_middleware(MomoLogMiddleware)
app.include_router(dashboard.router)
app.include_router(admin.router)
app.include_router(investigate.router)
app.include_router(graph.router)
app.include_router(ops.router)
app.include_router(observability.router)
app.include_router(vulns.router)
app.include_router(ioc.router)
app.include_router(uploads.router)
app.include_router(public.router)
app.include_router(momo_router)


@app.get("/health", tags=["Hệ thống"])
def health():
    return {"ok": True, "llm_mode": llm.mode, "llm_busy": llm.busy, "intel": intel_status}


_dist = Path(settings.web_dist)
if _dist.is_dir() and (_dist / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(_dist), html=True), name="web")
