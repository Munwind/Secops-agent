"""Bảng quan sát tác tử: tác tử nào chạy, gọi mô hình hay công cụ gì, mất bao lâu, bao nhiêu token, lỗi ra sao;
và độ khớp giữa kết luận của tác tử với quyết định của chuyên viên."""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import feedback, telemetry
from ..config import settings
from ..db import get_db
from ..llm.client import llm
from ..models import AgentRun, utcnow
from .deps import Ctx, current

router = APIRouter(prefix="/api", tags=["observability"])

OK = {"ok", "ok_retry", "cache", "fake"}
FAIL = {"schema_error", "unavailable", "error", "circuit_open"}


def _pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(q * (len(xs) - 1) + 0.5))], 1)


def _new() -> dict:
    return {"calls": 0, "tool_calls": 0, "ok": 0, "fail": 0, "busy": 0, "cache": 0, "lat": [], "prompt_tokens": 0,
            "completion_tokens": 0, "estimated": False, "last": None, "tasks": set()}


@router.get("/agents/activity")
def activity(hours: int = Query(24, ge=1, le=24 * 7), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    telemetry.flush()
    since = utcnow() - timedelta(hours=hours)
    # việc của workspace này + việc chung của hệ thống (đồng bộ lỗ hổng...) không gắn workspace
    q = select(AgentRun).where(AgentRun.ts >= since, or_(AgentRun.workspace_id == ctx.ws_id, AgentRun.workspace_id.is_(None)))
    runs = list(db.scalars(q.order_by(AgentRun.id.desc()).limit(20000)))
    agg: dict[str, dict] = defaultdict(_new)
    hourly: dict[str, dict] = defaultdict(lambda: {"ok": 0, "fail": 0})
    for r in runs:
        a = agg[r.agent]
        a["tool_calls" if r.kind == "tool" else "calls"] += 1
        a["tasks"].add(r.task)
        if r.status in OK:
            a["ok"] += 1
        elif r.status in FAIL:
            a["fail"] += 1
        elif r.status == "busy":
            a["busy"] += 1
        if r.status == "cache":
            a["cache"] += 1
        if r.status not in ("cache", "off", "busy"):
            a["lat"].append(r.latency_ms)
        a["prompt_tokens"] += r.prompt_tokens
        a["completion_tokens"] += r.completion_tokens
        a["estimated"] |= r.tokens_estimated
        a["last"] = a["last"] or r.ts
        hourly[r.ts.replace(minute=0, second=0, microsecond=0).isoformat()]["fail" if r.status in FAIL else "ok"] += 1
    priced = settings.llm_price_in_per_m > 0 or settings.llm_price_out_per_m > 0
    agents = []
    for name, a in agg.items():
        n = a["ok"] + a["fail"]
        cost = (a["prompt_tokens"] * settings.llm_price_in_per_m + a["completion_tokens"] * settings.llm_price_out_per_m) / 1e6
        agents.append({"agent": name, "tasks": sorted(a["tasks"]), "calls": a["calls"], "tool_calls": a["tool_calls"], "ok": a["ok"],
                       "fail": a["fail"], "busy": a["busy"], "cache": a["cache"], "error_rate": round(a["fail"] / n, 3) if n else None,
                       "p50_ms": _pct(a["lat"], 0.5), "p95_ms": _pct(a["lat"], 0.95), "prompt_tokens": a["prompt_tokens"],
                       "completion_tokens": a["completion_tokens"], "tokens_estimated": a["estimated"],
                       "cost_usd": round(cost, 4) if priced else None, "last_at": a["last"].isoformat() + "Z" if a["last"] else None})
    agents.sort(key=lambda x: -(x["calls"] + x["tool_calls"]))
    recent = [{"id": r.id, "ts": r.ts.isoformat() + "Z", "agent": r.agent, "kind": r.kind, "task": r.task, "model": r.model,
               "status": r.status, "latency_ms": r.latency_ms, "tokens": r.prompt_tokens + r.completion_tokens,
               "tokens_estimated": r.tokens_estimated, "ref": r.ref, "system": r.workspace_id is None, "detail": r.detail} for r in runs[:80]]
    return {
        "hours": hours,
        "mode": llm.mode,
        "model": settings.llm_model,
        "model_large": settings.llm_model_large,
        "busy": llm.busy,
        "price_configured": priced,
        "totals": {"runs": len(runs), "fail": sum(a["fail"] for a in agents),
                   "tokens": sum(a["prompt_tokens"] + a["completion_tokens"] for a in agents)},
        "agents": agents,
        "hourly": [{"hour": k + "Z", **v} for k, v in sorted(hourly.items())],
        "recent": recent,
    }


@router.get("/agents/feedback")
def agent_feedback(days: int = Query(30, ge=1, le=90), ctx: Ctx = Depends(current), db: Session = Depends(get_db)):
    return feedback.summary(db, ctx.ws_id, days)
