"""Middleware của ví mẫu: chặn IP đã được duyệt chặn, ghi mỗi request thành một LogEvent JSON."""
from __future__ import annotations

import json
import re
import time

from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from ..db import session_scope
from ..models import BlockedIp, LogRow, Workspace, utcnow
from ..security import client_ip

SIM_HOST = "simulator"


def classify(path: str, method: str) -> str:
    p = path.lower()
    if "/login" in p:
        return "login"
    if "/ipn" in p:
        return "ipn"
    if "/transfer" in p:
        return "transfer"
    if "/beneficiar" in p:
        return "beneficiary_add"
    if re.search(r"/(orders|payments)/", p):
        return "order_view"
    if "/admin" in p:
        return "admin"
    if p.endswith("/me"):
        return "balance"
    return "other"


def _is_blocked(ws: str, ip: str) -> bool:
    with session_scope() as db:
        return db.scalar(select(BlockedIp.id).where(BlockedIp.workspace_id == ws, BlockedIp.ip == ip).limit(1)) is not None


def _virtual_patch_hit(ws: str, blob: str) -> str | None:
    """Vá ảo: chặn request chứa payload khai thác của CVE đang được bật vá ảo."""
    from ..agents.detect import EXPLOIT_SIGS
    from ..models import PreventionPolicy

    with session_scope() as db:
        cves = {x.target for x in db.scalars(select(PreventionPolicy).where(
            PreventionPolicy.workspace_id == ws, PreventionPolicy.kind == "virtual_patch", PreventionPolicy.enabled.is_(True)))}
    if not cves:
        return None
    from ..agents.detect import normalize_payload

    blob = blob + " " + normalize_payload(blob)
    for _, rx, cve in EXPLOIT_SIGS:
        if cve in cves and rx.search(blob):
            return cve
    return None


def _write(row: dict) -> None:
    with session_scope() as db:
        if db.get(Workspace, row["workspace_id"]) is None:
            return
        db.add(LogRow(**row))


_SECRET_KEYS = {"password", "otp", "token", "signature", "secret", "secretkey", "accesskey", "pin"}
MAX_BODY = 16_384


def _mask(v):
    if isinstance(v, dict):
        return {k: ("***" if k.lower() in _SECRET_KEYS else _mask(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [_mask(x) for x in v[:20]]
    return v


async def _body_excerpt(request: Request) -> str:
    """Trích body JSON (đã che mật khẩu, OTP, chữ ký) để rule khai thác và vá ảo quét được payload nằm trong body."""
    if request.method not in ("POST", "PUT", "PATCH"):
        return ""
    try:
        if int(request.headers.get("content-length") or 0) > MAX_BODY:
            return ""
        raw = await request.body()  # Starlette lưu lại body nên endpoint phía sau vẫn đọc được
        if not raw:
            return ""
        try:
            return json.dumps(_mask(json.loads(raw)), ensure_ascii=False, separators=(",", ":"))[:600]
        except Exception:
            return raw[:300].decode("utf-8", "replace")
    except Exception:
        return ""


class MomoLogMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith("/momo/"):
            return await call_next(request)
        parts = path.split("/")
        ws = parts[2] if len(parts) > 2 else ""
        if len(parts) > 3 and parts[3] == "lab":
            # cổng vào hạ tầng mẫu (lab.py): không phải request tới API ví; DC và EDR mẫu tự ghi event của chúng
            return await call_next(request)
        ip = client_ip(request)
        request.state.ip = ip
        attack_id = None
        if request.client and request.client.host == SIM_HOST:
            attack_id = request.headers.get("x-sim-attack") or None
        t0 = time.perf_counter()
        from ..agents.detect import payload_blob

        body_txt = await _body_excerpt(request)
        blob = payload_blob(path, request.url.query or "", request.headers.get("user-agent", ""),
                            " ".join(request.headers.get(h, "") for h in ("referer", "x-api-version", "x-forwarded-host")), body=body_txt)
        vp = await run_in_threadpool(_virtual_patch_hit, ws, blob)
        if await run_in_threadpool(_is_blocked, ws, ip):
            response = JSONResponse({"detail": "IP của bạn đã bị đội ATTT chặn"}, status_code=403)
            request.state.result = "fail"
            request.state.extra = {"reason": "ip_blocked"}
        elif vp:
            response = JSONResponse({"detail": "Yêu cầu bị chặn bởi lớp bảo vệ"}, status_code=403)
            request.state.result = "fail"
            request.state.extra = {"reason": "virtual_patch", "cve": vp}
        else:
            response = await call_next(request)
        st = request.state
        status = response.status_code
        row = {
            "workspace_id": ws, "ts": utcnow(), "source": "momo-mini",
            "user": str(getattr(st, "user", "") or "")[:120], "ip": ip,
            "device": str(getattr(st, "device", "") or request.headers.get("x-device", "") or request.headers.get("user-agent", ""))[:200],
            "method": request.method, "endpoint": path[len(f"/momo/{ws}"):][:300] or "/", "status": status,
            "result": getattr(st, "result", "") or ("success" if status < 400 else "fail"),
            "event_type": getattr(st, "event_type", "") or classify(path, request.method),
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            "extra": {**(getattr(st, "extra", {}) or {}),
                      **({"sid": st.wallet_tok["sid"]} if isinstance(getattr(st, "wallet_tok", None), dict) and st.wallet_tok.get("sid") else {}),
                      **({"query": request.url.query[:300]} if request.url.query else {}),
                      **({"body": body_txt} if body_txt else {}),
                      **({"integrity": "fail"} if request.headers.get("x-app-integrity", "").lower() == "fail" else {}),
                      **({"ua": request.headers.get("user-agent", "")[:200]} if request.headers.get("user-agent") else {}),
                      **({"hdr": " ".join(request.headers.get(h, "") for h in ("referer", "x-api-version", "x-forwarded-host"))[:300]}
                         if any(request.headers.get(h) for h in ("referer", "x-api-version", "x-forwarded-host")) else {})},
            "attack_id": attack_id,
        }
        try:
            await run_in_threadpool(_write, row)
        except Exception:  # không để lỗi ghi log làm hỏng request
            pass
        return response
