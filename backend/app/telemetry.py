"""Ghi vết hoạt động của các tác tử: mỗi lần gọi mô hình hoặc gọi công cụ là một bản ghi AgentRun.

Dùng cho màn Hoạt động tác tử (bảng quan sát) và để tính số đo của từng tác tử.
Ghi vết không bao giờ được làm hỏng luồng chính: mọi lỗi khi ghi đều bị nuốt.
"""
from __future__ import annotations

import contextvars
import logging
import threading
import time
from contextlib import contextmanager

log = logging.getLogger(__name__)

# tên tác vụ (task) của mô hình -> tác tử chịu trách nhiệm
AGENT_OF = {
    "triage": "Log Anomaly",
    "review": "Tác tử phản biện",
    "incident": "Điều phối",
    "advisory": "Threat Intel",
    "vuln_summary": "Threat Intel",
    "remediation": "Exposure",
    "vuln_score": "Exposure",
    "rule_draft": "Rule Coverage",
    "field_mapping": "Tải dữ liệu",
    "log_query": "Hỏi log",
    "investigate": "Supervisor điều tra",
    "assistant": "Trợ lý điều tra",
}

_ws: contextvars.ContextVar[str | None] = contextvars.ContextVar("telemetry_ws", default=None)
_ref: contextvars.ContextVar[str] = contextvars.ContextVar("telemetry_ref", default="")
_tls = threading.local()


@contextmanager
def scope(ws_id: str | None, ref: str = ""):
    """Gắn workspace (và đối tượng, ví dụ 'incident:12') cho mọi lần gọi mô hình hoặc công cụ bên trong."""
    t1, t2 = _ws.set(ws_id), _ref.set(ref or _ref.get())
    try:
        yield
    finally:
        _ws.reset(t1)
        _ref.reset(t2)


def set_usage(prompt: int | None, completion: int | None) -> None:
    """Client mô hình gọi sau mỗi phản hồi để báo số token nhà cung cấp trả về."""
    _tls.usage = (prompt, completion)


def take_usage() -> tuple[int | None, int | None]:
    u = getattr(_tls, "usage", (None, None))
    _tls.usage = (None, None)
    return u


_buf: list[dict] = []
_buf_lock = threading.Lock()
_last_flush = [0.0]
FLUSH_EVERY = 3.0      # giây
FLUSH_SIZE = 50


def record(*, kind: str, task: str, status: str, latency_ms: float, model: str = "", prompt_chars: int = 0,
           output_chars: int = 0, detail: str = "", agent: str = "") -> None:
    """kind: 'llm' hoặc 'tool'. status: ok | ok_retry | cache | schema_error | unavailable | busy | circuit_open | fake | off | error.

    Chỉ đưa vào bộ đệm trong bộ nhớ; ghi xuống DB theo lô (flush) để không tranh khóa SQLite với luồng phát hiện."""
    try:
        p, c = take_usage() if kind == "llm" else (None, None)
        estimated = p is None and kind == "llm" and status in ("ok", "ok_retry", "fake", "schema_error")
        if estimated:  # nhà cung cấp không trả số token: ước lượng 1 token ~ 4 ký tự, ghi rõ là ước lượng
            p, c = prompt_chars // 4, output_chars // 4
        row = dict(workspace_id=_ws.get(), ref=_ref.get()[:60], kind=kind, agent=(agent or AGENT_OF.get(task, task))[:40], task=task[:40],
                   model=model[:80], status=status[:20], latency_ms=round(latency_ms, 1), prompt_tokens=p or 0, completion_tokens=c or 0,
                   tokens_estimated=bool(estimated), detail=detail[:300], ts=_now())
        with _buf_lock:
            _buf.append(row)
            due = len(_buf) >= FLUSH_SIZE or time.time() - _last_flush[0] > FLUSH_EVERY
        if due:
            threading.Thread(target=flush, daemon=True).start()
    except Exception as e:  # pragma: no cover - ghi vết không được làm hỏng luồng chính
        log.debug("Không ghi được vết tác tử: %s", e)


def _now():
    from .models import utcnow

    return utcnow()


def flush() -> int:
    """Ghi bộ đệm xuống DB. Gọi định kỳ và trước khi đọc số liệu."""
    with _buf_lock:
        rows, _buf[:] = list(_buf), []
        _last_flush[0] = time.time()
    if not rows:
        return 0
    try:
        from .db import session_scope
        from .models import AgentRun

        with session_scope() as db:
            db.add_all([AgentRun(**r) for r in rows])
        return len(rows)
    except Exception as e:  # pragma: no cover
        log.debug("Không ghi được %d vết tác tử: %s", len(rows), e)
        return 0


@contextmanager
def tool_call(name: str, args: str = "", agent: str = "Supervisor điều tra"):
    """Ghi vết một lần gọi công cụ (dùng cho tác tử tự điều tra và trợ lý)."""
    t0 = time.time()
    status = {"v": "ok"}
    try:
        yield status
    except Exception:
        status["v"] = "error"
        raise
    finally:
        record(kind="tool", task=name, status=status["v"], latency_ms=(time.time() - t0) * 1000, detail=args, agent=agent)
