"""Pub/sub trong tiến trình cho SSE. Gọi `publish` được từ cả thread nền lẫn event loop."""
from __future__ import annotations

import asyncio
import json
import threading
from collections import defaultdict

_loop: asyncio.AbstractEventLoop | None = None
_subs: dict[str, set[asyncio.Queue]] = defaultdict(set)
_lock = threading.Lock()


def bind_loop(loop: asyncio.AbstractEventLoop) -> None:
    global _loop
    _loop = loop


def subscribe(ws_id: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=200)
    with _lock:
        _subs[ws_id].add(q)
    return q


def unsubscribe(ws_id: str, q: asyncio.Queue) -> None:
    with _lock:
        _subs[ws_id].discard(q)


def _put(q: asyncio.Queue, msg: str) -> None:
    try:
        q.put_nowait(msg)
    except asyncio.QueueFull:
        pass


def publish(ws_id: str, kind: str, data: dict | None = None) -> None:
    msg = json.dumps({"type": kind, "data": data or {}}, default=str, ensure_ascii=False)
    with _lock:
        queues = list(_subs.get(ws_id, ()))
    if not queues or _loop is None:
        return
    for q in queues:
        try:
            _loop.call_soon_threadsafe(_put, q, msg)
        except RuntimeError:
            pass
