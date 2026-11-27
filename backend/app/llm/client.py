"""Lớp gọi LLM chuẩn OpenAI (NVIDIA build.nvidia.com).

- Hàng đợi chung giới hạn LLM_RPM request/phút (mặc định 30, dưới mức ~40 của NVIDIA).
- 429: chuyển sang key khác (key đó nghỉ 60 giây). Chỉ lỗi 5xx và lỗi mạng/timeout mới thử lại, có backoff ngẫu nhiên (jitter).
- Mỗi lần gọi có timeout riêng (LLM_TIMEOUT) và tổng thời gian tối đa (LLM_CALL_BUDGET); cache theo nội dung prompt.
- Cầu dao (circuit breaker): sau LLM_CB_FAILURES (mặc định 4) lần lỗi nhà cung cấp liên tiếp thì ngừng gọi trong LLM_CB_COOLDOWN giây,
  trả None ngay để phần phát hiện bằng rule chạy tiếp; hết thời gian nghỉ cho đúng một lần gọi thử, thành công thì đóng lại.
- complete_json không bao giờ ném lỗi ra ngoài: mọi lỗi đều thành None (tác tử dùng kết quả rule/playbook).
- Output luôn được validate bằng Pydantic; sai schema -> từ chối, ghi lỗi, trả None.
- LLM_MODE=fake: dùng LLM giả (chỉ để test luồng, không dùng để báo số đo).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Callable, Type, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from ..config import settings

log = logging.getLogger("llm")
T = TypeVar("T", bound=BaseModel)


class LLMUnavailable(Exception):
    pass


class _LocalBusy(LLMUnavailable):
    """Không gọi được vì giới hạn phía mình (hàng đợi đầy, mọi key đang nghỉ 429): không tính là nhà cung cấp hỏng."""


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, "") or default)
    except ValueError:
        return default


TIMEOUT = _env_float("LLM_TIMEOUT", 30.0)               # giây, thời gian chờ đọc phản hồi của một request
CONNECT_TIMEOUT = _env_float("LLM_CONNECT_TIMEOUT", 5.0)
CALL_BUDGET = _env_float("LLM_CALL_BUDGET", 45.0)       # tổng thời gian tối đa cho một lần gọi (gồm thử lại)
MAX_RETRIES = int(_env_float("LLM_MAX_RETRIES", 2))     # số lần thử lại cho lỗi 5xx / mạng / timeout
CB_FAILURES = int(_env_float("LLM_CB_FAILURES", 4))  # tối đa ~4 x 45s chờ trước khi cầu dao mở
CB_COOLDOWN = _env_float("LLM_CB_COOLDOWN", 60.0)
BACKOFF_BASE = _env_float("LLM_BACKOFF_BASE", 0.5)  # giây; lần thử lại thứ n chờ khoảng BACKOFF_BASE * 2^n (jitter ±50%)


class CircuitBreaker:
    """closed: gọi bình thường. open: không gọi tới hết cool-down. half_open: cho đúng một lần gọi thử."""

    def __init__(self, failures: int = CB_FAILURES, cooldown: float = CB_COOLDOWN) -> None:
        self.threshold = max(1, failures)
        self.cooldown = cooldown
        self.state = "closed"
        self.fails = 0
        self.opened_at = 0.0
        self.opens = 0            # số lần cầu dao mở
        self.short_circuited = 0  # số lần gọi bị chặn ngay vì cầu dao đang mở
        self._probe = False
        self.lock = threading.Lock()

    def allow(self) -> bool:
        with self.lock:
            if self.state == "closed":
                return True
            if self.state == "open" and time.time() - self.opened_at >= self.cooldown:
                self.state, self._probe = "half_open", False
            if self.state == "half_open" and not self._probe:
                self._probe = True
                return True
            self.short_circuited += 1
            return False

    def success(self) -> None:
        with self.lock:
            self.state, self.fails, self._probe = "closed", 0, False

    def failure(self) -> None:
        with self.lock:
            self.fails += 1
            if self.state == "half_open" or self.fails >= self.threshold:
                if self.state != "open":
                    self.opens += 1
                self.state, self.opened_at, self._probe = "open", time.time(), False

    def release(self) -> None:
        """Lần gọi thử kết thúc mà không rõ kết quả (vd hàng đợi đầy): cho lần sau thử lại."""
        with self.lock:
            self._probe = False

    def reset(self) -> None:
        with self.lock:
            self.state, self.fails, self.opened_at, self._probe = "closed", 0, 0.0, False

    def status(self) -> dict:
        with self.lock:
            left = max(0.0, self.cooldown - (time.time() - self.opened_at)) if self.state == "open" else 0.0
            return {"state": self.state, "consecutive_failures": self.fails, "threshold": self.threshold, "cooldown_s": self.cooldown,
                    "retry_in_s": round(left, 1), "opens": self.opens, "short_circuited": self.short_circuited}


class _RpmGate:
    def __init__(self, rpm: int) -> None:
        self.rpm = max(1, rpm)
        self.calls: deque[float] = deque()
        self.lock = threading.Lock()

    def used(self) -> int:
        with self.lock:
            now = time.time()
            return sum(1 for t in self.calls if t > now - 60)

    def acquire(self, max_wait: float) -> bool:
        deadline = time.time() + max_wait
        while True:
            with self.lock:
                now = time.time()
                while self.calls and self.calls[0] <= now - 60:
                    self.calls.popleft()
                if len(self.calls) < self.rpm:
                    self.calls.append(now)
                    return True
                wait = self.calls[0] + 60 - now
            if time.time() + wait > deadline:
                return False
            time.sleep(min(wait, 1.0))


class KeyPool:
    """Nhiều API key: key bị 429 nghỉ 60 giây, key bị 401/403 bị loại; luôn chọn key còn dùng được."""

    def __init__(self, keys: list[str]) -> None:
        self.keys = keys
        self.cool: dict[str, float] = {}
        self.dead: set[str] = set()
        self.i = 0
        self.lock = threading.Lock()

    def pick(self) -> str | None:
        with self.lock:
            now = time.time()
            for n in range(len(self.keys)):
                k = self.keys[(self.i + n) % len(self.keys)]
                if k not in self.dead and self.cool.get(k, 0) <= now:
                    self.i = (self.i + n) % len(self.keys)
                    return k
            return None

    def limited(self, k: str, seconds: float = 60) -> None:
        with self.lock:
            self.cool[k] = time.time() + seconds
            self.i += 1

    def bad(self, k: str) -> None:
        with self.lock:
            self.dead.add(k)
            self.i += 1

    def status(self) -> dict:
        now = time.time()
        return {"keys": len(self.keys), "dead": len(self.dead), "cooling": sum(1 for k, t in self.cool.items() if t > now and k not in self.dead)}


class LLMStats:
    def __init__(self) -> None:
        self.calls = 0
        self.cache_hits = 0
        self.errors = 0
        self.rejected_schema = 0
        self.busy = 0
        self.last_error = ""
        self.last_error_at = 0.0
        self.timeouts = 0
        self.retries = 0
        self.circuit_open = 0

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


_prio = threading.local()


class low_priority:
    """Ngữ cảnh cho việc nền: chỉ gọi LLM khi còn dư quota, để việc của người dùng không phải xếp hàng."""

    def __enter__(self):
        self.prev = getattr(_prio, "low", False)
        _prio.low = True

    def __exit__(self, *a):
        _prio.low = self.prev


class LLMClient:
    def __init__(self) -> None:
        self.gate = _RpmGate(settings.llm_rpm)
        self.cache: OrderedDict[str, str] = OrderedDict()
        self.cache_lock = threading.Lock()
        self.stats = LLMStats()
        self.mode = settings.effective_llm_mode
        self.keys = KeyPool(settings.api_keys)
        self.breaker = CircuitBreaker()
        self.transport: httpx.BaseTransport | None = None  # test gắn httpx.MockTransport để giả lỗi nhà cung cấp
        self._fake: Callable[[str, str, str], str] | None = None

    # ------------------------------------------------------------ cấu hình
    def set_mode(self, mode: str) -> None:
        self.mode = mode

    def has_spare(self, ratio: float = 0.5) -> bool:
        """Còn dư quota cho việc nền (không làm chậm thao tác của người dùng)."""
        return self.mode != "nvidia" or self.gate.used() < self.gate.rpm * ratio

    @property
    def busy(self) -> bool:
        """True nếu gần đây bị 429/lỗi mạng hoặc cầu dao đang mở -> dashboard hiện 'AI đang bận'."""
        return self.stats.last_error_at > time.time() - 60 or self.breaker.state == "open"

    @property
    def degraded(self) -> bool:
        """Chế độ suy giảm: tác tử chỉ dùng rule/playbook (LLM tắt, không có key, cầu dao mở, mọi key đang nghỉ hoặc bị loại)."""
        if self.mode == "off":
            return True
        if self.mode != "nvidia":
            return False
        k = self.keys.status()
        return not self.keys.keys or self.breaker.state == "open" or k["dead"] + k["cooling"] >= k["keys"]

    def status(self) -> dict:
        """Trạng thái vận hành cho /api/ops/status. Không bao giờ chứa giá trị key."""
        st = self.stats.as_dict()
        st["last_error"] = re.sub(r"nvapi-[A-Za-z0-9_-]+", "nvapi-***", st.get("last_error") or "")[:200]
        return {"mode": self.mode, "model": settings.llm_model, "model_large": settings.llm_model_large,
                "degraded": self.degraded, "busy": self.busy, "circuit": self.breaker.status(), "keys": self.keys.status(),
                "queue": {"rpm_limit": self.gate.rpm, "used_last_minute": self.gate.used()},
                "timeouts": {"read_s": TIMEOUT, "connect_s": CONNECT_TIMEOUT, "call_budget_s": CALL_BUDGET, "max_retries": MAX_RETRIES},
                "stats": st}

    def _fail(self, msg: str) -> None:
        self.stats.errors += 1
        self.stats.last_error = msg
        self.stats.last_error_at = time.time()

    # ------------------------------------------------------------ gọi
    def _raw_call(self, system: str, user: str, model: str, max_tokens: int, max_wait: float) -> str:
        if not self.gate.acquire(max_wait):
            self.stats.busy += 1
            raise _LocalBusy("Hàng đợi LLM đầy")
        body = {
            "model": model,
            "stream": False,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "temperature": 0.1,
            "top_p": 0.7,
            "max_tokens": max_tokens,
        }
        try:
            body.update(json.loads(settings.llm_extra_body or "{}"))
        except ValueError:
            log.warning("LLM_EXTRA_BODY không phải JSON hợp lệ, bỏ qua")
        deadline = time.time() + CALL_BUDGET
        last_exc: Exception | None = None
        transient = 0
        # 429: chuyển key khác (key đó nghỉ 60 giây), không ngủ. 401/403: loại key.
        # 5xx / lỗi mạng / timeout / phản hồi hỏng: thử lại tối đa MAX_RETRIES lần, backoff lũy thừa có jitter, trong CALL_BUDGET.
        for _ in range(len(self.keys.keys) + MAX_RETRIES + 1):
            left = deadline - time.time()
            if left <= 1:
                last_exc = last_exc or LLMUnavailable("Hết thời gian cho phép của lần gọi")
                break
            key = self.keys.pick()
            if key is None:
                if last_exc is None or "HTTP 429" in str(last_exc):
                    raise _LocalBusy("Mọi API key đang bị giới hạn")
                break
            headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
            timeout = httpx.Timeout(min(TIMEOUT, left), connect=min(CONNECT_TIMEOUT, left))
            try:
                with httpx.Client(timeout=timeout, transport=self.transport) as c:
                    r = c.post(f"{settings.llm_base_url.rstrip('/')}/chat/completions", headers=headers, json=body)
                if r.status_code == 429:
                    self.keys.limited(key)
                    last_exc = LLMUnavailable("HTTP 429")
                    continue
                if r.status_code in (401, 403):
                    self.keys.bad(key)
                    last_exc = LLMUnavailable(f"HTTP {r.status_code} (key bị từ chối)")
                    continue
                if r.status_code >= 500:
                    last_exc = LLMUnavailable(f"HTTP {r.status_code}")
                elif r.status_code >= 400:  # 4xx khác (model bị gỡ...): không thử lại
                    self._fail(f"HTTP {r.status_code}: {r.text[:200]}")
                    raise LLMUnavailable(self.stats.last_error)
                else:
                    j = r.json()
                    content = j["choices"][0]["message"]["content"] or ""
                    self.stats.calls += 1
                    u = j.get("usage") or {}
                    from .. import telemetry

                    telemetry.set_usage(u.get("prompt_tokens"), u.get("completion_tokens"))
                    return content
            except httpx.TimeoutException as e:
                self.stats.timeouts += 1
                last_exc = LLMUnavailable(f"Timeout: {type(e).__name__}")
            except httpx.HTTPError as e:
                last_exc = LLMUnavailable(f"Lỗi mạng: {type(e).__name__}")
            except (ValueError, KeyError, IndexError, TypeError) as e:  # phản hồi hỏng: không phải JSON, thiếu choices
                last_exc = LLMUnavailable(f"Phản hồi không hợp lệ: {type(e).__name__}")
            # tới đây là lỗi tạm thời
            if transient >= MAX_RETRIES:
                break
            transient += 1
            self.stats.retries += 1
            pause = min(8.0, BACKOFF_BASE * 2 ** transient) * random.uniform(0.5, 1.5)
            time.sleep(max(0.0, min(pause, deadline - time.time() - 1)))
        self._fail(str(last_exc))
        raise LLMUnavailable(str(last_exc))

    def complete_json(
        self,
        task: str,
        system: str,
        user: str,
        schema: Type[T],
        *,
        large: bool = False,
        max_tokens: int = 1200,
        max_wait: float = 20.0,
        use_cache: bool = True,
        _retry: bool = True,
    ) -> T | None:
        """Gọi LLM, ép trả JSON đúng `schema`. Trả None nếu LLM không sẵn sàng hoặc sai schema. Mỗi lần gọi được ghi vết."""
        from .. import telemetry

        t0, info = time.time(), {"status": "ok", "text": "", "model": ""}
        try:
            return self._complete_json(task, system, user, schema, large=large, max_tokens=max_tokens, max_wait=max_wait,
                                       use_cache=use_cache, _retry=_retry, _info=info)
        except Exception as e:  # lỗi bất ngờ không được làm hỏng luồng phát hiện: trả None để tác tử dùng rule/playbook
            info["status"] = "error"
            log.exception("Lỗi khi gọi LLM (%s): %s", task, e)
            return None
        finally:
            telemetry.record(kind="llm", task=task, status=info["status"] if self.mode != "off" else "off", latency_ms=(time.time() - t0) * 1000,
                             model=info["model"], prompt_chars=len(system) + len(user), output_chars=len(info["text"] or ""))

    def _complete_json(self, task: str, system: str, user: str, schema: Type[T], *, large: bool, max_tokens: int, max_wait: float,
                       use_cache: bool, _retry: bool, _info: dict) -> T | None:
        if self.mode == "off":
            return None
        model = settings.llm_model_large if large else settings.llm_model
        _info["model"] = model if self.mode != "fake" else "llm-giả"
        sys_full = (
            system
            + "\n\nChỉ trả về MỘT đối tượng JSON hợp lệ, không markdown, không giải thích ngoài JSON. "
            + "JSON Schema bắt buộc:\n"
            + json.dumps(schema.model_json_schema(), ensure_ascii=False)
        )
        key = hashlib.sha256(f"{self.mode}|{model}|{task}|{sys_full}|{user}".encode()).hexdigest()
        text: str | None = None
        if use_cache:
            with self.cache_lock:
                if key in self.cache:
                    self.cache.move_to_end(key)
                    text = self.cache[key]
                    self.stats.cache_hits += 1
                    _info["status"] = "cache"
        if text is None:
            if self.mode == "fake":
                from .fake import fake_complete

                text = fake_complete(task, system, user)
                self.stats.calls += 1
                _info["status"] = "fake"
            else:
                if not self.keys.keys:
                    _info["status"] = "unavailable"
                    return None
                if getattr(_prio, "low", False) and not self.has_spare(0.6):
                    self.stats.busy += 1
                    _info["status"] = "busy"
                    return None  # việc nền nhường quota; kết quả sẽ được đánh giá lại sau
                if not self.breaker.allow():
                    self.stats.circuit_open += 1
                    _info["status"] = "circuit_open"
                    return None  # nhà cung cấp đang hỏng: không chờ, để rule/playbook quyết
                try:
                    text = self._raw_call(sys_full, user, model, max_tokens, max_wait)
                except _LocalBusy as e:
                    self.breaker.release()
                    log.warning("LLM bận (%s): %s", task, e)
                    _info["status"] = "busy"
                    return None
                except LLMUnavailable as e:
                    self.breaker.failure()
                    log.warning("LLM không sẵn sàng (%s): %s", task, e)
                    _info["status"] = "unavailable"
                    return None
                except Exception:
                    self.breaker.failure()
                    raise
                self.breaker.success()
        _info["text"] = text
        obj = parse_json_obj(text)
        result = None
        if obj is None:
            self.stats.rejected_schema += 1
            log.warning("LLM trả không phải JSON (%s): %s", task, (text or "")[:200])
        else:
            try:
                result = schema.model_validate(obj)
            except ValidationError as e:
                self.stats.rejected_schema += 1
                log.warning("LLM sai schema (%s): %s", task, str(e)[:300])
        if result is None:
            _info["status"] = "schema_error"
            if _retry and self.mode == "nvidia":  # thử lại 1 lần, nhắc trả dữ liệu chứ không chép schema
                again = self._complete_json(task, system, user + "\n\nLưu ý: trả về KẾT QUẢ theo schema, không chép lại schema.",
                                            schema, large=large, max_tokens=max_tokens, max_wait=max_wait, use_cache=False, _retry=False, _info=_info)
                if again is not None:
                    _info["status"] = "ok_retry"
                return again
            return None
        if use_cache:
            with self.cache_lock:
                self.cache[key] = text
                if len(self.cache) > 2000:
                    self.cache.popitem(last=False)
        return result


def parse_json_obj(text: str | None):
    if not text:
        return None
    t = text.strip()
    t = re.sub(r"^```(?:json)?", "", t).strip()
    t = re.sub(r"```$", "", t).strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    start = t.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(t)):
        ch = t[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(t[start : i + 1])
                except Exception:
                    return None
    return None


llm = LLMClient()
