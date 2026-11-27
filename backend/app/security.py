from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import defaultdict, deque

from .config import settings

# ------------------------------------------------------------------ mật khẩu
_ITER = 120_000


def hash_password(password: str, iterations: int = _ITER) -> str:
    salt = secrets.token_hex(8)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), iterations)
    return f"pbkdf2${iterations}${salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, it, salt, h = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(it))
        return hmac.compare_digest(dk.hex(), h)
    except Exception:
        return False


# ------------------------------------------------------------------ token ký HMAC
def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_token(payload: dict, ttl_seconds: int = 7 * 86400) -> str:
    data = dict(payload)
    data["exp"] = int(time.time()) + ttl_seconds
    body = _b64(json.dumps(data, separators=(",", ":")).encode())
    sig = _b64(hmac.new(settings.secret_key.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(token: str) -> dict | None:
    try:
        body, sig = token.split(".")
        expect = _b64(hmac.new(settings.secret_key.encode(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expect):
            return None
        data = json.loads(_unb64(body))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


# ------------------------------------------------------------------ API key
def new_api_key() -> tuple[str, str, str]:
    """Trả (key đầy đủ, prefix, hash). Chỉ lưu hash."""
    raw = "sk_" + secrets.token_urlsafe(30)
    return raw, raw[:10], hash_api_key(raw)


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


# ------------------------------------------------------------------ giới hạn tần suất (cửa sổ trượt, trong bộ nhớ)
class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_s: float) -> bool:
        """Ghi nhận một lần gọi; trả False nếu vượt giới hạn."""
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 50_000:  # chống phình khi bị gửi nhiều IP/khóa khác nhau
                for k in [k for k, v in self._hits.items() if not v or v[-1] <= now - 3600][:25_000]:
                    del self._hits[k]
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


def _trusted_proxy(host: str) -> bool:
    """Proxy tin cậy: loopback, mạng nội bộ RFC 1918 (proxy của Render), client nội bộ của bộ mô phỏng/test, và TRUSTED_PROXIES."""
    import ipaddress
    import os

    if host in ("testclient", "localhost", "simulator", "traffic") or host in {x.strip() for x in os.getenv("TRUSTED_PROXIES", "").split(",") if x.strip()}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or any(ip in ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def client_ip(request) -> str:
    """IP thật của client. Header X-Forwarded-For chỉ được tin khi kết nối trực tiếp đến từ proxy tin cậy; trong chuỗi
    lấy phần tử bên phải nhất không phải proxy tin cậy (phần bên trái do client tự ghi, giả mạo được)."""
    peer = request.client.host if request.client else "unknown"
    if not _trusted_proxy(peer):
        return peer
    xff = [x.strip() for x in (request.headers.get("x-forwarded-for") or "").split(",") if x.strip()]
    for h in reversed(xff):
        if not _trusted_proxy(h):
            return h[:64]
    return (xff[0][:64] if xff else peer)
