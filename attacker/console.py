"""Bảng điều khiển tấn công giả lập: một chương trình RIÊNG, đứng ngoài hệ thống SecOps.

Gửi request HTTP thật qua mạng vào ví mẫu (như kẻ tấn công ở bên ngoài), không đọc DB, không gọi API nội bộ
của SecOps để tạo log. Hệ thống SecOps chỉ thấy các request này qua log của ví, giống một vụ tấn công thật.

An toàn: chỉ cho phép nhắm vào ví mẫu (đường dẫn /momo/<workspace>) trên máy được cho phép
(127.0.0.1, localhost, và các host trong ATTACK_ALLOWED_HOSTS). Không dùng để tấn công hệ thống khác.

Chạy: TAN-CONG-DEMO.bat   (hoặc: python attacker/console.py)  ->  http://127.0.0.1:8800
"""
from __future__ import annotations

import asyncio
import json
import os
import queue
import re
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("SCHEDULER_ENABLED", "false")

import httpx  # noqa: E402

from app.target import simulator as sim  # noqa: E402  (chỉ dùng các hàm kịch bản, chạy qua mạng thật)

PORT = int(os.getenv("ATTACK_PORT") or os.getenv("PORT", "8800"))  # Render đặt PORT; local mặc định 8800
BIND = os.getenv("ATTACK_BIND", "127.0.0.1")  # local chỉ nghe localhost; đặt 0.0.0.0 khi chạy trên host
API = os.getenv("SECOPS_URL", "http://127.0.0.1:8000").rstrip("/")
ALLOWED = {"127.0.0.1", "localhost"} | {h.strip() for h in os.getenv("ATTACK_ALLOWED_HOSTS", "").split(",") if h.strip()}
TECH = {"brute_force": "T1110", "ipn_forgery": "T1657", "idor": "T1213", "exploit_scan": "T1190", "account_takeover": "T1078",
        "money_mule": "T1657", "session_hijack": "T1550.004", "otp_bombing": "T1621", "api_scraping": "T1499.003",
        "admin_probe": "T1078", "rooted_takeover": "T1078",
        "kerberoasting": "T1558.003", "dcsync": "T1003.006", "ticket_abuse": "T1558.001", "ransomware": "T1486 · T1490",
        "campaign": "T1190 → T1558.003 → T1003.006 → T1558.001 → T1486", "concurrent": "4 kịch bản"}
ORDER = ["brute_force", "ipn_forgery", "idor", "exploit_scan", "account_takeover", "rooted_takeover", "money_mule", "session_hijack",
         "otp_bombing", "api_scraping", "admin_probe",
         "kerberoasting", "dcsync", "ticket_abuse", "ransomware",  # hạ tầng mẫu (AD mẫu, EDR mẫu) qua cổng /lab của ví mẫu
         "campaign", "concurrent"]
GROUPS = {"wallet": "Ví mẫu (API, thanh toán)", "infra": "Hạ tầng nội bộ mẫu (AD, máy chủ có EDR)", "combo": "Kịch bản tổng hợp"}

subscribers: list[queue.Queue] = []
state = {"target": "", "token": "", "busy": ""}


def _env(key: str) -> str:
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return os.getenv(key, "")


def emit(kind: str, **data):
    msg = json.dumps({"kind": kind, "t": time.strftime("%H:%M:%S"), **data}, ensure_ascii=False)
    for q in list(subscribers):
        q.put(msg)


def discover() -> None:
    """Lấy địa chỉ ví mẫu của workspace demo (tiện cho buổi demo; kẻ tấn công thật tìm địa chỉ này bằng trinh sát)."""
    # đặt lại demo cần vai trưởng nhóm: dùng tài khoản trưởng nhóm trước, rồi tới tài khoản giám khảo
    creds = [(_env("LEAD_USERNAME") or "lead_sec_ops", _env("LEAD_PASSWORD") or _env("OPS_PASSWORD")), (_env("DEMO_USERNAME") or "giamkhao", _env("DEMO_PASSWORD"))]
    try:
        last = None
        for user, pw in creds:
            if not pw:
                continue
            try:
                body = json.dumps({"username": user, "password": pw}).encode()
                r = json.loads(urllib.request.urlopen(urllib.request.Request(API + "/api/auth/login", data=body, method="POST",
                                                                             headers={"Content-Type": "application/json"}), timeout=10).read())
                state["token"] = r["token"]
                state["target"] = f"{API}/momo/{r['workspace']['id']}"
                return
            except Exception as e:
                last = e
        raise last or RuntimeError("chưa có mật khẩu trong .env")
    except Exception as e:  # server chưa bật
        state["target"] = state["target"] or ""
        emit("sys", text=f"Chưa lấy được địa chỉ ví mẫu ({e}). Bật hệ thống bằng CHAY-DEMO.bat rồi bấm Dò lại.")


def check_target(url: str) -> tuple[str, str]:
    u = urlparse(url.strip())
    m = re.fullmatch(r"/momo/([0-9a-f]{8,32})/?", u.path or "")
    if u.scheme not in ("http", "https") or not m:
        raise ValueError("Chỉ nhắm được vào ví mẫu dạng http://host/momo/<workspace>")
    if u.hostname not in ALLOWED:
        raise ValueError(f"Host {u.hostname} không nằm trong danh sách được phép ({', '.join(sorted(ALLOWED))})")
    return f"{u.scheme}://{u.netloc}", m.group(1)


def role_of(ip: str) -> str:
    return "nạn nhân" if ip.startswith("113.") else "kẻ tấn công"


async def _attack(base: str, ws: str, scenario: str) -> int:
    async def on_resp(resp: httpx.Response):
        req = resp.request
        ip = req.headers.get("x-forwarded-for", "?")
        path = re.sub(r"^/momo/[0-9a-f]+", "", req.url.raw_path.decode()[:140])
        note = ""
        if resp.status_code >= 400:
            try:
                await resp.aread()
                d = resp.json().get("detail")
                note = d if isinstance(d, str) else (d or {}).get("message", "") if isinstance(d, dict) else ""
            except Exception:
                note = ""
        emit("req", ip=ip, role=role_of(ip), method=req.method, path=path, status=resp.status_code,
             ua=req.headers.get("user-agent", "")[:48], note=str(note)[:90])

    async with httpx.AsyncClient(base_url=base, timeout=30, event_hooks={"response": [on_resp]}) as c:
        return await sim._FN[scenario](c, ws, None)  # không gắn nhãn nội bộ: SecOps phải tự phát hiện


def run_attack(scenario: str) -> None:
    try:
        base, ws = check_target(state["target"])
        info = sim.SCENARIOS[scenario]
        emit("start", scenario=scenario, name=info["name"], desc=info["desc"], tech=TECH.get(scenario, ""))
        t0 = time.time()
        n = asyncio.run(_attack(base, ws, scenario))
        emit("done", scenario=scenario, text=f"Xong: {n} request trong {time.time() - t0:.1f} giây. Giờ xem SecOps có phát hiện không.")
    except Exception as e:
        emit("err", text=str(e))
    finally:
        state["busy"] = ""


PAGE = (Path(__file__).with_name("console.html")).read_text(encoding="utf-8")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # không in log truy cập của chính bảng điều khiển
        pass

    def _json(self, code: int, obj):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/":
            b = PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        elif self.path == "/config":
            self._json(200, {"target": state["target"], "secops": API, "allowed": sorted(ALLOWED),
                             "groups": GROUPS,
                             "scenarios": [{"id": k, "tech": TECH[k], "group": "wallet", **sim.SCENARIOS[k]} for k in ORDER]})
        elif self.path == "/events":
            q: queue.Queue = queue.Queue()
            subscribers.append(q)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                while True:
                    try:
                        msg = q.get(timeout=15)
                        self.wfile.write(f"data: {msg}\n\n".encode())
                    except queue.Empty:
                        self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
            except Exception:
                pass
            finally:
                subscribers.remove(q)
        else:
            self._json(404, {"detail": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}") if n else {}
        if self.path == "/target":
            try:
                check_target(body.get("target", ""))
                state["target"] = body["target"].strip().rstrip("/")
                self._json(200, {"ok": True, "target": state["target"]})
            except ValueError as e:
                self._json(400, {"detail": str(e)})
        elif self.path == "/discover":
            discover()
            self._json(200, {"target": state["target"]})
        elif self.path == "/attack":
            sc = body.get("scenario", "")
            if sc not in sim._FN:
                return self._json(400, {"detail": "Kịch bản không có"})
            if state["busy"]:
                return self._json(409, {"detail": f"Đang chạy {state['busy']}"})
            state["busy"] = sc
            threading.Thread(target=run_attack, args=(sc,), daemon=True).start()
            self._json(202, {"ok": True})
        elif self.path == "/reset":
            # tiện ích của buổi demo: gọi "Đặt lại demo" của SecOps bằng tài khoản vận hành (không phải thao tác của kẻ tấn công)
            try:
                if not state["token"]:
                    discover()
                urllib.request.urlopen(urllib.request.Request(API + "/api/reset", method="POST",
                                                              headers={"Authorization": f"Bearer {state['token']}"}), timeout=30)
                emit("sys", text="Đã đặt lại ví mẫu và dữ liệu demo của SecOps.")
                self._json(200, {"ok": True})
            except Exception as e:
                self._json(500, {"detail": str(e)})
        else:
            self._json(404, {"detail": "not found"})


def main():
    discover()
    srv = ThreadingHTTPServer((BIND, PORT), H)
    url = f"http://127.0.0.1:{PORT}"
    print(f"Bảng điều khiển tấn công: {url}\nMục tiêu: {state['target'] or '(chưa có)'}\nCtrl+C để dừng.")
    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
