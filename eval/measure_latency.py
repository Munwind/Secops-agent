"""Đo thời gian từ lúc bắt đầu tấn công tới khi sự cố hiện qua API của dashboard.

Chạy với server đang bật (mặc định http://127.0.0.1:8000). Mỗi lượt: đặt lại workspace, chạy một kịch bản bằng
`attacker/run.py` (tấn công qua mạng như kẻ gian thật), rồi hỏi /api/incidents mỗi 0,5 giây tới khi có sự cố mới.
Kết quả ghi vào eval/results/latency-<mode>.md. Mật khẩu đọc từ .env, không in ra.

    python eval/measure_latency.py [--rounds 1] [--api http://127.0.0.1:8000]
"""
from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ["brute_force", "account_takeover", "rooted_takeover", "otp_bombing", "session_hijack", "money_mule", "ipn_forgery", "exploit_scan", "idor", "api_scraping", "admin_probe"]
TIMEOUT = 120.0


def env() -> dict:
    out = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def call(api, path, tok=None, data=None, method=None):
    h = {"Content-Type": "application/json"}
    if tok:
        h["Authorization"] = "Bearer " + tok
    req = urllib.request.Request(api + path, data=json.dumps(data).encode() if data is not None else None, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"{}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--rounds", type=int, default=1)
    a = ap.parse_args()
    e = env()
    user = e.get("LEAD_USERNAME") or "lead_sec_ops"
    pw = e.get("LEAD_PASSWORD") or e["OPS_PASSWORD"]
    health = call(a.api, "/health")
    mode = health.get("llm_mode", "?")
    py = sys.executable
    rows = []
    for rnd in range(a.rounds):
        for sc in SCENARIOS:
            lg = call(a.api, "/api/auth/login", data={"username": user, "password": pw})
            tok, ws = lg["token"], lg["workspace"]["id"]
            call(a.api, "/api/reset", tok, method="POST")
            time.sleep(1.5)
            before = {i["id"] for i in call(a.api, "/api/incidents", tok)}
            t0 = time.time()
            proc = subprocess.Popen([py, str(ROOT / "attacker" / "run.py"), sc, f"{a.api}/momo/{ws}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            seen = None
            while time.time() - t0 < TIMEOUT:
                new = [i for i in call(a.api, "/api/incidents", tok) if i["id"] not in before]
                if new:
                    seen = time.time() - t0
                    break
                time.sleep(0.5)
            proc.wait(timeout=180)
            rows.append({"round": rnd + 1, "scenario": sc, "seconds": seen})
            print(f"{sc:22s} lượt {rnd + 1}: " + (f"{seen:.1f}s" if seen is not None else f"không thấy sự cố trong {TIMEOUT:.0f}s"), flush=True)
    ok = sorted(r["seconds"] for r in rows if r["seconds"] is not None)
    out = ROOT / "eval" / "results" / f"latency-{mode}.md"
    lines = [
        "# Thời gian từ lúc tấn công tới khi sự cố hiện trên dashboard",
        "",
        f"- Thời điểm: {datetime.now():%d/%m/%Y %H:%M} · LLM: **{mode}** · {a.rounds} lượt × {len(SCENARIOS)} kịch bản · máy chạy demo của nhóm, server và kẻ tấn công cùng máy",
        "- Đồng hồ bắt đầu khi tiến trình tấn công khởi động, dừng khi /api/incidents có sự cố mới (hỏi mỗi 0,5 giây). "
        "Gồm thời gian tấn công đủ ngưỡng rule, chu kỳ phát hiện và thời gian chờ LLM.",
        "",
        "| Kịch bản | Lượt | Thời gian (s) |",
        "|---|---|---|",
    ]
    lines += [f"| {r['scenario']} | {r['round']} | {r['seconds']:.1f} |" if r["seconds"] is not None else f"| {r['scenario']} | {r['round']} | không thấy trong {TIMEOUT:.0f}s |" for r in rows]
    if ok:
        p95 = ok[min(len(ok) - 1, int(0.95 * (len(ok) - 1) + 0.5))]
        lines += ["", f"**{len(ok)}/{len(rows)} lượt có sự cố.** Nhỏ nhất {ok[0]:.1f}s · trung vị {statistics.median(ok):.1f}s · P95 {p95:.1f}s · lớn nhất {ok[-1]:.1f}s."]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("đã ghi", out)


if __name__ == "__main__":
    main()
