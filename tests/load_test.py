"""NFR-2: 5 giám khảo dùng cùng lúc. Mỗi người: đăng nhập, mở các màn chính, chạy 1 kịch bản tấn công, chờ sự cố.

Chạy: python tests/load_test.py --user lead_sec_ops --password ... [--web http://127.0.0.1:8000] [--users 5]
"""
from __future__ import annotations

import argparse
import asyncio
import statistics
import time
from pathlib import Path
import sys

import httpx

PAGES = ["/api/auth/me", "/api/overview", "/api/charts", "/api/findings?kind=exposure&status=open", "/api/incidents",
         "/api/vulns?q=", "/api/assets", "/api/proposals?status=pending", "/api/audit"]
SCEN = ["account_takeover", "brute_force", "ipn_forgery", "idor", "account_takeover"]


async def judge(i: int, a, lat: list, errs: list, detect: list):
    async with httpx.AsyncClient(base_url=a.web, timeout=60) as c:
        t = time.perf_counter()
        names = a.user.split(",")
        r = await c.post("/api/auth/login", json={"username": names[i % len(names)], "password": a.password})
        lat.append(time.perf_counter() - t)
        if r.status_code != 200:
            errs.append(f"login {r.status_code}")
            return
        h = {"Authorization": "Bearer " + r.json()["token"]}
        for rnd in range(3):
            for p in PAGES:
                t = time.perf_counter()
                r = await c.get(p, headers=h)
                lat.append(time.perf_counter() - t)
                if r.status_code >= 400:
                    errs.append(f"{p} {r.status_code}")
        before = {x["id"]: x["updated_at"] for x in (await c.get("/api/incidents", headers=h)).json()}
        # tấn công đến từ ngoài qua mạng thật (API mô phỏng nội bộ tắt ở bản nộp)
        ws = (await c.get("/api/auth/me", headers=h)).json()["workspace"]["id"]
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "attacker"))
        from run import attack  # noqa: E402

        await attack(f"{str(c.base_url).rstrip('/')}/momo/{ws}", SCEN[i % len(SCEN)])
        t0 = time.time()
        while time.time() - t0 < 60:
            incs = (await c.get("/api/incidents", headers=h)).json()
            if any(x["id"] not in before or x["updated_at"] != before[x["id"]] for x in incs):
                detect.append(time.time() - t0)
                return
            await asyncio.sleep(1)
        detect.append(None)


async def main(a):
    lat, errs, detect = [], [], []
    t0 = time.time()
    await asyncio.gather(*(judge(i, a, lat, errs, detect) for i in range(a.users)))
    lat.sort()
    p = lambda q: lat[min(len(lat) - 1, int(q * len(lat)))]  # noqa: E731
    ok_det = [d for d in detect if d is not None]
    print(f"{a.users} người dùng đồng thời · {len(lat)} request · {time.time() - t0:.1f}s")
    print(f"Độ trễ API: p50 {p(0.5) * 1000:.0f} ms · p95 {p(0.95) * 1000:.0f} ms · max {lat[-1] * 1000:.0f} ms")
    print(f"Lỗi: {len(errs)} {errs[:5]}")
    print(f"Phát hiện sự cố sau mô phỏng: {len(ok_det)}/{len(detect)} người thấy sự cố mới"
          + (f", trung bình {statistics.mean(ok_det):.1f}s, chậm nhất {max(ok_det):.1f}s" if ok_det else ""))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://127.0.0.1:8000")
    ap.add_argument("--user", default="giamkhao,giamkhao2,giamkhao3", help="danh sách tài khoản, cách nhau dấu phẩy")
    ap.add_argument("--password", required=True)
    ap.add_argument("--users", type=int, default=5)
    asyncio.run(main(ap.parse_args()))
