"""Chạy một chiến dịch tấn công từ dòng lệnh, qua mạng thật (dùng cho test tự động, kiểm tải, quay video).

python attacker/run.py <kịch_bản> <http://host/momo/workspace>

Kịch bản ví mẫu: brute_force, ipn_forgery, idor, exploit_scan, account_takeover, rooted_takeover, money_mule, session_hijack,
otp_bombing, api_scraping, admin_probe.
Hạ tầng mẫu (AD mẫu, EDR mẫu, qua cổng /lab của ví mẫu): kerberoasting, dcsync, ticket_abuse, ransomware.
Tổng hợp: campaign (chiến dịch nhiều bước tới mã hóa máy chủ), concurrent (tấn công đồng loạt 4 kịch bản).
Chỉ nhắm được vào ví mẫu dạng http://host/momo/<workspace> trên host được phép (cùng quy tắc với console.py).
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
os.environ.setdefault("SCHEDULER_ENABLED", "false")

import httpx  # noqa: E402

from app.target import simulator as sim  # noqa: E402


async def attack(target: str, scenario: str) -> int:
    from console import check_target  # cùng quy tắc an toàn với bảng điều khiển: chỉ ví mẫu trên host được phép

    if scenario not in sim._FN:
        raise SystemExit(f"Không có kịch bản {scenario}. Có: {', '.join(sim._FN)}")
    base, ws = check_target(target.rstrip("/"))
    async with httpx.AsyncClient(base_url=base, timeout=30) as c:
        return await sim._FN[scenario](c, ws, None)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    print(asyncio.run(attack(sys.argv[2], sys.argv[1])), "request")
