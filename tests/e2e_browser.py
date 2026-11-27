"""E2E trên trình duyệt thật (Playwright), theo 11 bước ở mục 11 của ba/project-plan.md.

Chạy được ở T1 (local) và T3 (online):
    python tests/e2e_browser.py --web http://127.0.0.1:8000 [--api http://127.0.0.1:8000] [--out tests/reports/e2e]
Mỗi bước lưu ảnh chụp; cuối cùng ghi report.md (PASS/FAIL từng bước) để PO xem lại không cần tự bấm.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
import urllib.request
from datetime import datetime
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


class Run:
    def __init__(self, page: Page, out: Path, api: str):
        self.page, self.out, self.api = page, out, api.rstrip("/")
        self.results: list[tuple[str, str, str, str]] = []
        self.n = 0

    def step(self, name: str, fn):
        self.n += 1
        t0 = time.time()
        shot = f"{self.n:02d}.png"
        try:
            note = fn() or ""
            status = "PASS"
        except Exception as e:  # ghi lỗi, chạy tiếp các bước sau
            note = f"{type(e).__name__}: {str(e)[:300]}"
            status = "FAIL"
            traceback.print_exc()
        try:
            self.page.screenshot(path=str(self.out / shot), full_page=True)
        except Exception:
            shot = ""
        self.results.append((f"{self.n}. {name}", status, f"{time.time() - t0:.1f}s {note}", shot))
        print(f"[{status}] {self.n}. {name} ({time.time() - t0:.1f}s) {note}")

    def token(self) -> str:
        return self.page.evaluate("localStorage.getItem('secops_token')")

    def call(self, method: str, path: str, body=None, headers=None) -> tuple[int, dict]:
        req = urllib.request.Request(self.api + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def tab(self, name: str):
        self.page.locator("aside.side button", has_text=name).first.click()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://127.0.0.1:8000")
    ap.add_argument("--api", default="")
    ap.add_argument("--out", default=str(ROOT / "tests" / "reports" / "e2e"))
    ap.add_argument("--headed", action="store_true")
    ap.add_argument("--user", default=os.getenv("E2E_USER", "lead_sec_ops"))
    ap.add_argument("--password", default=os.getenv("E2E_PASSWORD", ""))
    a = ap.parse_args()
    api = a.api or a.web
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=not a.headed)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, locale="vi-VN", record_video_dir=str(out / "video"))
        page = ctx.new_page()
        page.set_default_timeout(30_000)
        R = Run(page, out, api)
        state: dict = {}

        def s1():
            page.goto(a.web)
            page.fill("input[autocomplete=username]", a.user)
            page.fill("input[type=password]", a.password)
            page.get_by_role("button", name="Đăng nhập").last.click()
            page.wait_for_url(re.compile(r".*/dashboard/?"), timeout=60_000)
            expect(page.locator(".stat .v").first).not_to_have_text("0", timeout=20_000)
            R.call("POST", "/api/reset", {}, {"Authorization": f"Bearer {R.token()}"})  # bắt đầu từ trạng thái sạch
            page.reload()
            page.wait_for_timeout(1500)
            st, me = R.call("GET", "/api/auth/me", headers={"Authorization": f"Bearer {R.token()}"})
            state["ws"] = me["workspace"]["id"]
            return f"workspace {state['ws']}"

        def s2():
            R.tab("Lỗ hổng")
            expect(page.locator(".badge.b-kev").first).to_be_visible()
            expect(page.locator("td", has_text="Gateway").first).to_be_visible()
            expect(page.get_by_text(re.compile("Quá hạn|Còn")).first).to_be_visible()

        def s3():
            R.tab("Tổng quan")
            api_ = api.rstrip("/")
            # tấn công đến từ ngoài (giống bảng điều khiển tấn công): gọi kịch bản qua API mô phỏng
            # tấn công đến từ ngoài, qua mạng thật (giống bảng điều khiển tấn công)
            import subprocess
            r = subprocess.run([sys.executable, str(ROOT / "attacker" / "run.py"), "account_takeover", f"{api_}/momo/{state['ws']}"],
                               capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stderr[-400:]

        def s4():
            t0 = time.time()
            row = page.locator(".click", has_text="user0042").first
            expect(row).to_be_visible(timeout=30_000)
            state["t_detect"] = time.time() - t0
            row.click()
            risk = int(page.locator(".risk").first.inner_text())
            assert risk >= 70, f"rủi ro {risk} < 70"
            expect(page.get_by_text(re.compile(r"Bằng chứng: \d+ dòng log"))).to_be_visible()
            return f"phát hiện sau {state['t_detect']:.1f}s, rủi ro {risk}"

        def s5():
            expect(page.get_by_text("Khóa tạm tài khoản").first).to_be_visible()
            expect(page.get_by_text("Gửi cảnh báo người dùng").first).to_be_visible()

        def s6():
            st, before = R.call("GET", "/api/audit", headers={"Authorization": f"Bearer {R.token()}"})
            n0 = sum(1 for x in before if x["action"] == "approve")
            for label in ("Khóa tạm tài khoản", "Gửi cảnh báo người dùng"):
                card = page.locator(".card", has=page.get_by_text(label, exact=True)).filter(has=page.get_by_role("button", name="Duyệt"))
                card.first.get_by_role("button", name="Duyệt").click()
                page.wait_for_timeout(800)
            R.tab("Nhật ký")
            expect(page.locator("td .badge", has_text="approve")).to_have_count(n0 + 2)
            R.tab("Khách hàng & merchant")
            acc = page.locator(".note", has_text="user0042").first
            expect(acc.get_by_text("Đã khóa tạm")).to_be_visible()
            expect(acc.get_by_text(re.compile("Đã nhận .* cảnh báo"))).to_be_visible()

        def s7():
            R.tab("Dữ liệu của bạn")
            page.locator("input[type=file]").nth(0).set_input_files(str(SAMPLES / "package.json"))
            page.get_by_role("button", name="Phân tích").nth(0).click()
            expect(page.locator(".ok", has_text=re.compile(r"lỗ hổng đánh trúng"))).to_be_visible(timeout=60_000)
            expect(page.locator("td.mono", has_text="lodash").first).to_be_visible()

        def s8():
            page.locator("input[type=file]").nth(1).set_input_files(str(SAMPLES / "nginx_access.log"))
            page.get_by_role("button", name="Phân tích").nth(1).click()
            expect(page.locator(".ok", has_text=re.compile(r"Đã phân tích \d+ dòng log"))).to_be_visible(timeout=120_000)
            expect(page.get_by_role("button", name=re.compile("Mở sự cố")).first).to_be_visible()

        def s9():
            auth = {"Authorization": "Bearer " + R.token()}
            st, keys = R.call("GET", "/api/keys", headers=auth)
            for k in (keys if isinstance(keys, list) else []):  # môi trường chạy nhiều lần: thu hồi key cũ để không chạm giới hạn
                if not k.get("revoked_at"):
                    R.call("DELETE", f"/api/keys/{k['id']}", headers=auth)
            R.tab("API")
            page.get_by_role("button", name="Tạo API key").click()
            key = page.locator(".warnbox code").inner_text()
            now = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
            logs = [{"ts": now, "ip": "198.18.0.77", "user": f"shopuser{i}", "endpoint": "/api/login", "method": "POST", "status": 401} for i in range(12)]
            st, res = R.call("POST", "/api/v1/logs", {"logs": logs}, {"X-API-Key": key})
            assert st == 202 and res["accepted"] == 12, (st, res)
            R.tab("Sự cố")
            expect(page.locator("tr.click", has_text="198.18.0.77").first).to_be_visible(timeout=45_000)
            page.wait_for_timeout(3000)  # để phân tích nền chạy xong trước bước đặt lại
            st, _ = R.call("GET", "/api/v1/incidents", headers={"X-API-Key": "sk_sai"})
            assert st == 401

        def s10():
            # nút đặt lại nằm ở bảng điều khiển tấn công; ở đây gọi đúng API đó
            st, _ = R.call("POST", "/api/reset", headers={"Authorization": "Bearer " + R.token()})
            assert st == 200, st
            R.tab("Sự cố")
            R.tab("Tổng quan")
            page.wait_for_timeout(1500)
            expect(page.get_by_text("Chưa có sự cố")).to_be_visible(timeout=10_000)

        def s11():
            old = R.token()
            st, d = R.call("POST", "/api/auth/trial", {}, {"x-forwarded-for": f"100.64.{int(time.time()) % 250}.7"})
            if st == 403:
                return "bỏ qua: dùng thử đã tắt (tách workspace đã có test tự động test_workspace_isolation)"
            assert st == 200, d
            st2, incs = R.call("GET", "/api/incidents", headers={"Authorization": f"Bearer {d['token']}"})
            st3, mine = R.call("GET", "/api/incidents", headers={"Authorization": f"Bearer {old}"})
            ids_new = {i["id"] for i in incs}
            assert not ids_new & {i["id"] for i in mine}
            return f"workspace 2 có {len(incs)} sự cố, không trùng workspace 1"

        steps = [
            ("Đăng nhập → dashboard có tài sản, lỗ hổng mẫu", s1),
            ("Tab Lỗ hổng: có lỗ hổng KEV đánh trúng tài sản thanh toán, có hạn vá", s2),
            ("Tấn công từ ngoài: chiếm tài khoản từ máy giả lập", s3),
            ("Trong 30 giây có sự cố mới, rủi ro ≥ 70, có log bằng chứng", s4),
            ("Có đề xuất khóa tạm tài khoản và gửi cảnh báo người dùng", s5),
            ("Duyệt cả hai → nhật ký 2 dòng; tài khoản bị khóa tạm và đã nhận cảnh báo", s6),
            ("Tải package.json mẫu → có phát hiện và hướng xử lý", s7),
            ("Tải log Nginx mẫu có dò mật khẩu → có phát hiện", s8),
            ("POST /api/v1/logs bằng API key → sự cố hiện trên dashboard", s9),
            ("Đặt lại demo → về trạng thái đầu", s10),
            ("Workspace thứ hai không thấy dữ liệu workspace thứ nhất", s11),
        ]
        for name, fn in steps:
            R.step(name, fn)
        ctx.close()
        browser.close()
    ok = sum(1 for r in R.results if r[1] == "PASS")
    L = ["# Báo cáo E2E trình duyệt", "", f"- Thời điểm: {datetime.now():%d/%m/%Y %H:%M}", f"- Web: {a.web} · API: {api}",
         f"- Kết quả: **{ok}/{len(R.results)} PASS**", "", "| Bước | Kết quả | Ghi chú | Ảnh |", "|---|---|---|---|"]
    for name, st, note, shot in R.results:
        L.append(f"| {name} | {st} | {note} | {'![](' + shot + ')' if shot else ''} |")
    L += ["", "Video phiên chạy nằm trong thư mục `video/`."]
    (out / "report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print(f"\n{ok}/{len(R.results)} PASS · báo cáo: {out / 'report.md'}")
    raise SystemExit(0 if ok == len(R.results) else 1)


if __name__ == "__main__":
    main()
