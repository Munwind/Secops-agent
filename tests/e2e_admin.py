"""E2E trình duyệt cho phần điều hướng, phân quyền và quản trị (server phải đang chạy).

Chạy: python tests/e2e_admin.py [--web http://127.0.0.1:8000]
Mật khẩu lấy từ .env (LEAD_PASSWORD hoặc OPS_PASSWORD) hoặc biến môi trường E2E_PASSWORD.
Kết quả ghi ra tests/reports/e2e/admin.json để tests/gen_test_docs.py đưa vào danh mục ca kiểm thử.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def env(key: str) -> str:
    f = ROOT / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return os.getenv(key, "")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--web", default="http://127.0.0.1:8000")
    a = ap.parse_args()
    web = a.web.rstrip("/")
    lead_user = env("LEAD_USERNAME") or "lead_sec_ops"
    lead_pw = os.getenv("E2E_PASSWORD") or env("LEAD_PASSWORD") or env("OPS_PASSWORD")
    ops_user, ops_pw = env("OPS_USERNAME") or "devops", os.getenv("E2E_PASSWORD") or env("OPS_PASSWORD")
    t2_user = env("INVESTIGATOR_USERNAME") or "soc_investigator"
    t2_pw = os.getenv("E2E_PASSWORD") or env("INVESTIGATOR_PASSWORD") or env("OPS_PASSWORD")
    results: list[dict] = []

    def check(cid: str, name: str, fn) -> None:
        t0 = time.time()
        try:
            note = fn() or ""
            results.append({"id": cid, "name": name, "result": "PASS", "note": str(note), "seconds": round(time.time() - t0, 1)})
        except Exception as e:  # ghi lại rồi chạy tiếp các bước sau
            results.append({"id": cid, "name": name, "result": "FAIL", "note": str(e).splitlines()[0][:200], "seconds": round(time.time() - t0, 1)})
        print(f"{results[-1]['result']}  {cid}  {name}  {results[-1]['note']}")

    def api(path: str, tok: str, method: str = "GET", data=None):
        req = urllib.request.Request(web + path, method=method, data=json.dumps(data).encode() if data is not None else None,
                                     headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
        return json.loads(urllib.request.urlopen(req, timeout=30).read() or b"{}")

    with sync_playwright() as p:
        b = p.chromium.launch()

        def login(user: str, pw: str):
            pg = b.new_page(viewport={"width": 1440, "height": 900})
            pg.goto(web + "/")
            pg.fill("input[autocomplete=username]", user)
            pg.fill("input[type=password]", pw)
            pg.keyboard.press("Enter")
            pg.wait_for_url("**/dashboard**")
            pg.wait_for_timeout(2500)
            pg.evaluate("document.querySelectorAll('.inc-alert .x').forEach(b => b.click())")
            return pg

        pg = login(lead_user, lead_pw)
        tab = lambda page, name: (page.locator("aside.side button", has_text=name).first.click(), page.wait_for_timeout(1200))  # noqa: E731

        def nav():
            groups = [g.strip().upper() for g in pg.locator("aside.side .group").all_inner_texts()]
            assert groups == ["GIÁM SÁT", "LỖ HỔNG VÀ LUẬT PHÁT HIỆN", "DỮ LIỆU VÀ API", "QUẢN TRỊ"], groups
            items = [re.sub(r"\s*\d+$", "", t.strip()) for t in pg.locator("aside.side > div:not(.foot):not(.brand) > button").all_inner_texts()]
            assert len(items) == 16 and items[4] == "Khách hàng & merchant" and items[5] == "Hoạt động tác tử", items
            return f"4 nhóm, {len(items)} màn hình"
        check("UI-01", "Thanh điều hướng có 4 nhóm và 16 màn hình đúng tên", nav)

        def card():
            pg.click(".avatar-btn")
            pg.wait_for_timeout(200)
            txt = pg.locator(".me-card").inner_text()
            assert lead_user in txt and "Quản lý ATTT" in txt and "Đăng xuất" in txt, txt
            pg.mouse.click(900, 300)
            pg.wait_for_timeout(200)
            assert pg.locator(".me-card").count() == 0, "bấm ra ngoài mà thẻ không đóng"
            pg.click(".avatar-btn")
            pg.keyboard.press("Escape")
            pg.wait_for_timeout(200)
            assert pg.locator(".me-card").count() == 0, "nhấn Esc mà thẻ không đóng"
            pg.click(".avatar-btn")
            pg.locator("aside.side button", has_text="Lỗ hổng").first.click()
            pg.wait_for_timeout(200)
            assert pg.locator(".me-card").count() == 0, "bấm sang mục khác mà thẻ không đóng"
            return "mở bằng biểu tượng; đóng khi bấm ra ngoài, nhấn Esc, chuyển mục"
        check("UI-02", "Thẻ tài khoản: hiện tên, vai trò; tự đóng khi bấm ra ngoài hoặc nhấn Esc", card)

        def profile():
            tab(pg, "Hồ sơ cá nhân")
            body = pg.locator("main").inner_text()
            for want in ("Tên hiển thị", "Vai trò", "Quản lý ATTT", "Email công ty", "Đổi mật khẩu", "Quyền của bạn"):
                assert want in body, want
            return "có tên, vai trò, email, đổi mật khẩu, bảng quyền"
        check("UI-03", "Hồ sơ cá nhân hiện tên, vai trò, email và bảng quyền", profile)

        tok = pg.evaluate("Object.values(localStorage).find(v => typeof v === 'string' && v.split('.').length >= 2)")
        uname = f"e2e.{int(time.time()) % 100000}"

        def add_user():
            tab(pg, "Người dùng và phân quyền")
            assert pg.locator("#ac-p").count() == 0 and pg.locator("input[type=password]:visible").count() == 0, "form thêm người dùng còn ô mật khẩu"
            before = pg.locator("table").first.locator("tbody tr").count()
            pg.fill("#ac-u", uname)
            pg.fill("#ac-n", "Người Dùng E2E")
            pg.fill("#ac-e", f"{uname}@congty.vn")
            pg.get_by_role("button", name="Tạo tài khoản").click()
            pg.wait_for_timeout(1500)
            assert "Mật khẩu tạm" in pg.locator(".warnbox").inner_text()
            assert pg.locator("table").first.locator("tbody tr").count() == before + 1
            assert "Bảng phân quyền" in pg.locator("main").inner_text()
            return "không có ô mật khẩu; tạo bằng email công ty; hiện mật khẩu tạm một lần"
        check("UI-04", "Thêm người dùng bằng email công ty, không nhập mật khẩu", add_user)

        def settings():
            tab(pg, "Cài đặt")
            body = pg.locator("main").inner_text()
            assert "Ngưỡng điểm rủi ro" in body and "Thông số hệ thống" in body and pg.locator("#st-th").is_enabled()
            return "trưởng nhóm chỉnh được ngưỡng thông báo"
        check("UI-05", "Cài đặt: trưởng nhóm chỉnh được ngưỡng thông báo sự cố", settings)

        def charts():
            tab(pg, "Tổng quan")
            pg.evaluate("[...document.querySelectorAll('button')].filter(b => b.innerText.trim() === 'Xem dạng bảng').forEach(b => b.click())")
            pg.wait_for_timeout(600)
            bad = pg.evaluate("""() => { let n = 0; document.querySelectorAll('.card').forEach(c => { if (!c.querySelector('.tablewrap, .viz-plot')) return; const r = c.getBoundingClientRect();
                c.querySelectorAll('.tablewrap, .viz-plot, .viz-legend, button').forEach(e => { const q = e.getBoundingClientRect(); if (q.width && (q.bottom > r.bottom + 2 || q.right > r.right + 2)) n++; }); }); return n; }""")
            cs = pg.evaluate("""() => { const cs = [...document.querySelectorAll('.ov-stack > .card, .ov-grid > .card')].map(c => c.getBoundingClientRect()); let ov = 0;
                for (let i = 0; i < cs.length; i++) for (let j = i + 1; j < cs.length; j++) { const a = cs[i], b = cs[j]; if (a.left < b.right - 2 && b.left < a.right - 2 && a.top < b.bottom - 2 && b.top < a.bottom - 2) ov++; } return ov; }""")
            assert bad == 0 and cs == 0, f"{bad} phần tử tràn khỏi thẻ, {cs} cặp thẻ chồng nhau"
            return "mở cả ba bảng số liệu, không phần tử nào tràn khỏi thẻ"
        check("UI-06", "Biểu đồ và bảng số liệu ở Tổng quan không tràn khỏi thẻ", charts)

        def vulns_full():
            tab(pg, "Lỗ hổng")
            d = pg.evaluate("""() => { const w = document.querySelector('main .tablewrap'); const t = w.querySelector('table');
                return {wrap: Math.round(w.getBoundingClientRect().height), table: Math.round(t.getBoundingClientRect().height), scroll: w.scrollHeight > w.clientHeight + 2}; }""")
            assert not d["scroll"] and d["wrap"] >= d["table"], d
            return f"bảng cao {d['table']}px, không bị bó trong khung cuộn"
        check("UI-09", "Bảng Lỗ hổng kéo dài hết trang, không bị bó trong khung cuộn", vulns_full)
        pg.close()

        pa = login(ops_user, ops_pw)

        def analyst():
            assert "Đội giám sát" in pa.locator(".role-note").inner_text()
            tab(pa, "Chờ duyệt")
            n = pa.locator("button:visible", has_text=re.compile("^(Duyệt|Từ chối)")).count()
            assert n == 0, f"vai chuyên viên vẫn thấy {n} nút quyết định"
            tab(pa, "Người dùng và phân quyền")
            assert pa.locator("#ac-u").count() == 0, "vai chuyên viên vẫn thấy form thêm người dùng"
            tab(pa, "Cài đặt")
            assert not pa.locator("#st-th").is_enabled()
            return "không có nút Duyệt, không thêm được người dùng, không đổi được cài đặt"
        check("UI-07", "Vai Đội giám sát không duyệt được việc vượt thẩm quyền, không quản lý người dùng, không đổi cài đặt", analyst)

        ws = api("/api/auth/me", tok)["workspace"]["id"]
        py = ROOT / "backend" / ".venv" / "Scripts" / "python.exe"

        def triage():
            api("/api/reset", tok, method="POST")
            subprocess.run([str(py if py.exists() else sys.executable), str(ROOT / "attacker" / "run.py"), "account_takeover", f"{web}/momo/{ws}"], check=False, capture_output=True, timeout=120)
            for _ in range(40):
                if api("/api/overview", tok)["to_triage"] >= 2:
                    break
                time.sleep(1)
            ov = api("/api/overview", tok)
            assert ov["to_approve"] == 0 and ov["to_investigate"] == 0, "Đội điều tra hoặc Quản lý ATTT đã có việc dù Đội giám sát chưa phân loại"
            pa.evaluate("document.querySelectorAll('.inc-alert .x').forEach(b => b.click())")
            tab(pa, "Tổng quan")
            tab(pa, "Chờ duyệt")
            btn = pa.locator("button:visible", has_text="True positive, chuyển Đội điều tra")
            n = btn.count()
            assert n >= 2, f"Đội giám sát chỉ thấy {n} đề xuất chờ phân loại"
            btn.first.click()
            pa.wait_for_timeout(1500)
            assert pa.locator("button:visible", has_text="True positive, chuyển Đội điều tra").count() == n - 1
            ov = api("/api/overview", tok)
            assert ov["to_investigate"] == 1 and ov["to_approve"] == 0, ov
            return f"{n} đề xuất chờ phân loại, xác nhận 1 và chuyển Đội điều tra"
        check("UI-10", "Đội giám sát phân loại đề xuất rồi chuyển Đội điều tra", triage)
        pa.close()

        pt = login(t2_user, t2_pw)

        def tier2():
            assert "Đội điều tra" in pt.locator(".role-note").inner_text()
            tab(pt, "Chờ duyệt")
            btn = pt.locator("button:visible", has_text=re.compile("^Duyệt$"))
            assert btn.count() == 1, f"Đội điều tra phải thấy đúng 1 đề xuất Đội giám sát đã xác nhận, thấy {btn.count()}"
            assert "Thẩm quyền duyệt: Đội điều tra" in pt.locator("main").inner_text()
            assert pt.locator("button:visible", has_text="True positive, chuyển Quản lý ATTT").count() == 0
            btn.first.click()
            pt.wait_for_timeout(1500)
            ov = api("/api/overview", tok)
            assert ov["to_investigate"] == 0 and ov["to_approve"] == 0, ov
            return "thấy đúng 1 đề xuất Đội giám sát chuyển lên, việc ảnh hưởng khách nằm trong thẩm quyền nên tự duyệt"
        check("UI-13", "Đội điều tra tự duyệt việc trong thẩm quyền (ảnh hưởng khách hàng), không đẩy lên Quản lý ATTT", tier2)
        pt.close()

        pl = login(lead_user, lead_pw)

        def lead_queue():
            tab(pl, "Chờ duyệt")
            body = pl.locator("main").inner_text()
            assert "Chờ bạn (0)" in body, body[:300]
            assert pl.locator("button:visible", has_text=re.compile("^Duyệt$")).count() == 0, "việc Đội điều tra đã tự duyệt không được tới hàng đợi Quản lý ATTT"
            assert api("/api/overview", tok)["to_approve"] == 0
            return "hàng đợi Quản lý ATTT trống: việc ảnh hưởng khách hàng đã được Đội điều tra duyệt, Quản lý ATTT chỉ nhận việc tác động hạ tầng"
        check("UI-11", "Quản lý ATTT không bị làm phiền bởi việc trong thẩm quyền Đội giám sát, Đội điều tra", lead_queue)

        def nl_query():
            tab(pl, "Truy vết")
            pl.fill("#ask-q", "IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?")
            pl.locator(".card", has=pl.locator("#ask-q")).get_by_role("button", name="Hỏi", exact=True).click()
            pl.locator(".ask-filter").wait_for(timeout=30000)
            pl.wait_for_timeout(800)
            body = pl.locator("main").inner_text()
            assert "Bộ lọc đã hiểu" in body and "dòng khớp" in body, body[:300]
            n = pl.locator(".ask-grid select").nth(3).input_value()
            assert n == "ip", f"đếm theo {n}, mong đợi ip"
            pl.locator(".ask-grid select").nth(3).select_option("none")
            pl.get_by_role("button", name="Chạy lại").click()
            pl.wait_for_timeout(1200)
            assert "(đã sửa tay)" in pl.locator(".ask-filter").inner_text()
            return "hỏi bằng câu tiếng Việt, thấy bộ lọc, sửa tay rồi chạy lại"
        check("UI-12", "Hỏi log bằng ngôn ngữ tự nhiên, xem và sửa bộ lọc rồi chạy lại", nl_query)
        pl.close()

        def cleanup():
            for acc in api("/api/accounts", tok)["accounts"]:
                if acc["username"] == uname:
                    api(f"/api/accounts/{acc['id']}", tok, method="DELETE")
            assert all(x["username"] != uname for x in api("/api/accounts", tok)["accounts"])
            return "đã xóa tài khoản thử"
        check("UI-08", "Trưởng nhóm xóa được tài khoản vừa tạo", cleanup)
        b.close()

    out = ROOT / "tests" / "reports" / "e2e" / "admin.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"at": time.strftime("%d/%m/%Y %H:%M"), "web": web, "results": results}, ensure_ascii=False, indent=1), encoding="utf-8")
    ok = sum(r["result"] == "PASS" for r in results)
    print(f"{ok}/{len(results)} PASS · {out}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
