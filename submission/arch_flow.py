"""Vẽ sơ đồ trang 4 của slide: kiến trúc giải pháp và luồng xử lý trong cùng một hình, rồi chèn vào submission/slides.html.

Khung theo bản kiến trúc docs/architecture/kien-truc.html (người dùng và nguồn ngoài → lớp ứng dụng → lớp tác tử → dữ liệu
→ môi trường), bổ sung: ba đội, chấm điểm, Firewall/WAF/AD/endpoint. Khối Hệ thống đa tác tử SecOps nền hồng đậm.
Cột phải là luồng xử lý khi bị tấn công, số bước khớp với số trên hình.

Chạy: python submission/arch_flow.py     (sau đó chạy submission/build.py để dựng lại PDF)
"""
from __future__ import annotations

import re
from pathlib import Path

SLIDES = Path(__file__).with_name("slides.html")

MG, HOT, LINE, INK, MUT, SOFT = "#a50064", "#d82d8b", "#f3bcd6", "#3a0a26", "#7a4a63", "#ffd6ea"
W, H = 1660, 786
out: list[str] = []


def text(x, y, lines, size=13.0, fill=INK, weight=700, anchor="middle", spacing=0.0, lh=1.32):
    y0 = y - (len(lines) - 1) * size * lh / 2
    ts = "".join(f'<tspan x="{x:.1f}" y="{y0 + i * size * lh:.1f}">{t}</tspan>' for i, t in enumerate(lines))
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    out.append(f'<text text-anchor="{anchor}" dominant-baseline="middle" font-size="{size}" font-weight="{weight}" fill="{fill}"{ls}>{ts}</text>')


def badge(x, y, n, r=12.5):
    out.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="{INK}" stroke="#ffffff" stroke-width="2"/>')
    text(x, y + 0.5, [str(n)], size=12.5 if len(str(n)) < 3 else 10.5, fill="#ffffff", weight=800)


def card(x, y, w, h, title, lines, *, kind="in", tsize=15.0, size=12.5, step=None, tag=""):
    """kind: in (thẻ trắng trong khối SecOps), out (thẻ ngoài), sim (mô phỏng), act (thực thi), human (người)."""
    fill, stroke, tc, dash = {"in": ("#ffffff", "#ffffff", MG, ""), "out": ("#ffffff", LINE, INK, ""),
                              "sim": ("#ffffff", "#d9a9c2", INK, ' stroke-dasharray="6 4"'), "act": ("#ffffff", MG, MG, ""),
                              "human": ("#fff4f9", MG, MG, "")}[kind]
    sw = 2.4 if kind in ("act", "human") else 1.6
    out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{dash}/>')
    text(x + 14, y + 20, [title], size=tsize, fill=tc, weight=800, anchor="start")
    if tag:
        tw = len(tag) * 6.6 + 16
        tx = x + 22 + len(title) * tsize * 0.56
        out.append(f'<rect x="{tx:.1f}" y="{y + 11}" width="{tw:.1f}" height="19" rx="9.5" fill="{SOFT}"/>')
        text(tx + tw / 2, y + 20.5, [tag], size=11, fill=MG, weight=800)
    if lines:
        text(x + 14, y + 40 + (len(lines) - 1) * size * 0.66, lines, size=size, fill=MUT, weight=500, anchor="start")
    if step is not None:
        badge(x + w - 4, y + 4, step)


def path(pts, white=False, dash=False, head=True):
    c, mk = ("#ffffff", "aw") if white else (HOT, "ah")
    d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    da = ' stroke-dasharray="6 5"' if dash else ""
    hd = f' marker-end="url(#{mk})"' if head else ""
    out.append(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="2"{hd}{da}/>')


def down(x, y0, y1, lab="", white=False, up=False):
    path([(x, y1), (x, y0 + 3)] if up else [(x, y0), (x, y1 - 3)], white=white)
    if lab:
        text(x + 9, (y0 + y1) / 2, [lab], size=12, fill="#ffffff" if white else MUT, weight=600, anchor="start")


def build() -> str:
    out.clear()
    out.append(f'<rect x="0" y="0" width="{W}" height="{H}" fill="#ffffff"/>')
    X0, X1 = 10, 1290

    # ================================================================ HÀNG 1: người dùng và nguồn ngoài
    w3 = (X1 - X0 - 28) / 3
    tops = [("Người dùng hệ thống", ["Đội giám sát giám sát · Đội điều tra · Quản lý ATTT trưởng nhóm", "trình duyệt; mỗi workspace dữ liệu riêng"], "human"),
            ("Hệ thống bên ngoài", ["SIEM, gateway, CI/CD đẩy log và SBOM", "qua REST /api/v1 với API key"], "out"),
            ("Nguồn tình báo", ["CISA KEV · OSV.dev · IOC abuse.ch", "EPSS (FIRST)"], "out")]
    tx = [X0 + i * (w3 + 14) for i in range(3)]
    for (t, ln, k), x in zip(tops, tx):
        card(x, 10, w3, 76, t, ln, kind=k)

    # ================================================================ KHỐI SECOPS
    BY0, BY1 = 110, 600
    out.append(f'<rect x="{X0}" y="{BY0}" width="{X1 - X0}" height="{BY1 - BY0}" rx="16" fill="{MG}"/>')
    text(28, BY0 + 20, ["HỆ THỐNG ĐA TÁC TỬ SECOPS · NHÓM XÂY DỰNG"], size=16, fill="#ffffff", weight=800, anchor="start", spacing=0.6)
    text(X1 - 18, BY0 + 20, ["tác tử phân tích và đề xuất · chỉ thực thi khi người đủ thẩm quyền duyệt"], size=12.5, fill=SOFT, weight=700, anchor="end")
    IX0, IX1 = 26, X1 - 16
    for x, lab in zip(tx, ("HTTPS", "HTTPS + API key", "JSON, mỗi giờ")):
        down(x + w3 / 2, 86, BY0, lab)

    # lớp ứng dụng
    aw3 = (IX1 - IX0 - 28) / 3
    ax = [IX0 + i * (aw3 + 14) for i in range(3)]
    app = [("Dashboard · Next.js", ["hàng đợi Đội giám sát → 2 → 3, popup qua SSE", "sự cố · lỗ hổng · IOC · truy vết · hỏi log"]),
           ("Backend API · FastAPI", ["phân quyền ba đội, nhận log, SBOM, file", "duyệt / từ chối · xuất IOC · audit log"]),
           ("Đồng bộ tình báo", ["KEV, OSV, IOC mỗi giờ · EPSS 12 giờ", "snapshot dự phòng khi mất mạng"])]
    ay = BY0 + 40
    for (t, ln), x in zip(app, ax):
        card(x, ay, aw3, 74, t, ln, step="4–6" if t.startswith("Dashboard") else None)
    for x, lab in zip(ax, ("đọc kết quả, gửi quyết định", "log, SBOM · phát hiện mỗi 2 giây", "CVE, IOC mới")):
        down(x + aw3 / 2, ay + 74, ay + 100, lab, white=True)

    # lớp tác tử
    ly0, ly1 = ay + 100, 520
    out.append(f'<rect x="{IX0}" y="{ly0}" width="{IX1 - IX0}" height="{ly1 - ly0}" rx="12" fill="#8c0055" stroke="{SOFT}" stroke-width="1.4"/>')
    text(IX0 + 14, ly0 + 17, ["LỚP TÁC TỬ · LANGGRAPH"], size=12.5, fill="#ffffff", weight=800, anchor="start", spacing=0.5)
    text(IX0 + 210, ly0 + 17, ["load → detect → triage → persist → correlate"], size=12, fill=SOFT, weight=600, anchor="start")
    gx0, gx1 = IX0 + 12, IX1 - 12
    gw = (gx1 - gx0 - 36) / 4
    gy, gh = ly0 + 30, 100
    agents = [("Threat Intel", ["trích sản phẩm, khoảng phiên bản từ", "advisory; loại phiên bản không có", "trong văn bản gốc"], None),
              ("Exposure", ["khớp ECOSYSTEM/SemVer với SBOM", "điểm ưu tiên: CVSS × 6, KEV, phơi", "nhiễm, đang bị dò, EPSS · hạn vá"], None),
              ("Log Anomaly", ["rule web và AD, khớp IOC; LLM phân", "loại vùng xám; tác tử phản biện cố", "bác bỏ, không tự loại cảnh báo"], 2),
              ("Rule Coverage", ["đối chiếu rule Sigma với kỹ thuật,", "CVE; soạn rule nháp, chạy thử 24 giờ", "đề xuất chỉnh ngưỡng khi báo nhầm"], None)]
    for i, (t, ln, st) in enumerate(agents):
        card(gx0 + i * (gw + 12), gy, gw, gh, t, ln, tsize=14.5, size=12, step=st)
    dy = gy + gh + 8
    out.append(f'<rect x="{gx0}" y="{dy}" width="{gx1 - gx0}" height="28" rx="7" fill="none" stroke="{SOFT}" stroke-width="1.2" stroke-dasharray="4 4"/>')
    text(gx0 + 12, dy + 14, ["Lớp tất định, không dùng LLM: khớp phiên bản · ngưỡng thống kê, chống lách · playbook ca rõ ràng · "
                             "kiểm chữ ký IPN · công thức điểm · schema Pydantic"], size=12, fill="#ffffff", weight=600, anchor="start")
    oy, oh = dy + 38, ly1 - 10 - (dy + 38)
    out.append(f'<rect x="{gx0}" y="{oy}" width="{gx1 - gx0}" height="{oh}" rx="10" fill="#ffffff"/>')
    text(gx0 + 14, oy + 18, ["Tác tử điều phối"], size=14.5, fill=MG, weight=800, anchor="start")
    text(gx0 + 150, oy + 18, ["code tính điểm có bảng cách tính; LLM chỉ chỉnh trong giới hạn và tóm tắt"], size=12, fill=MUT, weight=600, anchor="start")
    badge(gx1 - 4, oy + 4, 3)
    chips = [("Gom sự cố", "IP, tài khoản, máy, 10 phút"), ("Điểm rủi ro 0–100", "sàn rule, tác tử −5…+10"), ("Độ tin cậy 0–1", "< 0,6 chuyển xác minh"),
             ("Đề xuất", "trong danh sách cho phép"), ("Báo cáo", "sự cố, IOC, tổng hợp"), ("Thực thi", "sau khi người duyệt")]
    cw = (gx1 - gx0 - 28 - 10 * 5) / 6
    cy = oy + 32
    ch = oh - 40
    for i, (t, s) in enumerate(chips):
        x = gx0 + 14 + i * (cw + 10)
        act = t == "Thực thi"
        out.append(f'<rect x="{x:.1f}" y="{cy}" width="{cw:.1f}" height="{ch}" rx="7" fill="{MG if act else SOFT}"/>')
        text(x + cw / 2, cy + ch / 2 - 8, [t], size=13, fill="#ffffff" if act else MG, weight=800)
        text(x + cw / 2, cy + ch / 2 + 9, [s], size=11, fill=SOFT if act else MG, weight=600)
    exec_y = cy + ch / 2

    # dữ liệu
    db_y = 532
    card(IX0, db_y, IX1 - IX0, 56, "PostgreSQL (online) · SQLite (local) · tách theo workspace",
         ["log · lỗ hổng · SBOM · IOC · phát hiện · sự cố · đề xuất · biện pháp phòng ngừa · audit log chỉ ghi thêm"], tsize=14, size=12)
    down(IX0 + 640, ly1, db_y, "đọc, ghi", white=True, up=False)

    # ================================================================ MÔI TRƯỜNG ĐƯỢC BẢO VỆ (mô phỏng)
    EY0 = 624
    out.append(f'<rect x="{X0}" y="{EY0}" width="{X1 - X0}" height="{H - 10 - EY0}" rx="14" fill="#fff8fb" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 5"/>')
    text(28, EY0 + 18, ["MÔI TRƯỜNG ĐƯỢC BẢO VỆ · MÔ PHỎNG, KHÔNG KẾT NỐI MOMO THẬT"], size=12, fill=HOT, weight=800, anchor="start", spacing=0.5)
    ew = (X1 - X0 - 28 - 12 * 4) / 5
    ey = EY0 + 34
    env = [("Ví mẫu", ["API ví, OTP, chuyển tiền, IPN", "traffic nền + mô phỏng tấn công"], "sim", 1),
           ("Máy chủ ứng dụng", ["tài khoản quản trị,", "tài khoản dịch vụ"], "sim", None),
           ("Endpoint agent", ["tiến trình, thay đổi tệp,", "mã hóa hàng loạt"], "sim", None),
           ("Active Directory", ["tài khoản miền, vé Kerberos"], "sim", None),
           ("Lớp bảo vệ", ["Firewall chặn IP · WAF vá ảo", "khóa tài khoản AD · cô lập máy"], "act", 7)]
    ex = [X0 + 14 + i * (ew + 12) for i in range(5)]
    for (t, ln, k, st), x in zip(env, ex):
        card(x, ey, ew, H - 24 - ey, t, ln, kind=k, tsize=14.5, size=12, step=st, tag="thực thi" if k == "act" else "")
    down(IX0 + 640, db_y + 56, ey, "log JSON, telemetry của mọi request và máy", up=True)
    # thực thi: từ tác tử điều phối xuống lớp bảo vệ, đi khe phải giữa dữ liệu và viền khối
    xr = X1 - 8
    path([(gx1, exec_y), (xr, exec_y), (xr, ey - 3)])
    text(xr - 10, EY0 - 10, ["thực thi khi được duyệt"], size=12, fill=HOT, weight=800, anchor="end")

    # ================================================================ CỘT PHẢI: luồng xử lý, AI harness, nguyên tắc
    RX0, RX1 = 1306, W - 10
    rw = RX1 - RX0
    out.append(f'<rect x="{RX0}" y="10" width="{rw}" height="462" rx="14" fill="#fff4f9" stroke="{MG}" stroke-width="2.4"/>')
    text(RX0 + 16, 30, ["Luồng sử dụng khi có tấn công"], size=15, fill=MG, weight=800, anchor="start")
    steps = [("Tấn công vào ví, máy chủ hoặc AD;", "log, telemetry về hệ thống"),
             ("Log Anomaly lọc tín hiệu,", "tác tử phản biện kiểm lại"),
             ("Điều phối gom sự cố, chấm điểm", "rủi ro, độ tin cậy, đề xuất"),
             ("Đội giám sát: tự duyệt việc nhẹ ở sự cố", "rủi ro thấp; ca nặng chuyển Đội điều tra"),
             ("Đội điều tra, tự duyệt việc ảnh", "hưởng khách (khóa TK, vá ảo)"),
             ("Quản lý ATTT (quản lý) duyệt việc tác", "động hạ tầng: AD, cô lập máy"),
             ("Thực thi: chặn IP, vá ảo,", "khóa tài khoản AD, cô lập máy"),
             ("Khôi phục theo BCP; báo cáo, IOC", "và rule mới quay về hệ thống")]
    for i, (a, b) in enumerate(steps):
        y = 64 + i * 51
        badge(RX0 + 26, y + 9, i + 1, r=12)
        text(RX0 + 48, y + 9, [a, b], size=12.5, fill=INK if i in (3, 4, 5, 7) else MUT, weight=700 if i in (3, 4, 5, 7) else 600, anchor="start")
        if i < len(steps) - 1:
            out.append(f'<line x1="{RX0 + 26}" y1="{y + 23}" x2="{RX0 + 26}" y2="{y + 37}" stroke="{LINE}" stroke-width="2"/>')
    text(RX0 + 16, 457, ["bước đậm: người làm · bước nhạt: hệ thống làm"], size=11.5, fill=MUT, weight=600, anchor="start")

    card(RX0, 484, rw, 120, "AI harness", ["NVIDIA NIM, chuẩn OpenAI", "giới hạn request, xoay key khi 429, cache", "sai schema thì thử lại 1 lần", "LLM lỗi: chạy bằng playbook và rule"],
         kind="out", tsize=14.5, size=12)
    card(RX0, 616, rw, H - 10 - 616, "Nguyên tắc", ["báo thừa còn hơn bỏ sót", "tác tử không tự loại cảnh báo", "không đăng nhập hay giữ mật khẩu khách",
                                                    "mọi quyết định vào audit log"], kind="human", tsize=14.5, size=12)

    return (f'<svg class="flowsvg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" font-family="Be Vietnam Pro, Segoe UI, sans-serif">'
            f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{HOT}"/></marker>'
            f'<marker id="aw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#ffffff"/></marker>'
            f'<clipPath id="rc"><rect width="{W}" height="{H}" rx="20"/></clipPath></defs><g clip-path="url(#rc)">' + "".join(out) + "</g></svg>")


def main() -> None:
    svg = build()
    s = SLIDES.read_text(encoding="utf-8")
    new, n = re.subn(r'<svg class="flowsvg".*?</svg>', lambda _: svg, s, count=1, flags=re.S)
    if n != 1:
        raise SystemExit("Không tìm thấy sơ đồ (svg.flowsvg) trong slides.html")
    SLIDES.write_text(new, encoding="utf-8")
    print(f"Đã vẽ sơ đồ kiến trúc và luồng: {W}x{H}")


if __name__ == "__main__":
    main()
