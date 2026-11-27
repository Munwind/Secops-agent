"""Vẽ sơ đồ "Luồng sử dụng" (trang 4 của slide) thành SVG rồi chèn vào submission/slides.html.

Sơ đồ làn bơi theo vai: ví và hạ tầng mẫu, hệ thống SecOps, Đội giám sát, Đội điều tra, Quản lý ATTT. Mỗi tier duyệt việc trong thẩm quyền
(backend/app/tier_policy.py), việc vượt quyền thì chuyển lên. Kiểu vẽ lấy từ flow_diagram.py (bản hai vai cũ).
Trên cùng là dải luồng lỗ hổng, mỗi bước ghi rõ ai làm.

Chạy: python submission/user_flow.py     (sau đó chạy submission/build.py để dựng lại PDF)
"""
from __future__ import annotations

import re

import flow_diagram as F
from flow_diagram import HOT, LINE, LW, MG, SLIDES, W, box, diamond, edge, link, nodes, note, out, text

C = F.C
BAND_H = 112                               # dải luồng lỗ hổng ở trên cùng
LANES = [                                  # (nhãn, chiều cao)
    (["Hạ tầng", "được", "bảo vệ"], 132),
    (["Đa tác tử", "SecOps"], 150),
    (["Đội", "giám sát"], 150),
    (["Đội", "điều tra"], 118),
    (["Quản lý", "ATTT"], 150),
]
TB, GAP = 28, 18                           # dải tên của mỗi luồng, khe giữa hai luồng
P1 = TB + BAND_H                           # đáy khung luồng lỗ hổng
P2 = P1 + GAP                              # đỉnh khung luồng sự cố
H = P2 + TB + sum(h for _, h in LANES)


def bus(name, x, y, label=""):
    """Nối cạnh phải của nút vào trục 'đã duyệt' ở hoành độ x."""
    p0 = edge(name, "r")
    out.append(f'<path d="M{p0[0]:.1f},{p0[1]:.1f} L{x:.1f},{y:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2"/>')
    out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{HOT}"/>')
    if label:
        out.append(f'<text x="{p0[0] + 16:.1f}" y="{p0[1] - 14:.1f}" font-size="13" font-weight="800" fill="{HOT}" text-anchor="middle" dominant-baseline="middle" '
                   f'paint-order="stroke" stroke="#fff8fb" stroke-width="6">{label}</text>')


def build() -> str:
    out.clear()
    nodes.clear()

    # ------------------------------------------------------------ nền: dải tiêu đề, năm làn
    # ------------------------------------------------------------ dải luồng lỗ hổng (mỗi bước ghi rõ ai làm)
    out.append(f'<rect x="0" y="0" width="{W}" height="{P1}" fill="#fff8fb"/><rect x="0" y="0" width="{W}" height="{TB}" fill="{MG}"/>')
    text(16, TB / 2 + 1, ["LUỒNG 1 · QUẢN LÝ LỖ HỔNG"], size=14, fill="#fff", weight=800, anchor="start", spacing=0.6)
    text(W - 16, TB / 2 + 1, ["chạy theo chu kỳ đồng bộ · nhãn trên mỗi ô là bên thực hiện"], size=12.5, fill="#ffd6ea", weight=600, anchor="end")
    out.append(f'<rect x="0" y="{TB}" width="{LW}" height="{BAND_H}" fill="{HOT}"/>')
    text(LW / 2, TB + BAND_H / 2, ["Các bước", "và bên", "thực hiện"], size=14.5, fill="#fff", weight=800)
    gy = TB + BAND_H / 2 + 10
    out.append(f'<rect x="0" y="{P2}" width="{W}" height="{TB}" fill="{MG}"/>')
    text(16, P2 + TB / 2 + 1, ["LUỒNG 2 · ỨNG PHÓ SỰ CỐ"], size=14, fill="#fff", weight=800, anchor="start", spacing=0.6)
    text(W - 16, P2 + TB / 2 + 1, ["chạy liên tục · mỗi đội duyệt việc trong thẩm quyền, việc vượt quyền thì chuyển lên"], size=12.5, fill="#ffd6ea", weight=600, anchor="end")
    vul = [("g1", C[1], ["Đồng bộ nguồn", "lỗ hổng"], "sys", "SecOps"), ("g2", C[2], ["Đối chiếu thư", "viện đang dùng"], "sys", "SecOps"),
           ("g3", C[3], ["Xếp ưu tiên,", "đặt hạn vá"], "sys", "SecOps"), ("g4", C[4], ["Giao vá, thử ở", "Dev/Test"], "plain", "Đội điều tra"),
           ("g5", C[5], ["Duyệt thay đổi,", "lên Production"], "end", "Quản lý ATTT"), ("g6", C[6], ["Quét lại, hết", "lỗi mới đóng"], "sys", "SecOps"),
           ("gb", 1468, ["Không vá được: biện pháp tạm", "hoặc chấp nhận rủi ro có hạn"], "end", "Quản lý ATTT")]
    for i, (n, x, ln, k, who) in enumerate(vul):
        box(n, x, gy, ln, k, who=who)
        if 0 < i < 6:
            link(vul[i - 1][0], "r", n, "l")
    link("g6", "r", "gb", "l", "còn lỗi", lx=34, ly=-14, dash=True)
    top, tops = P2 + TB, []
    for i, (name, h) in enumerate(LANES):
        out.append(f'<rect x="0" y="{top}" width="{W}" height="{h}" fill="{"#fff8fb" if i % 2 == 0 else "#fdf0f6"}"/>')
        out.append(f'<rect x="0" y="{top}" width="{LW}" height="{h}" fill="{MG}"/>')
        text(LW / 2, top + h / 2, name, size=15.5, fill="#fff", weight=800)
        if i:
            out.append(f'<line x1="0" y1="{top}" x2="{W}" y2="{top}" stroke="{LINE}" stroke-width="2"/>')
        tops.append(top)
        top += h
    y_vi = tops[0] + 62
    y_col = tops[0] + 114                            # đường gom log (trái) và đường chia lệnh thực thi (phải)
    y_sys, y_sys2 = tops[1] + 46, tops[1] + 124     # hàng chính và hàng phụ của mỗi làn
    y_t1, y_t12 = tops[2] + 46, tops[2] + 124
    y_t2 = tops[3] + 59
    y_t3, y_t32 = tops[4] + 46, tops[4] + 124
    XB = 1540                                        # trục "đã duyệt" đi lên các điểm thực thi

    # ------------------------------------------------------------ môi trường được bảo vệ: đường tấn công đi qua biên, ví, máy chủ, AD
    chain = [("v1", 215, ["Kẻ tấn công,", "người dùng"], ""), ("e1", 403, ["Firewall,", "WAF"], "Biên"), ("e2", 591, ["API, dịch vụ", "nghiệp vụ"], "Ứng dụng"),
             ("e3", 782, ["Máy chủ,", "máy trạm (EDR)"], "Endpoint"), ("e4", 973, ["Active", "Directory"], "Định danh")]
    for i, (n, x, ln, who) in enumerate(chain):
        box(n, x, y_vi, ln, "plain", who=who)
        if i:
            link(chain[i - 1][0], "r", n, "l")
    # log của biên, ví, máy chủ, AD gom về hệ thống
    for n in ("e1", "e2", "e3", "e4"):
        bx, by = edge(n, "b")
        out.append(f'<path d="M{bx:.1f},{by:.1f} L{bx:.1f},{y_col:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2"/>')
    out.append(f'<path d="M{edge("e4", "b")[0]:.1f},{y_col:.1f} L{C[1]:.1f},{y_col:.1f} L{C[1]:.1f},{y_sys - 46:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2" marker-end="url(#ah)"/>')
    out.append(f'<text x="688" y="{y_col:.1f}" font-size="13" font-weight="800" fill="{HOT}" text-anchor="middle" dominant-baseline="middle" '
               f'paint-order="stroke" stroke="#fff8fb" stroke-width="6">log truy cập · sự kiện xác thực · telemetry endpoint</text>')
    # điểm thực thi: mỗi nơi do tier có thẩm quyền duyệt
    execs = [("x1", 1150, ["Chặn nguồn tấn", "công, vá ảo"], "Biên"), ("x2", 1335, ["Khóa tài khoản,", "hủy phiên"], "Ứng dụng"),
             ("x3", XB, ["Khóa tài khoản AD,", "cô lập máy"], "Định danh, endpoint")]
    for n, x, ln, who in execs:
        box(n, x, y_vi, ln, "hot", who=who)
    box("s1", C[1], y_sys, ["Ghi log, phân", "tích bằng luật", "và tác tử AI"])
    diamond("d1", C[2], y_sys, ["Kết luận", "là gì?"])
    box("s2", C[2], y_sys2, ["Bỏ qua, lưu vết"], "plain")
    box("s3", C[3], y_sys, ["Gom thành sự cố,", "chấm điểm rủi ro,", "đề xuất xử lý"])
    box("s5", C[7] - 30, y_sys, ["Ghi nhật ký, báo", "cáo; bật phòng", "ngừa cho lần sau"])

    # ------------------------------------------------------------ Đội giám sát
    box("a1", C[3], y_t1, ["Nhận thông báo,", "xem bằng chứng,", "truy vết"], "plain")
    diamond("da", C[4], y_t1, ["Báo", "nhầm?"])
    box("a2", C[4], y_t12, ["Đóng, ghi lý do"], "plain")
    diamond("db", C[5], y_t1, ["Việc nhẹ,", "rủi ro thấp?"], w=176)
    box("a3", C[6] + 6, y_t1, ["Duyệt việc nhẹ,", "hoàn tác được"], "end")

    # ------------------------------------------------------------ Đội điều tra
    box("b1", C[5], y_t2, ["Điều tra sâu,", "xác minh phạm vi", "ảnh hưởng"], "plain")
    diamond("dc", C[6] + 6, y_t2, ["Tác động", "hạ tầng?"], w=166)
    box("b2", C[7] + 10, y_t2, ["Duyệt việc ảnh", "hưởng tới", "người dùng"], "end")

    # ------------------------------------------------------------ Quản lý ATTT
    box("t1", C[6] + 6, y_t3, ["Xem bằng chứng,", "ghi chú của", "đội điều tra"], "plain")
    diamond("dt", C[7] + 10, y_t3, ["Duyệt", "đề xuất?"])
    box("t3", C[7] + 10, y_t32, ["Từ chối, ghi lý do"], "plain")

    link("s1", "r", "d1", "l")
    link("d1", "b", "s2", "t", "bình thường", lx=52, ly=9)
    link("d1", "r", "s3", "l", "đáng ngờ", lx=-16, ly=-28)
    link("s3", "b", "a1", "t", "báo khi rủi ro cao", lx=76, ly=30)
    link("a1", "r", "da", "l")
    link("da", "b", "a2", "t", "có", lx=18, ly=9)
    link("da", "r", "db", "l", "không", lx=-10, ly=-28)
    link("db", "r", "a3", "l", "có", lx=-6, ly=-28)
    link("db", "b", "b1", "t", "không: chuyển đội điều tra", lx=108, ly=22)
    link("b1", "r", "dc", "l")
    link("dc", "r", "b2", "l", "không", lx=-12, ly=-28)
    link("dc", "b", "t1", "t", "có: chuyển quản lý", lx=80, ly=16)
    link("t1", "r", "dt", "l")
    link("dt", "b", "t3", "t", "không", lx=34, ly=9)

    # trục "đã duyệt": ba tier cùng dẫn tới thực thi
    bus("a3", XB, y_t1)
    bus("b2", XB, y_t2)
    bus("dt", XB, y_t3, "có")
    out.append(f'<path d="M{XB:.1f},{y_t3:.1f} L{XB:.1f},{y_col:.1f} L{nodes["x1"][0]:.1f},{y_col:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2"/>')
    for n in ("x1", "x2", "x3"):
        bx, by = edge(n, "b")
        out.append(f'<path d="M{bx:.1f},{y_col:.1f} L{bx:.1f},{by + 3:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2" marker-end="url(#ah)"/>')
    text(XB - 12, y_sys2 + 4, ["đã duyệt"], size=13, fill=HOT, weight=800, anchor="end")
    sx, sy = edge("s5", "t")
    out.append(f'<path d="M{sx:.1f},{y_col:.1f} L{sx:.1f},{sy - 3:.1f}" fill="none" stroke="{HOT}" stroke-width="2.2" marker-end="url(#ah)"/>')

    # ------------------------------------------------------------ ghi chú
    note(C[4] - 82, y_sys - 26, C[6] - 4 - (C[4] - 82), 52,
         ["“Cần xác minh”: giữ cảnh báo, không đề xuất hành động."])
    note(LW + 18, y_t1 - 26, C[2] + 84 - (LW + 18), 52, ["Được báo đầu tiên."])
    note(LW + 18, y_t2 - 26, C[4] + 60 - (LW + 18), 52,
         ["Nhận ca nặng và sự cố rủi ro cao; đóng được báo nhầm."])
    note(LW + 18, y_t3 - 26, C[5] + 70 - (LW + 18), 52,
         ["Chỉ nhận việc tác động hạ tầng và quyết định quản lý: rule mới, chỉnh ngưỡng."])

    return (f'<svg class="flowsvg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" font-family="Be Vietnam Pro, Segoe UI, sans-serif">'
            f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{HOT}"/></marker>'
            f'<clipPath id="rc"><rect width="{W}" height="{P1}" rx="18"/><rect y="{P2}" width="{W}" height="{H - P2}" rx="18"/></clipPath></defs>'
            f'<g clip-path="url(#rc)">' + "".join(out) + "</g>"
            f'<rect x="1" y="1" width="{W - 2}" height="{P1 - 2}" rx="18" fill="none" stroke="{LINE}" stroke-width="2"/>'
            f'<rect x="1" y="{P2 + 1}" width="{W - 2}" height="{H - P2 - 2}" rx="18" fill="none" stroke="{LINE}" stroke-width="2"/></svg>')


def main() -> None:
    svg = build()
    s = SLIDES.read_text(encoding="utf-8")
    new, n = re.subn(r'<svg class="flowsvg".*?</svg>', lambda _: svg, s, count=1, flags=re.S)
    if n != 1:
        raise SystemExit("Không tìm thấy sơ đồ (svg.flowsvg) trong slides.html")
    SLIDES.write_text(new, encoding="utf-8", newline="")
    print(f"Đã vẽ sơ đồ luồng sử dụng: {W}x{H}, {len(nodes)} nút")


if __name__ == "__main__":
    main()
