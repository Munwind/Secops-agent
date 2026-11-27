"""Vẽ sơ đồ "Luồng sử dụng" (trang 3 của slide) thành SVG rồi chèn vào submission/slides.html.

Sơ đồ gồm hai luồng:
  - Luồng lỗ hổng (mỗi giờ): một dải ngang, mỗi bước ghi rõ ai làm.
  - Luồng sự cố (liên tục): bốn làn theo vai. Đề xuất đi qua chuyên viên giám sát trước, rồi mới tới trưởng nhóm ATTT.

Chạy: python submission/flow_diagram.py     (sau đó chạy submission/build.py để dựng lại PDF)
"""
from __future__ import annotations

import re
from pathlib import Path

SLIDES = Path(__file__).with_name("slides.html")

MG, HOT, LINE, INK, MUT = "#a50064", "#d82d8b", "#f3bcd6", "#3a0a26", "#7a4a63"
FS = 15                                    # cỡ chữ trong ô
W, LW = 1660, 130                          # bề ngang sơ đồ, bề ngang cột nhãn làn
C = [0] + [LW + 105 + 190 * k for k in range(8)]   # C[1..8]: tâm của 8 cột

STRIP_H = 194                              # dải luồng lỗ hổng
BAND_H = 26                                # dải tiêu đề của luồng sự cố
OFF = STRIP_H + BAND_H
LANES = [                                  # (nhãn, chiều cao)
    (["Ví điện tử"], 96),
    (["Hệ thống", "SecOps"], 160),
    (["Chuyên viên", "giám sát"], 160),
    (["Trưởng nhóm", "ATTT"], 160),
]
H = OFF + sum(h for _, h in LANES)

out: list[str] = []
nodes: dict[str, tuple[float, float, float, float]] = {}


def text(x, y, lines, size=FS, fill=INK, weight=700, anchor="middle", spacing=0.0):
    y0 = y - (len(lines) - 1) * size * 0.62
    ts = "".join(f'<tspan x="{x:.1f}" y="{y0 + i * size * 1.24:.1f}">{t}</tspan>' for i, t in enumerate(lines))
    ls = f' letter-spacing="{spacing}"' if spacing else ""
    out.append(f'<text text-anchor="{anchor}" dominant-baseline="middle" font-size="{size}" font-weight="{weight}" fill="{fill}"{ls}>{ts}</text>')


def box(name, x, y, lines, kind="sys", who=""):
    """Ô chữ nhật. kind: sys (hệ thống), plain (người hoặc bên ngoài), hot (hành động lên ví), end (kết thúc). who: nhãn vai ghi phía trên ô."""
    w = max(150, max(len(t) for t in lines) * FS * 0.6 + 30)
    h = 30 + len(lines) * FS * 1.24
    fill, stroke, tc = {"sys": ("#fff4f9", HOT, MG), "plain": ("#ffffff", LINE, INK), "hot": (MG, MG, "#ffffff"), "end": ("#ffffff", MG, MG)}[kind]
    out.append(f'<rect x="{x - w / 2:.1f}" y="{y - h / 2:.1f}" width="{w:.1f}" height="{h:.1f}" rx="13" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
    text(x, y, lines, fill=tc)
    if who:
        text(x - w / 2 + 4, y - h / 2 - 9, [who.upper()], size=11, fill=HOT, weight=800, anchor="start", spacing=0.6)
    nodes[name] = (x, y, w, h)


def diamond(name, x, y, lines, w=156, h=80):
    out.append(f'<polygon points="{x},{y - h / 2} {x + w / 2},{y} {x},{y + h / 2} {x - w / 2},{y}" fill="{MG}"/>')
    text(x, y, lines, size=13.5, fill="#fff", weight=800)
    nodes[name] = (x, y, w, h)


def edge(name, side):
    x, y, w, h = nodes[name]
    return {"r": (x + w / 2, y), "l": (x - w / 2, y), "t": (x, y - h / 2), "b": (x, y + h / 2)}[side]


def link(a, sa, b, sb, label="", lx=0.0, ly=0.0, via=None, dash=False):
    """Mũi tên từ cạnh sa của nút a tới cạnh sb của nút b. Nhãn đặt tại điểm xuất phát cộng (lx, ly)."""
    p0, p1 = edge(a, sa), edge(b, sb)
    pad = {"r": (3, 0), "l": (-3, 0), "t": (0, -3), "b": (0, 3)}[sb]
    p1 = (p1[0] + pad[0], p1[1] + pad[1])
    d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in [p0] + (via or []) + [p1])
    da = ' stroke-dasharray="6 5"' if dash else ""
    out.append(f'<path d="{d}" fill="none" stroke="{HOT}" stroke-width="2.2" marker-end="url(#ah)"{da}/>')
    if label:
        out.append(f'<text x="{p0[0] + lx:.1f}" y="{p0[1] + ly:.1f}" font-size="13" font-weight="800" fill="{HOT}" text-anchor="middle" dominant-baseline="middle" '
                   f'paint-order="stroke" stroke="#fff8fb" stroke-width="6">{label}</text>')


def note(x, y, w, h, lines):
    out.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="12" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 6"/>')
    text(x + 16, y + h / 2, lines, size=14, fill=MUT, weight=500, anchor="start")


def build() -> str:
    out.clear()
    nodes.clear()

    # ------------------------------------------------------------ nền: dải lỗ hổng, dải tiêu đề, bốn làn
    out.append(f'<rect x="0" y="0" width="{W}" height="{STRIP_H}" fill="#fff8fb"/><rect x="0" y="0" width="{LW}" height="{STRIP_H}" fill="{HOT}"/>')
    text(LW / 2, STRIP_H / 2, ["Luồng", "lỗ hổng", "(mỗi giờ)"], size=15.5, fill="#fff", weight=800)
    out.append(f'<rect x="0" y="{STRIP_H}" width="{W}" height="{BAND_H}" fill="#f9d3e4"/>')
    text(16, STRIP_H + BAND_H / 2 + 1, ["LUỒNG SỰ CỐ (LIÊN TỤC) · ĐỀ XUẤT ĐI QUA CHUYÊN VIÊN GIÁM SÁT TRƯỚC, RỒI MỚI TỚI TRƯỞNG NHÓM ATTT"],
         size=12.5, fill=MG, weight=800, anchor="start", spacing=0.5)
    top, tops = OFF, []
    for i, (name, h) in enumerate(LANES):
        out.append(f'<rect x="0" y="{top}" width="{W}" height="{h}" fill="{"#fff8fb" if i % 2 == 0 else "#fdf0f6"}"/>')
        out.append(f'<rect x="0" y="{top}" width="{LW}" height="{h}" fill="{MG}"/>')
        text(LW / 2, top + h / 2, name, size=15.5, fill="#fff", weight=800)
        if i:
            out.append(f'<line x1="0" y1="{top}" x2="{W}" y2="{top}" stroke="{LINE}" stroke-width="2"/>')
        tops.append(top)
        top += h
    y_vi = tops[0] + 48
    y_sys, y_sys2 = tops[1] + 46, tops[1] + 128      # hàng chính và hàng phụ (nhánh "không") của mỗi làn
    y_cv, y_cv2 = tops[2] + 46, tops[2] + 128
    y_tn, y_tn2 = tops[3] + 46, tops[3] + 128

    # ------------------------------------------------------------ luồng lỗ hổng
    r1, r2 = 60, 152
    box("g1", C[1], r1, ["Đồng bộ KEV và", "OSV mỗi giờ"], who="Hệ thống")
    box("g2", C[2], r1, ["Đối chiếu thư", "viện đang dùng"], who="Hệ thống")
    box("g3", C[3], r1, ["Xếp thứ tự ưu", "tiên, đặt hạn vá"], who="Hệ thống")
    box("g4", C[4], r1, ["Vá theo thứ tự", "ưu tiên"], "plain", who="Đội vận hành")
    diamond("g5", C[5], r1, ["Vá xong", "trong hạn?"], h=84)
    box("g6", C[6], r1, ["Xác nhận", "đã vá"], "end", who="Trưởng nhóm ATTT")
    box("g7", C[8], r1, ["Đóng lỗ hổng,", "ghi nhật ký"], who="Hệ thống")
    box("gb", 1312, r2, ["Quá hạn: hiện ở màn Chờ duyệt. Tạm chấp nhận rủi ro,", "có lý do và thời hạn; hết hạn thì mở lại để vá."], "end", who="Trưởng nhóm ATTT")
    link("g1", "r", "g2", "l")
    link("g2", "r", "g3", "l")
    link("g3", "r", "g4", "l")
    link("g4", "r", "g5", "l")
    link("g5", "r", "g6", "l", "có", lx=14, ly=-14)
    link("g5", "b", "gb", "l", "không", lx=34, ly=14, via=[(C[5], r2)])
    link("g6", "r", "g7", "l")

    # ------------------------------------------------------------ luồng sự cố
    box("v1", C[1], y_vi, ["Khách hàng và kẻ tấn", "công gửi request"], "plain")
    box("s1", C[1], y_sys, ["Ghi log, phân", "tích bằng luật", "và tác tử AI"])
    diamond("d1", C[2], y_sys, ["Kết luận", "là gì?"])
    box("s2", C[2], y_sys2, ["Bỏ qua, lưu vết"], "plain")
    box("s3", C[3], y_sys, ["Gom thành sự cố,", "chấm điểm rủi ro"])

    box("a1", C[3], y_cv, ["Nhận thông báo,", "xem bằng chứng,", "truy vết"], "plain")
    diamond("da", C[4], y_cv, ["Đáng", "xử lý?"])
    box("a2", C[4], y_cv2, ["Loại, ghi lý do"], "plain")
    box("a3", C[5], y_cv, ["Xác nhận, chuyển", "trưởng nhóm"], "end")

    box("t1", C[5], y_tn, ["Nhận thông báo", "có đề xuất đã", "được xác minh"], "plain")
    box("t2", C[6], y_tn, ["Xem bằng chứng,", "ghi chú của", "chuyên viên"], "plain")
    diamond("dt", C[7], y_tn, ["Duyệt", "đề xuất?"])
    box("t3", C[7], y_tn2, ["Từ chối, ghi lý do"], "plain")

    box("v2", C[7], y_vi, ["Ví thực hiện: khóa,", "chặn IP, báo khách"], "hot")
    box("s5", C[8], y_sys, ["Ghi nhật ký, bật", "phòng ngừa cho", "lần sau"])
    box("t4", C[8], y_tn, ["Xuất báo cáo", "sự cố (in, PDF)"], "end")

    link("v1", "b", "s1", "t")
    link("s1", "r", "d1", "l")
    link("d1", "b", "s2", "t", "bình thường", lx=52, ly=9)
    link("d1", "r", "s3", "l", "đáng ngờ", lx=-16, ly=-28)
    link("s3", "b", "a1", "t", "báo khi rủi ro từ 60", lx=82, ly=48)
    link("a1", "r", "da", "l")
    link("da", "b", "a2", "t", "không", lx=34, ly=9)
    link("da", "r", "a3", "l", "có", lx=12, ly=-14)
    link("a3", "b", "t1", "t", "chuyển lên", lx=48, ly=42)
    link("t1", "r", "t2", "l")
    link("t2", "r", "dt", "l")
    link("dt", "b", "t3", "t", "không", lx=34, ly=9)
    link("dt", "t", "v2", "b", "có", lx=18, ly=-16)
    link("v2", "r", "s5", "t", via=[(C[8], y_vi)])
    link("s5", "b", "t4", "t")
    # lỗ hổng đang bị dò trên log làm tăng điểm rủi ro của sự cố
    link("g3", "b", "s3", "t", dash=True)
    text(C[3] + 12, y_vi, ["lỗ hổng đang bị dò thì", "cộng điểm rủi ro"], size=13, fill=HOT, weight=800, anchor="start")

    # ------------------------------------------------------------ ghi chú
    note(C[4] - 82, y_sys - 40, C[6] + 86 - (C[4] - 82), 80,
         ["Kết luận “cần xác minh”: hệ thống giữ cảnh báo nhưng không đề xuất", "hành động, chỉ nêu câu hỏi cần kiểm tra cho chuyên viên."])
    note(LW + 18, y_cv - 40, C[2] + 84 - (LW + 18), 80, ["Chuyên viên là người được báo đầu tiên", "và lọc trước khi chuyển lên."])
    note(LW + 18, y_tn - 40, C[4] + 84 - (LW + 18), 80,
         ["Trưởng nhóm chỉ được báo và chỉ thấy đề xuất chuyên viên đã xác nhận.", "Màn Chờ duyệt còn gom luật mới, đề nghị chỉnh ngưỡng, lỗ hổng quá hạn."])

    return (f'<svg class="flowsvg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" font-family="Be Vietnam Pro, Segoe UI, sans-serif">'
            f'<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{HOT}"/></marker>'
            f'<clipPath id="rc"><rect width="{W}" height="{H}" rx="20"/></clipPath></defs><g clip-path="url(#rc)">' + "".join(out) + "</g>"
            f'<rect x="1" y="1" width="{W - 2}" height="{H - 2}" rx="20" fill="none" stroke="{LINE}" stroke-width="2"/></svg>')


def main() -> None:
    svg = build()
    s = SLIDES.read_text(encoding="utf-8")
    new, n = re.subn(r'<svg class="flowsvg".*?</svg>', lambda _: svg, s, count=1, flags=re.S)
    if n != 1:
        raise SystemExit("Không tìm thấy sơ đồ (svg.flowsvg) trong slides.html")
    SLIDES.write_text(new, encoding="utf-8")
    print(f"Đã vẽ lại sơ đồ luồng: {W}x{H}, {len(nodes)} nút")


if __name__ == "__main__":
    main()
