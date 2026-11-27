"""Vẽ sơ đồ trang 3 của slide: bên trong hệ thống, từ dữ liệu đầu vào tới đầu ra, rồi chèn vào submission/slides.html.

Bốn cột trái sang phải: dữ liệu đầu vào → bốn tác tử phân tích → tác tử điều phối → đầu ra.
Hai luồng: luồng lỗ hổng (hàng trên) và luồng sự cố (hàng dưới). Phần con người (ai duyệt, vá ra sao, thực thi ở đâu)
nằm ở trang 4 (user_flow.py), không vẽ lại ở đây. Dùng chung các hàm vẽ với arch_flow.py.

Chạy: python submission/proc_flow.py     (sau đó chạy submission/build.py để dựng lại PDF)
"""
from __future__ import annotations

import re

from arch_flow import HOT, INK, LINE, MG, MUT, SLIDES, SOFT, badge, card, out, path, text

W, H = 1660, 786
DARK = "#8c0055"
TS, FS = 16.0, 13.0          # cỡ chữ tiêu đề thẻ và chữ thường


def head(x, w, n, title):
    out.append(f'<rect x="{x}" y="10" width="{w}" height="32" rx="16" fill="{INK}"/>')
    badge(x + 18, 26, n, r=11)
    text(x + 38, 26.5, [title], size=14.5, fill="#ffffff", weight=800, anchor="start")


def arrow(x0, x1, y):
    path([(x0 + 2, y), (x1 - 3, y)])


def step(x, y, w, h, tag, title, lines, result, size=FS):
    out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{h}" rx="10" fill="#ffffff"/>')
    text(x + 12, y + 17, [tag], size=12, fill=HOT, weight=800, anchor="start", spacing=0.4)
    text(x + 12, y + 38, [title], size=TS, fill=MG, weight=800, anchor="start")
    text(x + 12, y + 61 + (len(lines) - 1) * size * 0.66, lines, size=size, fill=MUT, weight=500, anchor="start")
    out.append(f'<rect x="{x + 8:.1f}" y="{y + h - 32}" width="{w - 16:.1f}" height="24" rx="6" fill="{SOFT}"/>')
    text(x + w / 2, y + h - 19.5, [result], size=12.5, fill=MG, weight=800)


def build() -> str:
    out.clear()
    out.append(f'<rect x="0" y="0" width="{W}" height="{H}" fill="#ffffff"/>')
    AX, AW = 10, 290
    BX, BW = 330, 680
    CX, CW = 1040, 300
    DX, DW = 1370, 280
    for x, w, n, t in ((AX, AW, 1, "Dữ liệu đầu vào"), (BX, BW, 2, "Bốn tác tử phân tích"), (CX, CW, 3, "Tác tử điều phối"), (DX, DW, 4, "Đầu ra")):
        head(x, w, n, t)
    Y1, Y2 = 54, 258          # hàng luồng lỗ hổng
    Y3, Y4 = 282, 600         # hàng luồng sự cố
    Y5, Y6 = 612, 708         # rule coverage và vòng học lại

    # ---------------------------------------------------------------- 1 · dữ liệu đầu vào
    h2 = (Y2 - Y1 - 10) / 2
    h4 = (Y4 - Y3 - 3 * 7) / 4
    src = [("CISA KEV · OSV.dev · EPSS", ["lỗ hổng đã công bố, đang bị khai", "thác; đồng bộ mỗi giờ, EPSS 12 giờ"], Y1, h2),
           ("SBOM · file thư viện tải lên", ["thư viện, phiên bản của 6 tài sản", "mẫu; package.json, pom.xml…"], Y1 + h2 + 10, h2),
           ("IOC abuse.ch", ["IP, chứng chỉ máy chủ điều khiển", "mã độc; mỗi giờ, có bản dự phòng"], Y3, h4),
           ("Log của ví mẫu", ["mỗi request một sự kiện JSON:", "IP, tài khoản, thiết bị, phiên"], Y3 + (h4 + 7), h4),
           ("Log AD, endpoint mẫu", ["sự kiện 4624, 4768, 4769, 4662;", "tiến trình và thay đổi tệp"], Y3 + 2 * (h4 + 7), h4),
           ("Log tải lên, REST API", ["Nginx, Apache, CSV, JSON lines;", "POST /api/v1/logs với API key"], Y3 + 3 * (h4 + 7), h4)]
    for t, ln, y, h in src:
        card(AX, y, AW, h, t, ln, kind="out", tsize=15, size=FS)

    # ---------------------------------------------------------------- 2 · luồng lỗ hổng
    out.append(f'<rect x="{BX}" y="{Y1}" width="{BW}" height="{Y2 - Y1}" rx="14" fill="{MG}"/>')
    text(BX + 14, Y1 + 17, ["LUỒNG LỖ HỔNG"], size=13, fill="#ffffff", weight=800, anchor="start", spacing=0.6)
    sw2 = (BW - 24 - 26) / 2
    step(BX + 12, Y1 + 30, sw2, Y2 - Y1 - 40, "TÁC TỬ 1", "Threat Intel",
         ["LLM trích sản phẩm và dải phiên bản từ", "advisory; phiên bản không có trong văn", "bản gốc thì bị loại"], "lỗ hổng có cấu trúc")
    step(BX + 12 + sw2 + 26, Y1 + 30, sw2, Y2 - Y1 - 40, "TÁC TỬ 2", "Exposure",
         ["khớp phiên bản (SemVer) với SBOM;", "điểm ưu tiên 0–100: CVSS, KEV,", "phơi nhiễm, đang bị dò, EPSS"],
         "danh sách cần vá, có hạn")
    path([(BX + 12 + sw2 + 2, Y1 + 115), (BX + 12 + sw2 + 23, Y1 + 115)], white=True)

    # ---------------------------------------------------------------- 2 · luồng sự cố (Log Anomaly)
    out.append(f'<rect x="{BX}" y="{Y3}" width="{BW}" height="{Y4 - Y3}" rx="14" fill="{MG}"/>')
    text(BX + 14, Y3 + 17, ["LUỒNG SỰ CỐ"], size=13, fill="#ffffff", weight=800, anchor="start", spacing=0.6)
    text(BX + 130, Y3 + 17, ["tác tử 3 · Log Anomaly, chạy theo trình tự cố định (LangGraph)"], size=12.5, fill=SOFT, weight=600, anchor="start")
    sw3 = (BW - 24 - 2 * 22) / 3
    sy, sh = Y3 + 30, 190
    steps = [("DETECT", "15 rule", ["đếm theo cửa sổ thời gian", "trên IP, tài khoản, phiên,", "máy; khớp IOC"], "tín hiệu + mã ATT&amp;CK"),
             ("TRIAGE", "Playbook, rồi LLM", ["ca rõ ràng: code kết luận;", "ca còn lại: LLM phân loại,", "đầu ra kiểm bằng schema"], "kết luận kèm bằng chứng"),
             ("REVIEW", "Tác tử phản biện", ["LLM thứ hai tìm lý do bác", "kết luận; không thống", "nhất thì cần xác minh"], "ba trạng thái kết luận")]
    for i, (tg, t, ln, rs) in enumerate(steps):
        x = BX + 12 + i * (sw3 + 22)
        step(x, sy, sw3, sh, tg, t, ln, rs)
        if i:
            path([(x - 20, sy + sh / 2), (x - 3, sy + sh / 2)], white=True)
    ry = sy + sh + 10
    rh = Y4 - 10 - ry
    res = [("Xác nhận", "có đề xuất, có thông báo", True), ("Cần xác minh", "người trực xem, chưa đề xuất", False),
           ("Bình thường", "chỉ playbook được loại", False)]
    for i, (t, s, hot) in enumerate(res):
        x = BX + 12 + i * (sw3 + 22)
        out.append(f'<rect x="{x:.1f}" y="{ry}" width="{sw3:.1f}" height="{rh}" rx="9" fill="{"#ffffff" if hot else DARK}" stroke="{SOFT}" stroke-width="1.4"/>')
        text(x + sw3 / 2, ry + rh / 2 - 11, [t], size=15.5, fill=MG if hot else "#ffffff", weight=800)
        text(x + sw3 / 2, ry + rh / 2 + 11, [s], size=12.5, fill=MUT if hot else SOFT, weight=600)

    # CVE đang bị dò trên log làm tăng điểm ưu tiên của lỗ hổng đó
    lx = BX + 12 + sw3 / 2
    path([(lx, Y3), (lx, Y2 + 3)], dash=True)
    text(lx + 12, (Y2 + Y3) / 2, ["log cho thấy CVE đang bị dò khai thác: lỗ hổng đó được cộng 15 điểm ưu tiên"], size=12.5, fill=HOT, weight=800, anchor="start")

    # ---------------------------------------------------------------- tác tử 4 · Rule Coverage
    card(BX, Y5, BW, Y6 - Y5, "Tác tử 4 · Rule Coverage",
         ["đối chiếu kho rule Sigma với ATT&amp;CK, chỉ ra chỗ trống; soạn rule nháp, chạy thử trên log.",
          "Rule nháp được duyệt mới dùng"],
         kind="human", tsize=TS, size=FS)
    path([(BX + sw3 / 2 + 60, Y5), (BX + sw3 / 2 + 60, Y4 + 3)])

    # ---------------------------------------------------------------- 3 · điều phối
    out.append(f'<rect x="{CX}" y="{Y3}" width="{CW}" height="{Y4 - Y3}" rx="14" fill="{MG}"/>')
    text(CX + 14, Y3 + 17, ["CORRELATE"], size=13, fill="#ffffff", weight=800, anchor="start", spacing=0.6)
    text(CX + CW - 14, Y3 + 17, ["code tính, LLM tóm tắt"], size=12.5, fill=SOFT, weight=600, anchor="end")
    chips = [("Gom thành sự cố", ["phát hiện chung IP, tài khoản, máy", "trong 10 phút; chuỗi nhiều bước"]),
             ("Điểm rủi ro 0–100", ["công thức cho điểm nền, có bảng", "cách tính; LLM chỉnh −5 đến +10"]),
             ("Độ tin cậy 0–1", ["dưới 0,6 thì chuyển người xác minh"]),
             ("Đề xuất xử lý", ["chỉ trong danh sách hành động", "cho phép; rủi ro cao thì thông báo"])]
    hs = [74, 74, 54, 74]
    cy = Y3 + 30
    for (t, ln), h in zip(chips, hs):
        out.append(f'<rect x="{CX + 10}" y="{cy}" width="{CW - 20}" height="{h}" rx="9" fill="#ffffff"/>')
        text(CX + 22, cy + 18, [t], size=15, fill=MG, weight=800, anchor="start")
        text(CX + 22, cy + 39 + (len(ln) - 1) * FS * 0.66, ln, size=FS, fill=MUT, weight=500, anchor="start")
        cy += h + 4
    # ô ghi chú ở hàng trên của cột điều phối: cách hệ thống gọi LLM
    out.append(f'<rect x="{CX}" y="{Y1 + 56}" width="{CW}" height="{Y2 - Y1 - 56}" rx="12" fill="none" stroke="{LINE}" stroke-width="2" stroke-dasharray="7 6"/>')
    text(CX + 16, Y1 + 56 + (Y2 - Y1 - 56) / 2, ["LLM lỗi hoặc sai schema: thử lại 1 lần,", "rồi chạy bằng rule và playbook"], size=FS, fill=MUT, weight=500, anchor="start")

    # ---------------------------------------------------------------- 4 · đầu ra
    card(DX, Y1, DW, Y2 - Y1, "Danh sách cần vá", ["lỗ hổng trúng tài sản đang dùng,", "xếp theo điểm ưu tiên có bảng cách", "tính, kèm hạn vá và cách xử lý.",
                                                 "Người vá theo vòng đời (trang 4)"], kind="human", tsize=TS, size=FS)
    outs = [("Sự cố", ["điểm rủi ro, bằng chứng dẫn về", "dòng log, mã ATT&amp;CK, tóm tắt"], "out"),
            ("Đề xuất xử lý", ["chờ người đủ thẩm quyền duyệt;", "tác tử không tự thực thi (trang 4)"], "act"),
            ("Cảnh báo cần xác minh", ["kèm câu hỏi cho người trực,", "không có đề xuất xử lý"], "out"),
            ("Nhật ký và báo cáo", ["mọi bước của tác tử và người", "vào nhật ký chỉ ghi thêm"], "out")]
    for i, (t, ln, k) in enumerate(outs):
        card(DX, Y3 + i * (h4 + 7), DW, h4, t, ln, kind=k, tsize=15, size=FS)

    # ---------------------------------------------------------------- mũi tên giữa các cột
    arrow(AX + AW, BX, (Y1 + Y2) / 2)
    arrow(AX + AW, BX, (Y3 + Y4) / 2)
    arrow(BX + BW, DX, Y1 + 28)
    arrow(BX + BW, CX, sy + sh / 2)
    arrow(CX + CW, DX, (Y3 + Y4) / 2)
    # vòng học lại: sau khi người xử lý, IOC và rule mới quay về bước phát hiện
    fy = (Y5 + Y6) / 2
    path([(DX + DW / 2, Y4), (DX + DW / 2, fy), (BX + BW + 3, fy)], dash=True)
    mid = (BX + BW + DX + DW / 2) / 2
    text(mid, fy - 14, ["IOC mới, biện pháp phòng ngừa, rule nháp quay về bước phát hiện"], size=12.5, fill=HOT, weight=800)

    # ---------------------------------------------------------------- chân: kỹ thuật
    out.append(f'<rect x="10" y="722" width="{W - 20}" height="54" rx="12" fill="#fff8fb" stroke="{LINE}" stroke-width="1.6" stroke-dasharray="7 5"/>')
    text(26, 749, ["FastAPI · PostgreSQL · Next.js · LangGraph · LLM: NVIDIA NIM (nemotron-3.5-lightning) · toàn bộ là dữ liệu giả lập, không dùng dữ liệu của MoMo hay của khách hàng"],
         size=12.5, fill=MUT, weight=600, anchor="start")

    return (f'<svg class="procsvg flowsvg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" font-family="Be Vietnam Pro, Segoe UI, sans-serif">'
            f'<defs><marker id="ph" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{HOT}"/></marker>'
            f'<marker id="pw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="#ffffff"/></marker>'
            f'<clipPath id="prc"><rect width="{W}" height="{H}" rx="20"/></clipPath></defs><g clip-path="url(#prc)">'
            + "".join(out).replace("url(#ah)", "url(#ph)").replace("url(#aw)", "url(#pw)") + "</g></svg>")


def main() -> None:
    svg = build()
    s = SLIDES.read_text(encoding="utf-8")
    if 'class="procsvg flowsvg"' in s:
        new, n = re.subn(r'<svg class="procsvg flowsvg".*?</svg>', lambda _: svg, s, count=1, flags=re.S)
    else:  # lần đầu: thay phần thân trang 3 bằng sơ đồ
        new, n = re.subn(r'(<!-- 3 · Luồng xử lý -->.*?</h2>\n).*?(\n</section>)',
                         lambda m: m.group(1) + '  <div style="margin-top:10px">' + svg + "</div>" + m.group(2), s, count=1, flags=re.S)
    if n != 1:
        raise SystemExit("Không tìm thấy trang 3 trong slides.html")
    SLIDES.write_text(new, encoding="utf-8", newline="")
    print(f"Đã vẽ sơ đồ luồng xử lý: {W}x{H}")


if __name__ == "__main__":
    main()
