"""Báo cáo sự cố dạng Markdown (US-9.1)."""
from __future__ import annotations


def incident_markdown(d: dict, audits: list[dict]) -> str:
    L = [f"# Báo cáo sự cố #{d['id']}: {d['title']}", "",
         f"- Trạng thái: {d['status']} · Điểm rủi ro: **{d['risk']}/100**",
         f"- Thời gian: {d.get('first_seen')} → {d.get('last_seen')}",
         f"- Kỹ thuật ATT&CK: {', '.join(d.get('techniques') or []) or 'n/a'}",
         f"- Chuỗi tấn công: {d.get('attack_chain') or 'n/a'}", "",
         "## Tóm tắt", d.get("summary") or "", "",
         "## Tác động nghiệp vụ (tính từ log bằng chứng)",
         f"- Tiền đã chuyển ra khỏi ví: {d.get('impact', {}).get('money_out', 0):,} đ qua {d.get('impact', {}).get('transfers', 0)} giao dịch".replace(",", "."),
         f"- Tài khoản bị nhắm tới: {d.get('impact', {}).get('accounts_targeted', 0)}",
         f"- Đơn hàng merchant bị gửi IPN giả: {d.get('impact', {}).get('ipn_orders_targeted', 0)} (giá trị {d.get('impact', {}).get('goods_value_at_risk', 0):,} đ)".replace(",", "."),
         f"- Lượt xem chi tiết giao dịch: {d.get('impact', {}).get('order_views_allowed', 0)} được phép, {d.get('impact', {}).get('order_views_denied', 0)} bị chặn", "",
         "## Đối tượng bị ảnh hưởng",
         f"- IP: {', '.join(d['entities'].get('ips', [])) or '-'}",
         f"- Tài khoản: {', '.join(d['entities'].get('users', [])) or '-'}",
         f"- Merchant: {', '.join(d['entities'].get('merchants', [])) or '-'}", "",
         "## Dòng thời gian"]
    for t in d.get("timeline", []):
        L.append(f"- `{t['ts']}` {t['text']}")
    L += ["", "## Phát hiện và bằng chứng"]
    for f in d.get("findings", []):
        L.append(f"### {f['title']}")
        L.append(f"- Mức độ: {f['severity']} · Kỹ thuật: {f['technique']} {f.get('technique_name') or ''} · Rule: {f['rule_id']}")
        L.append(f"- Giải thích (AI): {f['explanation']}")
        L.append(f"- Dòng log bằng chứng (id): {', '.join(map(str, f['evidence_ids'][:30]))}{' …' if f['evidence_count'] > 30 else ''}")
    L += ["", "## Hành động đề xuất và quyết định"]
    for p in d.get("proposals", []):
        L.append(f"- {p['action_vi']} `{p['target']}`: **{p['status']}**"
                 + (f" bởi {p['decided_by']} lúc {p['decided_at']}" if p.get("decided_at") else "")
                 + (f" (lý do từ chối: {p['reject_reason']})" if p.get("reject_reason") else ""))
        L.append(f"  - Lý do của agent: {p['reason']}")
    if d.get("vulns"):
        L += ["", "## Lỗ hổng đang tồn tại trên tài sản thanh toán (chưa có bằng chứng bị khai thác trong sự cố này)"]
        for v in d["vulns"]:
            L.append(f"- {v['id']} (CVSS {v['cvss']}{', CISA KEV' if v['kev'] else ''}): {v['summary_vi'] or v['title']}")
    L += ["", "## Nhật ký kiểm toán"]
    for a in audits:
        L.append(f"- `{a['ts']}` {a['actor']}: {a['action']}: {a['detail']}")
    L += ["", "_Báo cáo sinh tự động bởi Hệ thống đa tác tử SecOps. Dữ liệu mô phỏng, không phải dữ liệu thật của MoMo._"]
    return "\n".join(L)


STATUS_VI = {"open": "Đang mở", "contained": "Đã khống chế", "closed": "Đã đóng", "false_positive": "Báo nhầm"}
PROP_VI = {"pending": "chờ duyệt", "approved": "đã duyệt", "executed": "đã thực hiện", "rejected": "từ chối", "failed": "lỗi khi thực hiện"}
CSS = """body{font-family:'Segoe UI',Arial,sans-serif;color:#222;max-width:860px;margin:32px auto;padding:0 24px;line-height:1.55;font-size:14px}
h1{font-size:22px;color:#a50064;border-bottom:2px solid #a50064;padding-bottom:8px}h2{font-size:16px;margin-top:26px;color:#a50064}h3{font-size:14px;margin:14px 0 4px}
code{background:#f4f4f6;padding:1px 5px;border-radius:4px;font-size:12.5px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px 9px;text-align:left;font-size:13px}
th{background:#fbe6f0}.bar{margin:0 0 18px}.bar button{padding:8px 16px;border:0;border-radius:6px;background:#a50064;color:#fff;font-weight:600;cursor:pointer}
@media print{.bar{display:none}body{margin:0}}"""


def _md_to_html(md: str, title: str) -> str:
    """Chuyển báo cáo Markdown do hệ thống sinh sang HTML để in. Mọi nội dung đều được escape, vì log có thể chứa payload."""
    import html
    import re

    def inline(t: str) -> str:
        t = html.escape(t)
        t = re.sub(r"`([^`]*)`", r"<code>\1</code>", t)
        return re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", t)

    out: list[str] = []
    rows: list[str] = []
    in_ul = False

    def close():
        nonlocal in_ul, rows
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if rows:
            out.append("<table>" + "".join(rows) + "</table>")
            rows = []

    for line in md.split("\n"):
        if line.startswith("|"):
            if in_ul:
                close()
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            tag = "td" if rows else "th"
            rows.append("<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if rows:
            close()
        m = re.match(r"(#{1,3}) (.*)", line)
        if m:
            close()
            out.append(f"<h{len(m.group(1))}>{inline(m.group(2))}</h{len(m.group(1))}>")
        elif line.lstrip().startswith("- "):
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            out.append(f"<li>{inline(line.lstrip()[2:])}</li>")
        elif line.strip():
            close()
            out.append(f"<p>{inline(line.strip('_'))}</p>")
    close()
    return (f"<!doctype html><html lang='vi'><head><meta charset='utf-8'><title>{html.escape(title)}</title><style>{CSS}</style></head><body>"
            "<div class='bar'><button onclick='window.print()'>In hoặc lưu PDF</button></div>" + "".join(out) + "</body></html>")


def incident_html(d: dict, audits: list[dict]) -> str:
    return _md_to_html(incident_markdown(d, audits), f"Báo cáo sự cố #{d['id']}")


def summary_markdown(incidents: list[dict], proposals: list[dict], days: int, generated_at: str, by: str) -> str:
    """Báo cáo tổng hợp các sự cố trong N ngày gần nhất: số lượng theo trạng thái, theo kiểu tấn công, danh sách và hành động đã quyết định."""
    from collections import Counter

    by_status = Counter(i["status"] for i in incidents)
    by_type = Counter((i.get("attack_chain") or i["title"]).split(" → ")[0] for i in incidents)
    n = Counter(p["status"] for p in proposals)
    L = [f"# Báo cáo tổng hợp sự cố {days} ngày gần nhất", "",
         f"- Lập lúc: {generated_at} · Người xuất: {by}",
         f"- Tổng số sự cố: **{len(incidents)}** · Rủi ro cao (từ 60 điểm): **{sum(1 for i in incidents if i['risk'] >= 60)}**",
         f"- Hành động đã duyệt: **{n['approved'] + n['executed']}** · Từ chối: {n['rejected']} · Còn chờ: {n['pending']}",
         "", "## Theo trạng thái", "", "| Trạng thái | Số sự cố |", "|---|---|"]
    L += [f"| {STATUS_VI.get(k, k)} | {v} |" for k, v in by_status.most_common()]
    L += ["", "## Theo kiểu tấn công", "", "| Kiểu tấn công | Số sự cố |", "|---|---|"]
    L += [f"| {str(k).replace('|', '/')} | {v} |" for k, v in by_type.most_common()]
    L += ["", "## Danh sách sự cố", "", "| Mã | Điểm rủi ro | Sự cố | Trạng thái | Kỹ thuật | Lần cuối ghi nhận |", "|---|---|---|---|---|---|"]
    for i in sorted(incidents, key=lambda x: -x["risk"]):
        title = str(i["title"]).replace("|", "/")
        L.append(f"| {i['id']} | {i['risk']} | {title} | {STATUS_VI.get(i['status'], i['status'])} | {', '.join(i.get('techniques') or []) or '-'} | {i.get('last_seen') or '-'} |")
    L += ["", "## Hành động đã quyết định"]
    done = [p for p in proposals if p.get("decided_at")]
    L += [f"- Sự cố {p['incident_id']}: {p['action_vi']} `{p['target']}`: **{PROP_VI.get(p['status'], p['status'])}** bởi {p['decided_by']} lúc {p['decided_at']}"
          for p in done] or ["- Chưa có."]
    L += ["", "_Báo cáo sinh tự động bởi Hệ thống đa tác tử SecOps. Dữ liệu mô phỏng, không phải dữ liệu thật của MoMo._"]
    return "\n".join(L)


def summary_html(*a) -> str:
    return _md_to_html(summary_markdown(*a), "Báo cáo tổng hợp sự cố")
