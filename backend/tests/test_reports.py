"""Xuất báo cáo sự cố: bản in được (HTML) và báo cáo tổng hợp."""
from app.report import _md_to_html, summary_markdown
from app.target import simulator
from conftest import trial
from test_e2e import _wait_incident


def test_report_html_escapes_payloads():
    html = _md_to_html("# Sự cố <script>alert(1)</script>\n\n- IP `1.1.1.1` **<img src=x onerror=1>**\n\n| a | b |\n|---|---|\n| <b>x</b> | 2 |", "t<")
    assert "<script>alert" not in html and "<img" not in html and "&lt;script&gt;" in html
    assert "<code>1.1.1.1</code>" in html and "<table>" in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_summary_counts():
    incs = [{"id": 1, "title": "A", "status": "open", "risk": 90, "attack_chain": "Chiếm tài khoản → Dò OTP", "techniques": ["T1078"], "last_seen": "x"},
            {"id": 2, "title": "B | c", "status": "closed", "risk": 30, "attack_chain": "", "techniques": [], "last_seen": None}]
    props = [{"incident_id": 1, "action_vi": "Chặn IP", "target": "1.1.1.1", "status": "executed", "decided_by": "devops", "decided_at": "t"},
             {"incident_id": 1, "action_vi": "Khóa", "target": "u", "status": "pending", "decided_by": None, "decided_at": None}]
    md = summary_markdown(incs, props, 7, "now", "devops")
    assert "Tổng số sự cố: **2**" in md and "Rủi ro cao (từ 60 điểm): **1**" in md and "Hành động đã duyệt: **1**" in md
    assert "| Chiếm tài khoản | 1 |" in md and "B / c" in md and "đã thực hiện" in md


def test_report_endpoints(client):
    _, h, ws = trial(client)
    simulator.run_scenario(ws, "account_takeover")
    inc = _wait_incident(client, h, "account_takeover")
    r = client.get(f"/api/incidents/{inc['id']}/report.html", headers=h)
    assert r.status_code == 200 and "text/html" in r.headers["content-type"] and "Báo cáo sự cố" in r.text and "window.print()" in r.text
    r = client.get("/api/reports/incidents?days=7", headers=h)
    assert r.status_code == 200 and "Báo cáo tổng hợp sự cố 7 ngày" in r.text
    r = client.get("/api/reports/incidents?days=7&fmt=md", headers=h)
    assert r.status_code == 200 and r.text.startswith("# Báo cáo tổng hợp")
    assert client.get("/api/reports/incidents").status_code == 401
