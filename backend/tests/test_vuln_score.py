"""Điểm ưu tiên lỗ hổng: bảng cách tính, cộng điểm khi log thấy đang bị dò khai thác, EPSS, gợi ý chỉnh điểm của tác tử."""
from app import vuln_score as vs
from app.db import session_scope
from app.models import Finding
from test_vuln_lifecycle import _item, _setup


def _log4j(client, h):
    return _item(client, h, "CVE-2021-44228", "log4j")


def test_priority_breakdown_sums_to_score(client):
    ws, lead, inv, t1 = _setup(client)
    it = _log4j(client, lead)
    pr = it["priority"]
    labels = [p["label"] for p in pr["parts"]]
    assert labels[0].startswith("CVSS") and "Nằm trong CISA KEV" in labels
    assert pr["score"] == min(100, round(sum(p["points"] for p in pr["parts"]), 1)) == it["score"]


def test_exploit_seen_in_logs_raises_priority_and_marks_urgent(client):
    ws, lead, inv, t1 = _setup(client)
    it = _item(client, lead, "CVE-2022-22965")  # Spring4Shell: điểm còn dư chỗ dưới trần 100
    before = it["priority"]["score"]
    with session_scope() as db:
        f = db.get(Finding, it["id"])
        f.data = {**(f.data or {}), "exploit_seen": "2026-11-26T09:00:00Z"}
    it2 = _item(client, lead, "CVE-2022-22965")
    assert it2["priority"]["score"] == min(100, before + vs.EXPLOIT_SEEN_POINTS)
    assert any("đang bị dò khai thác" in p["label"] for p in it2["priority"]["parts"])
    assert it2["patch"]["exploit"]["urgent"] is True


def test_epss_adds_points_with_source_and_sync_parses_api(client, monkeypatch):
    ws, lead, inv, t1 = _setup(client)

    class R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": [{"cve": "CVE-2022-22965", "epss": "0.891870000", "percentile": "0.998560000", "date": "2026-11-25"}]}

    seen = {}

    def fake_get(url, params=None, **k):
        seen["url"], seen["cve"] = url, params["cve"]
        return R()

    monkeypatch.setattr(vs.httpx, "get", fake_get)
    with session_scope() as db:
        assert vs.sync_epss(db, ["CVE-2022-22965"]) == 1
    assert seen["url"] == vs.EPSS_API and seen["cve"] == "CVE-2022-22965"
    it = _item(client, lead, "CVE-2022-22965")
    ep = [p for p in it["priority"]["parts"] if p["label"].startswith("EPSS")]
    assert ep and ep[0]["points"] == 10 and "FIRST.org" in ep[0]["note"]
    assert it["priority"]["epss"]["percentile"] > 0.99


def test_epss_network_error_keeps_old_values(monkeypatch):
    def boom(*a, **k):
        raise OSError("mất mạng")

    monkeypatch.setattr(vs.httpx, "get", boom)
    with session_scope() as db:
        assert vs.sync_epss(db, ["CVE-2099-0001"]) == 0


def test_ai_suggestion_needs_tier2_and_changes_score_only_when_accepted(client):
    ws, lead, inv, t1 = _setup(client)
    it = _log4j(client, lead)
    fid, before = it["id"], it["priority"]["score"]
    assert client.post(f"/api/vulns/{fid}/score-suggest", headers=t1).status_code == 403
    r = client.post(f"/api/vulns/{fid}/score-suggest", headers=inv)
    assert r.status_code == 200
    ai = r.json()["ai_score"]
    assert ai["status"] in ("pending", "no_change") and -15 <= ai["adjust"] <= 15 and ai["reasons_vi"]
    assert r.json()["priority"]["score"] == before  # chưa ai duyệt thì điểm không đổi
    if ai["status"] == "pending":
        assert client.post(f"/api/vulns/{fid}/score-decision", headers=t1, json={"accept": True}).status_code == 403
        r2 = client.post(f"/api/vulns/{fid}/score-decision", headers=inv, json={"accept": True, "note": "đồng ý"})
        assert r2.status_code == 200
        assert r2.json()["priority"]["score"] == max(0, min(100, before + ai["adjust"]))
        assert any(p["label"].startswith("Tác tử gợi ý") for p in r2.json()["priority"]["parts"])
        # đã quyết rồi thì không quyết lại
        assert client.post(f"/api/vulns/{fid}/score-decision", headers=inv, json={"accept": False}).status_code == 409
    acts = [a["action"] for a in client.get("/api/audit", headers=lead).json()]
    assert "vuln_score_suggest" in acts


def test_rejected_suggestion_leaves_score(client):
    ws, lead, inv, t1 = _setup(client)
    # tài sản không ra Internet, không xử lý tiền: LLM giả gợi ý -5
    items = client.get("/api/vulns/board", headers=lead).json()["items"]
    target = next((x for x in items if not any(p["label"] in ("Tài sản ra Internet", "Thuộc luồng thanh toán")
                                                for p in x["priority"]["parts"])), None)
    if target is None:
        return
    fid, before = target["id"], target["priority"]["score"]
    ai = client.post(f"/api/vulns/{fid}/score-suggest", headers=inv).json()["ai_score"]
    assert ai["adjust"] == -5 and ai["status"] == "pending"
    r = client.post(f"/api/vulns/{fid}/score-decision", headers=lead, json={"accept": False, "note": "thư viện vẫn được gọi"})
    assert r.status_code == 200 and r.json()["priority"]["score"] == before and r.json()["ai_score"]["status"] == "rejected"
