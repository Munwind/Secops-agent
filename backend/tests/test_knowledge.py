"""Kho tri thức cục bộ: dữ liệu hợp lệ, tìm kiếm BM25 trả đúng mục."""
import json

from app import knowledge
from app.agents.detect import TECH_NAMES


def test_entries_are_well_formed_and_unique():
    raw = json.loads(knowledge.DATA.read_text(encoding="utf-8"))
    ids = [r["id"] for r in raw]
    assert len(ids) == len(set(ids)) >= 30
    for r in raw:
        assert r["title"] and len(r["summary"]) >= 60 and r["tags"], r["id"]
        assert r["url"].startswith(("https://", "docs/")), r["id"]
        if r["id"].startswith("ATTACK-T"):
            assert r["url"].startswith("https://attack.mitre.org/techniques/"), r["id"]
        if r["id"].startswith("OWASP-API"):
            assert r["url"].startswith("https://owasp.org/API-Security/editions/2023/"), r["id"]


def test_every_technique_used_by_rules_has_an_entry():
    # mọi mã kỹ thuật mà rule/tác tử dùng đều tra được, mã con lùi về mã cha nếu chưa có mục riêng
    for t in TECH_NAMES:
        e = knowledge.for_technique(t)
        assert e is not None and e.id.startswith("ATTACK-" + t.split(".")[0]), t
    for t in ("T1110.004", "T1621", "T1499.003", "T1078", "T1190"):
        assert knowledge.for_technique(t).id == f"ATTACK-{t}"
    for pb in set(knowledge.PLAYBOOK_OF.values()) | set(knowledge.OWASP_OF.values()):
        assert knowledge.get(pb) is not None, pb


def test_brute_force_query_returns_attack_entry():
    top = knowledge.search("brute force đăng nhập sai nhiều lần", 3)
    assert top[0]["id"] == "ATTACK-T1110" and top[0]["url"] == "https://attack.mitre.org/techniques/T1110/"
    # không dấu vẫn khớp
    assert "ATTACK-T1110" in [x["id"] for x in knowledge.search("do mat khau dang nhap sai", 4)]
    assert knowledge.search("credential stuffing nhiều IP", 3)[0]["id"] in ("ATTACK-T1110.004", "OWASP-CS-CREDSTUFF")
    assert knowledge.search("T1110.004", 1)[0]["id"] == "ATTACK-T1110.004"


def test_other_topics_and_no_match():
    assert knowledge.search("lỗ hổng đã bị khai thác KEV", 1)[0]["id"] == "CISA-KEV"
    assert knowledge.search("phiên bị đánh cắp", 2)[0]["id"] in ("ATTACK-T1550.004", "PB-HIJACK")
    assert knowledge.search("IPN sai chữ ký", 1)[0]["id"] == "PB-IPN"
    assert knowledge.search("BOLA dò mã giao dịch", 3)[0]["id"] in ("OWASP-API1-2023", "PB-ENUM", "ATTACK-T1213")
    assert knowledge.search("zzqqxx", 3) == []
