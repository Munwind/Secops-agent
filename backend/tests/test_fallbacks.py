"""Đường dự phòng không cần mô hình cho soạn rule, nhận diện trường log lạ và trích advisory.

Mô hình vẫn là đường chính; dự phòng chỉ chạy khi mô hình trả None (tắt, mạch ngắt, sai schema)."""
import pytest

from app.agents import rule_author, threat_intel
from app.llm.client import llm
from app.parsers import logs
from conftest import trial


@pytest.fixture
def no_llm(monkeypatch):
    monkeypatch.setattr(llm, "complete_json", lambda *a, **k: None)


LOG4J = ("Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2) JNDI features do not protect against "
         "attacker controlled LDAP endpoints. Fixed in 2.16.0. CVE-2021-44228. CVSS 10.0 (critical). "
         "Package org.apache.logging.log4j:log4j-core (Maven).")


def test_advisory_rule_based_without_llm(no_llm):
    r = threat_intel.extract_advisory(LOG4J)
    assert r.package == "org.apache.logging.log4j:log4j-core" and r.ecosystem == "Maven"
    assert r.affected_ranges and r.affected_ranges[0].introduced == "2.0-beta9" and r.affected_ranges[0].last_affected == "2.15.0"
    assert r.fixed_versions == ["2.16.0"]
    assert r.summary_vi.startswith(threat_intel.RULE_MARK)


def test_advisory_does_not_guess_versions(no_llm):
    r = threat_intel.extract_advisory("A vulnerability was reported in some product. Details will follow.")
    assert r.affected_ranges == [] and r.fixed_versions == [] and r.package == ""


def test_advisory_llm_path_still_primary(monkeypatch):
    from app.schemas import AdvisoryExtraction

    monkeypatch.setattr(llm, "complete_json", lambda *a, **k: AdvisoryExtraction(product="Log4j2", summary_vi="từ mô hình"))
    r = threat_intel.extract_advisory(LOG4J)
    assert r.summary_vi == "từ mô hình"


KV = [f'time=2026-11-25T09:{i:02d}:00Z src={"203.0.113.%d" % (i % 3)} account=user{i:04d} action=login status={401 if i % 2 else 200} '
      f'path=/api/login ua="python-requests/2.31"' for i in range(20)]


def test_unknown_log_format_mapped_by_heuristics(no_llm):
    fmt, info = logs.detect_format(KV)
    mp = logs.propose_mapping(KV, fmt, info)
    rows = logs.apply_mapping(KV, mp)
    assert len(rows) == 20
    r = rows[1]
    assert r["ip"].startswith("203.0.113.") and r["user"] == "user0001" and int(r["status"]) == 401


def test_garbage_log_gives_clear_error_not_crash(no_llm):
    junk = ["lorem ipsum dolor sit amet", "consectetur adipiscing elit", "sed do eiusmod tempor"] * 5
    fmt, info = logs.detect_format(junk)
    with pytest.raises(logs.LogParseError):
        logs.propose_mapping(junk, fmt, info)


def test_rule_draft_template_without_llm(client, no_llm):
    _, h, _ = trial(client)
    r = client.post("/api/rules/drafts", headers=h, json={"technique": "T1110"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert rule_author.TEMPLATE_MARK in (d.get("description", "") + d.get("title", "") + d.get("sigma", "") + str(d))
    # không có mẫu cho yêu cầu này: lỗi 422 rõ ràng, không phải 500
    r = client.post("/api/rules/drafts", headers=h, json={"technique": "T9999"})
    assert r.status_code == 422
