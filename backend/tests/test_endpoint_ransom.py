"""Rule cho EDR mẫu: R-RANSOM (T1486, T1490), ca khó sao lưu / triển khai / dọn bản sao bóng, không tự loại."""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from app.agents import log_anomaly
from app.agents.detect import rule_ransom, run_rules
from app.agents.log_anomaly import combine, playbook_decision
from app.schemas import ReviewItem, TriageVerdict
from app.target import endpoint

T0 = datetime(2026, 11, 26, 3, 0, 0)
IMG = r"C:\Users\Public\svchost32.exe"


def _ids(rows: list[dict]) -> list[dict]:
    return [{**r, "id": i + 1} for i, r in enumerate(sorted(rows, key=lambda r: r["ts"]))]


def _noise(minutes: int = 15, seed: int = 5) -> list[dict]:
    rnd = random.Random(seed)
    return [r for k in range(minutes * 6) for r in endpoint.background(rnd, T0 + timedelta(seconds=10 * k))]


def _encrypt(host: str = "SRV-FILE01", n: int = 200, t=None) -> list[dict]:
    t = t or T0 + timedelta(minutes=5)
    rnd = random.Random(9)
    rows = [endpoint.process(t, host, "adm.quantri", r"C:\Windows\System32\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet")]
    paths = endpoint.doc_paths(rnd, host, n)
    rows += [endpoint.file_op(t + timedelta(milliseconds=20 * i), host, "adm.quantri", "rename", p, IMG, p + ".vmlock") for i, p in enumerate(paths)]
    dirs = sorted({p.rsplit("\\", 1)[0] for p in paths})[:5]
    rows += [endpoint.file_op(t + timedelta(seconds=5), host, "adm.quantri", "create", d + r"\DOC-KY-KHOI-PHUC.txt", IMG) for d in dirs]
    return rows


def test_background_endpoint_noise_raises_no_signal():
    assert run_rules(_ids(_noise(60))) == []


def test_mass_rename_with_shadow_delete_is_ransomware():
    sigs = [s for s in run_rules(_ids(_noise() + _encrypt())) if s.rule == "R-RANSOM"]
    assert len(sigs) == 1
    f = sigs[0].features
    assert f["renames"] >= 100 and f["appended_ext_ratio"] == 1.0 and f["top_new_ext"] == "vmlock" and f["unknown_ext"]
    assert f["shadow_delete"] == 1 and f["shadow_scope_all"] and f["ransom_notes"] == 5
    assert sigs[0].entities["hosts"] == ["SRV-FILE01"] and sigs[0].entities["ad_accounts"] == ["adm.quantri"]
    assert playbook_decision(sigs[0])[0] is True


def test_shadow_delete_alone_fires_t1490():
    rows = [endpoint.process(T0, "SRV-FILE02", "adm.tuan", r"C:\Windows\System32\wbem\WMIC.exe", "wmic.exe shadowcopy delete")]
    sigs = rule_ransom(_ids(rows))
    assert len(sigs) == 1 and sigs[0].features["shadow_delete"] == 1 and playbook_decision(sigs[0])[0] is True


def test_backup_and_deployment_are_gray_not_dismissed(monkeypatch):
    rnd = random.Random(11)
    rows = endpoint.backup_job(rnd, T0, 2000, retention_delete=True, spread_s=240) + endpoint.deployment(rnd, T0, 400, spread_s=60)
    sigs = {s.entity: s for s in rule_ransom(_ids(rows))}
    assert set(sigs) == {"SRV-BAK01", "SRV-APP01"}
    bak = sigs["SRV-BAK01"]
    assert bak.features["file_ops_5min"] >= 1000 and bak.features["renames"] == 0 and bak.features["shadow_delete"] == 1
    assert not bak.features["shadow_scope_all"]  # /oldest của chính sách lưu giữ
    assert playbook_decision(bak) is None and playbook_decision(sigs["SRV-APP01"]) is None
    monkeypatch.setattr(log_anomaly, "AGENT_MAY_DISMISS", True)
    v = TriageVerdict(signal_id=bak.sid, is_attack=False, confidence=0.95, explanation_vi="Tác tử sao lưu theo lịch.")
    out = combine(bak, v, ReviewItem(signal_id=bak.sid, upheld=True, confidence=0.9, reason_vi="Không có dữ kiện mâu thuẫn."))
    assert out.is_attack and out.verdict == "needs_validation"


def test_log_rotation_and_small_backup_below_threshold():
    rnd = random.Random(12)
    rows = endpoint.log_rotation(rnd, T0, "SRV-WEB01", 8) + endpoint.backup_job(rnd, T0, 60, spread_s=30)
    assert rule_ransom(_ids(rows)) == []
