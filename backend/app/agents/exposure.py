"""Exposure Agent: lỗ hổng nào đánh trúng tài sản, ưu tiên, hạn vá, hướng xử lý (US-4.1, 4.2).

So khớp và chấm điểm là logic tất định; LLM chỉ viết hướng xử lý cụ thể bằng tiếng Việt.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..intel.cvss import severity_of
from ..intel.sync import match_components, refresh_components
from ..intel.versions import best_fix
from ..llm.client import llm
from ..models import Asset, Finding, Vulnerability, utcnow
from ..schemas import Remediation

KEV_DAYS = 7      # giả định của đội: lỗ hổng trong KEV phải vá trong 7 ngày
HIGH_DAYS = 30    # hạn vá do đội đặt cho lỗ hổng nghiêm trọng/cao (không viện dẫn tiêu chuẩn vì chưa đọc được văn bản gốc)


def priority(cvss: float | None, kev: bool, internet_facing: bool, payment_flow: bool) -> float:
    """Điểm ưu tiên 0–100 = CVSS×6 (tối đa 60) + 20 nếu KEV + 10 nếu internet_facing + 10 nếu payment_flow."""
    s = (cvss if cvss is not None else 5.0) * 6
    s += 20 if kev else 0
    s += 10 if internet_facing else 0
    s += 10 if payment_flow else 0
    return round(min(s, 100), 1)


def _parse_date(s: str) -> datetime | None:
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime((s or "")[:19 if "T" in fmt else 10], fmt)
        except Exception:
            continue
    return None


def due_date(v: Vulnerability, detected: datetime) -> datetime | None:
    """Hạn vá. Mốc = ngày công bố bản vá (dùng ngày công bố advisory làm xấp xỉ), không sớm hơn... ghi trong architecture.md."""
    base = _parse_date(v.published) or detected
    if v.kev:
        kev_d = _parse_date(v.kev_date_added) or base
        return max(base, kev_d) + timedelta(days=KEV_DAYS)
    if (v.cvss or 0) >= 7:
        return base + timedelta(days=HIGH_DAYS)
    return base + timedelta(days=90)


def template_remediation(pkg: str, ver: str, fixed: str, asset: Asset) -> str:
    why = []
    if asset.payment_flow:
        why.append("nằm trong luồng thanh toán")
    if asset.internet_facing:
        why.append("tiếp xúc Internet")
    w = f" Tài sản {asset.name} {' và '.join(why)}." if why else ""
    return f"Nâng {pkg} từ {ver} lên {fixed or 'phiên bản mới nhất đã vá'}.{w}"


SYSTEM = """Bạn là Exposure Agent của đội ATTT một ví điện tử. Với một lỗ hổng đánh trúng một thư viện trong tài sản,
viết hướng xử lý CỤ THỂ bằng tiếng Việt: nâng lên phiên bản nào (dùng fixed_version được cung cấp, không tự bịa số phiên bản),
nếu chưa nâng được thì giảm thiểu tạm thời thế nào (dựa trên mô tả lỗ hổng), và vì sao tài sản này quan trọng với luồng thanh toán.
Ngắn gọn, mỗi trường tối đa 2 câu."""


def ai_remediation(f: Finding, asset: Asset, v: Vulnerability) -> tuple[str, bool]:
    payload = {"vuln": {"id": v.id, "title": v.title, "details": (v.details or "")[:1200], "cvss": v.cvss, "kev": v.kev},
               "package": f.package, "version": f.version, "fixed_version": f.fixed_version,
               "asset": {"name": asset.name, "kind": asset.kind, "internet_facing": asset.internet_facing, "payment_flow": asset.payment_flow}}
    res = llm.complete_json("remediation", SYSTEM, "Viết hướng xử lý.\n\nDỮ LIỆU:" + json.dumps(payload, ensure_ascii=False), Remediation,
                            large=True, max_tokens=600, max_wait=15)
    if res is None:
        return template_remediation(f.package, f.version, f.fixed_version, asset), False
    parts = [res.remediation_vi]
    if res.workaround_vi:
        parts.append("Giảm thiểu tạm: " + res.workaround_vi)
    if res.why_important_vi:
        parts.append("Vì sao quan trọng: " + res.why_important_vi)
    return "\n".join(parts), True


def scan_assets(db: Session, ws_id: str, assets: list[Asset], *, online: bool = False, ai_top: int = 5,
                upload_id: int | None = None) -> list[Finding]:
    comps = [c for a in assets for c in (a.components or [])]
    refresh_components(db, comps, online=online)
    now = utcnow()
    created: list[Finding] = []
    for a in assets:
        for c, v, aff in match_components(db, a.components or []):
            key = f"exp:{a.id}:{v.id}:{c['name']}"
            if db.scalar(select(Finding.id).where(Finding.workspace_id == ws_id, Finding.signal_key == key)):
                continue
            fixed = best_fix(c["version"], aff)
            sc = priority(v.cvss, v.kev, a.internet_facing, a.payment_flow)
            f = Finding(
                workspace_id=ws_id, kind="exposure", status="open",
                title=f"{v.id} trong {c['name']} {c['version']} ({a.name})",
                severity=severity_of(v.cvss), score=sc, technique="T1190" if a.internet_facing else "",
                technique_name="Exploit Public-Facing Application" if a.internet_facing else "",
                signal_key=key, asset_id=a.id, vuln_id=v.id, package=c["name"], version=c["version"], fixed_version=fixed,
                due_date=due_date(v, now), explanation=v.summary_vi or (v.title or "")[:300], upload_id=upload_id,
                remediation=template_remediation(c["name"], c["version"], fixed, a), ai_status="pending",
                first_seen=now, last_seen=now, data={"kev": v.kev, "cvss": v.cvss, "ecosystem": c.get("ecosystem", "")},
            )
            db.add(f)
            created.append(f)
    db.flush()
    # AI viết hướng xử lý cho các phát hiện ưu tiên cao nhất; phần còn lại job nền bổ sung dần
    by_id = {a.id: a for a in assets}
    for f in sorted(created, key=lambda x: -x.score)[:ai_top]:
        v = db.get(Vulnerability, f.vuln_id)
        text, ok = ai_remediation(f, by_id[f.asset_id], v)
        f.remediation = text
        f.ai_status = "done" if ok else "pending"
    db.flush()
    return created


def fill_pending_remediation(db: Session, limit: int = 5) -> int:
    q = select(Finding).where(Finding.kind == "exposure", Finding.ai_status == "pending").order_by(Finding.score.desc()).limit(limit)
    n = 0
    for f in db.scalars(q):
        a = db.get(Asset, f.asset_id)
        v = db.get(Vulnerability, f.vuln_id)
        if not a or not v:
            f.ai_status = "done"
            continue
        text, ok = ai_remediation(f, a, v)
        if not ok:
            break
        f.remediation, f.ai_status = text, "done"
        n += 1
    db.commit()
    return n
