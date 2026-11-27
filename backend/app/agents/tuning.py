"""Đề xuất chỉnh ngưỡng rule dựa trên số liệu (tất định). Chỉ áp dụng khi trưởng nhóm ATTT duyệt.

Rule nào trong 7 ngày bị đánh giá là bình thường >= 60% (tối thiểu 5 lần) thì đề xuất tăng ngưỡng thêm 1,
kèm chạy thử trên log 24 giờ: bao nhiêu tín hiệu bị bỏ, trong đó bao nhiêu từng là tấn công (phát hiện đang mở).
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditEntry, Finding, LogRow, RuleSetting, utcnow
from .detect import ALL_RULES, TUNABLE
from .pipeline import row_to_event, ws_thresholds

MIN_DISMISSED = 5
MIN_RATIO = 0.6
_RULE_FN = {"R-BRUTE": ALL_RULES[0], "R-IPN": ALL_RULES[1], "R-ENUM": ALL_RULES[2]}


def suggestions(db: Session, ws: str) -> list[dict]:
    since = utcnow() - timedelta(days=7)
    th = ws_thresholds(db, ws)
    out = []
    rows = None
    for rule, (param, default, desc) in TUNABLE.items():
        fs = list(db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "anomaly", Finding.rule_id == rule,
                                                   Finding.created_at >= since, Finding.upload_id.is_(None))))
        dismissed = sum(1 for f in fs if f.status == "dismissed")
        total = len(fs)
        cur = int(th.get(param, default))
        item = {"rule": rule, "param": param, "description": desc, "current": cur, "default": default,
                "signals_7d": total, "dismissed_7d": dismissed, "ratio": round(dismissed / total, 2) if total else 0.0, "suggested": None}
        if total and dismissed >= MIN_DISMISSED and dismissed / total >= MIN_RATIO and cur < default * 2:
            if rows is None:
                rows = [row_to_event(r) for r in db.scalars(select(LogRow).where(
                    LogRow.workspace_id == ws, LogRow.upload_id.is_(None), LogRow.ts >= utcnow() - timedelta(hours=24)).limit(50000))]
            proposed = cur + 1
            fn = _RULE_FN[rule]
            now_sig = {s.key: s for s in fn(rows, {**th, param: cur})}
            new_sig = {s.key for s in fn(rows, {**th, param: proposed})}
            dropped = [k for k in now_sig if k not in new_sig]
            attack_keys = {f.signal_key for f in fs if f.status == "open"}
            item.update(suggested=proposed, backtest={
                "hours": 24, "signals_now": len(now_sig), "signals_after": len(new_sig), "dropped": len(dropped),
                "dropped_attacks": sum(1 for k in dropped if k in attack_keys),
            })
        out.append(item)
    return out


def apply(db: Session, ws: str, rule: str, value: int, actor: str) -> dict:
    if rule not in TUNABLE:
        raise ValueError("Rule không chỉnh được")
    param, default, desc = TUNABLE[rule]
    if not (1 <= value <= default * 2):
        raise ValueError(f"Ngưỡng phải trong khoảng 1–{default * 2} (không nới quá gấp đôi mặc định để tránh hở rule)")
    s = db.scalar(select(RuleSetting).where(RuleSetting.workspace_id == ws, RuleSetting.param == param))
    old = s.value if s else default
    if s is None:
        s = RuleSetting(workspace_id=ws, param=param, value=value, updated_by=actor)
        db.add(s)
    else:
        s.value, s.updated_by, s.updated_at = value, actor, utcnow()
    db.add(AuditEntry(workspace_id=ws, actor=actor, action="rule_tune", detail=f"Chỉnh ngưỡng {rule} ({desc}): {old} → {value}"))
    db.commit()
    return {"rule": rule, "param": param, "old": old, "value": value}
