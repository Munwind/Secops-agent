"""Phản hồi của chuyên viên so với kết luận của tác tử (tất định, chỉ đọc).

Quyết định của người lấy từ đề xuất xử lý của sự cố:
- chuyên viên xác minh và chuyển lên (stage = escalated) hoặc trưởng nhóm duyệt  -> người xác nhận là tấn công;
- chuyên viên loại vì báo nhầm (status = dismissed)                              -> người cho là bình thường;
- trưởng nhóm từ chối (status = rejected)                                         -> không đồng ý hành động, chưa chắc là báo nhầm.
Kết luận của tác tử lấy từ phát hiện thuộc sự cố: confirmed / needs_validation (sau tác tử phản biện).

Số liệu này chỉ để xem và gợi ý. Mọi thay đổi ngưỡng vẫn đi qua luồng chỉnh ngưỡng có chạy thử và cần trưởng nhóm duyệt.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ActionProposal, Finding, Incident, utcnow

MIN_DECIDED = 3           # rule cần ít nhất chừng này sự cố đã có quyết định mới đưa ra gợi ý
FP_REVIEW_RATIO = 0.5     # tỷ lệ bị chuyên viên loại vì báo nhầm từ mức này thì gợi ý xem lại rule


def human_label(props: list[ActionProposal]) -> str | None:
    if any(p.status == "approved" or p.stage == "escalated" for p in props):
        return "attack"
    if props and all(p.status == "dismissed" for p in props):
        return "benign"
    if any(p.status == "rejected" for p in props):
        return "action_rejected"
    return None


def _rate(a: int, b: int):
    return round(a / b, 3) if b else None


def summary(db: Session, ws_id: str, days: int = 30) -> dict:
    since = utcnow() - timedelta(days=days)
    incs = list(db.scalars(select(Incident).where(Incident.workspace_id == ws_id, Incident.created_at >= since)))
    ids = [i.id for i in incs]
    props: dict[int, list] = defaultdict(list)
    finds: dict[int, list] = defaultdict(list)
    if ids:
        for p in db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws_id, ActionProposal.incident_id.in_(ids))):
            props[p.incident_id].append(p)
        for f in db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.kind == "anomaly", Finding.incident_id.in_(ids))):
            finds[f.incident_id].append(f)

    m: Counter = Counter()
    by_rule: dict[str, Counter] = defaultdict(Counter)
    reasons: Counter = Counter()
    for inc in incs:
        label = human_label(props.get(inc.id, []))
        fs = finds.get(inc.id, [])
        verdicts = {(f.data or {}).get("verdict", "confirmed") for f in fs}
        ai = "needs_validation" if "needs_validation" in verdicts else "confirmed"
        if label is None:
            m["undecided"] += 1
            continue
        m["decided"] += 1
        m[f"{ai}->{label}"] += 1
        for r in {f.rule_id for f in fs if f.rule_id} or {"(không rõ)"}:
            by_rule[r][label] += 1
        for p in props.get(inc.id, []):
            if p.status in ("dismissed", "rejected") and p.reject_reason:
                reasons[p.reject_reason.strip()[:120]] += 1

    conf_total = m["confirmed->attack"] + m["confirmed->benign"]
    nv_total = m["needs_validation->attack"] + m["needs_validation->benign"]
    rules = []
    for r, c in sorted(by_rule.items()):
        decided = c["attack"] + c["benign"]
        item = {"rule": r, "attack": c["attack"], "benign": c["benign"], "action_rejected": c["action_rejected"],
                "fp_ratio": _rate(c["benign"], decided), "suggestion": ""}
        if decided >= MIN_DECIDED and (item["fp_ratio"] or 0) >= FP_REVIEW_RATIO:
            item["suggestion"] = ("Chuyên viên loại vì báo nhầm từ một nửa số lần trở lên. Nên xem lại ngưỡng ở mục Luật phát hiện "
                                  "(có chạy thử trên log 24 giờ, cần trưởng nhóm duyệt) hoặc bổ sung ngoại lệ vào playbook.")
        rules.append(item)
    return {
        "days": days,
        "incidents": len(incs),
        "decided": m["decided"],
        "undecided": m["undecided"],
        "agents": [
            {"agent": "Log Anomaly + tác tử phản biện", "verdict": "Xác nhận tấn công", "total": conf_total,
             "agreed": m["confirmed->attack"], "overturned": m["confirmed->benign"], "agreement": _rate(m["confirmed->attack"], conf_total),
             "note": "Chuyên viên loại vì báo nhầm nghĩa là tác tử kết luận sai."},
            {"agent": "Tác tử phản biện", "verdict": "Cần xác minh", "total": nv_total,
             "agreed": m["needs_validation->attack"], "overturned": m["needs_validation->benign"], "agreement": None,
             "note": "Ca tác tử chưa chắc. Hai cột sau cho biết người đã chốt là tấn công hay báo nhầm."},
        ],
        "lead_rejected_actions": sum(v for k, v in m.items() if k.endswith("->action_rejected")),
        "rules": rules,
        "top_reasons": [{"reason": r, "count": n} for r, n in reasons.most_common(8)],
    }
