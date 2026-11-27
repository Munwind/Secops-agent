from __future__ import annotations

from ..agents.orchestrator import ACTION_VI
from ..models import ActionProposal, Asset, AuditEntry, Finding, Incident, LogRow, Vulnerability, utcnow


def iso(d):
    return d.isoformat() + "Z" if d else None


def finding(f: Finding) -> dict:
    out = {
        "id": f.id, "kind": f.kind, "status": f.status, "title": f.title, "severity": f.severity, "score": f.score,
        "attack_type": f.attack_type, "technique": f.technique, "technique_name": f.technique_name, "rule_id": f.rule_id,
        "evidence_ids": (f.evidence_ids or [])[:100], "evidence_count": len(f.evidence_ids or []), "entities": f.entities or {},
        "explanation": f.explanation, "ai_status": f.ai_status, "confidence": f.confidence, "incident_id": f.incident_id,
        "upload_id": f.upload_id, "first_seen": iso(f.first_seen), "last_seen": iso(f.last_seen), "created_at": iso(f.created_at),
        "features": (f.data or {}).get("features"),
        "verdict": (f.data or {}).get("verdict") or ("rejected" if f.status == "dismissed" else "confirmed"),
        "open_question": (f.data or {}).get("open_question") or "",
    }
    if f.kind == "exposure":
        days = (f.due_date - utcnow()).days if f.due_date else None
        out.update({"asset_id": f.asset_id, "vuln_id": f.vuln_id, "package": f.package, "version": f.version,
                    "fixed_version": f.fixed_version, "due_date": iso(f.due_date), "days_left": days,
                    "remediation": f.remediation, "kev": (f.data or {}).get("kev"), "cvss": (f.data or {}).get("cvss"),
                    "ecosystem": (f.data or {}).get("ecosystem"), "accept_until": (f.data or {}).get("accept_until"),
                    "accept_reason": (f.data or {}).get("accept_reason"),
                    "exploit_seen": (f.data or {}).get("exploit_seen")})
    return out


def incident(i: Incident) -> dict:
    return {"id": i.id, "title": i.title, "status": i.status, "risk": i.risk, "summary": i.summary, "attack_chain": i.attack_chain,
            "entities": i.entities or {}, "related_vulns": i.related_vulns or [], "techniques": i.techniques or [], "risk_breakdown": i.risk_breakdown or [],
            "ai_status": i.ai_status, "source": i.source, "upload_id": i.upload_id, "created_at": iso(i.created_at),
            "updated_at": iso(i.updated_at), "first_seen": iso(i.first_seen), "last_seen": iso(i.last_seen)}


def proposal(p: ActionProposal) -> dict:
    from sqlalchemy.orm import object_session

    from .. import tier_policy

    db = object_session(p)
    need = tier_policy.for_proposal(db, p) if db is not None else 3   # tier thấp nhất được duyệt đề xuất này
    return {"approver_tier": need, "id": p.id, "incident_id": p.incident_id, "action": p.action, "action_vi": ACTION_VI.get(p.action, p.action),
            "target": p.target, "reason": p.reason, "evidence_ids": p.evidence_ids or [], "status": p.status,
            "decided_by": p.decided_by, "decided_at": iso(p.decided_at), "reject_reason": p.reject_reason, "created_at": iso(p.created_at),
            "stage": p.stage or "new", "escalated_by": p.escalated_by or "", "escalated_at": iso(p.escalated_at), "triage_note": p.triage_note or "",
            "triaged_by": getattr(p, "triaged_by", None) or "", "triaged_at": iso(getattr(p, "triaged_at", None))}


def audit(a: AuditEntry) -> dict:
    return {"id": a.id, "ts": iso(a.ts), "actor": a.actor, "action": a.action, "proposal_id": a.proposal_id,
            "incident_id": a.incident_id, "detail": a.detail, "evidence_ids": a.evidence_ids or []}


def log(r: LogRow) -> dict:
    # attack_id KHÔNG trả ra ngoài
    return {"id": r.id, "ts": iso(r.ts), "source": r.source, "user": r.user, "ip": r.ip, "device": r.device, "method": r.method,
            "endpoint": r.endpoint, "status": r.status, "result": r.result, "event_type": r.event_type, "latency_ms": r.latency_ms,
            "extra": r.extra or {}}


def vuln(v: Vulnerability) -> dict:
    return {"id": v.id, "aliases": (v.aliases or [])[:6], "title": v.title, "cvss": v.cvss, "kev": v.kev, "kev_date_added": v.kev_date_added,
            "kev_product": v.kev_product, "published": v.published, "source_url": v.source_url, "summary_vi": v.summary_vi,
            "details": (v.details or "")[:600], "packages": sorted({a.get("package", "") for a in (v.affected or [])})[:8],
            "ai_extracted": v.ai_extracted or None}


def asset(a: Asset, n_findings: int = 0, top: float = 0) -> dict:
    return {"id": a.id, "name": a.name, "kind": a.kind, "internet_facing": a.internet_facing, "payment_flow": a.payment_flow,
            "components": a.components or [], "source": a.source, "upload_id": a.upload_id, "findings": n_findings, "top_score": top}
