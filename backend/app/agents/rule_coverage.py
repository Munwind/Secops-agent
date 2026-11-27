"""Rule Coverage Agent (US-8.1, mức tối thiểu): đối chiếu kỹ thuật tấn công / CVE với kho rule Sigma."""
from __future__ import annotations

from datetime import timedelta
from functools import lru_cache
from pathlib import Path

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import REPO_DIR
from ..models import Finding, utcnow

RULES_DIR = Path(__import__("os").getenv("RULES_DIR", str(REPO_DIR / "rules")))


@lru_cache(maxsize=1)
def load_rules() -> list[dict]:
    out = []
    for p in sorted(RULES_DIR.glob("*.yml")):
        try:
            d = yaml.safe_load(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        tags = [t.lower() for t in d.get("tags", [])]
        out.append({
            "file": p.name, "id": d.get("id"), "title": d.get("title"), "level": d.get("level"),
            "techniques": sorted({t.split(".", 1)[1].upper() for t in tags if t.startswith("attack.t")}),
            "cves": sorted({"CVE-" + t.split(".", 1)[1].upper() for t in tags if t.startswith("cve.")}),
        })
    return out


def all_rules(extra: list[dict] | None = None) -> list[dict]:
    return load_rules() + list(extra or [])


def rules_for_technique(tech: str, extra: list[dict] | None = None) -> list[dict]:
    if not tech:
        return []
    t = tech.upper()
    return [r for r in all_rules(extra) if t in r["techniques"] or t.split(".")[0] in r["techniques"]]


def rules_for_cve(cve: str, extra: list[dict] | None = None) -> list[dict]:
    return [r for r in all_rules(extra) if cve.upper() in r["cves"]]


def coverage(db: Session, ws_id: str) -> dict:
    from .rule_author import approved_rules

    extra = approved_rules(db, ws_id)
    since = utcnow() - timedelta(days=7)
    techs = set()
    for f in db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.created_at >= since,
                                              Finding.kind == "anomaly", Finding.status == "open")):
        if f.technique:
            techs.add(f.technique)
    kev_cves = set(db.scalars(select(Finding.vuln_id).where(Finding.workspace_id == ws_id, Finding.kind == "exposure",
                                                              Finding.status == "open")))
    items = [{"key": t, "kind": "technique", "rules": [r["title"] for r in rules_for_technique(t, extra)]} for t in sorted(techs)]
    hit_cves = sorted(kev_cves)
    cve_items = [{"key": c, "kind": "cve", "rules": [r["title"] for r in rules_for_cve(c, extra)]} for c in hit_cves]
    covered_t = sum(1 for i in items if i["rules"])
    covered_c = sum(1 for i in cve_items if i["rules"])
    return {
        "techniques_total": len(items), "techniques_covered": covered_t,
        "cves_total": len(cve_items), "cves_covered": covered_c,
        "ratio": round(covered_t / len(items), 2) if items else None,
        "items": items, "cve_items": [i for i in cve_items if i["rules"]] + [i for i in cve_items if not i["rules"]][:30],
        "rules": all_rules(extra),
    }
