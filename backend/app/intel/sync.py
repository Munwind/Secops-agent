"""Đồng bộ nguồn lỗ hổng: CISA KEV + OSV.dev. Có snapshot trong repo dùng khi nguồn lỗi (US-3.1)."""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import DATA_DIR
from ..models import Vulnerability, utcnow
from .cvss import score_from_osv
from .versions import is_affected

log = logging.getLogger("intel")

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
OSV_API = "https://api.osv.dev/v1"
KEV_SNAPSHOT = DATA_DIR / "kev_snapshot.json"
OSV_SNAPSHOT = DATA_DIR / "osv_snapshot.json"
UA = {"User-Agent": "secops-agents/1.0 (+https://github.com)"}

_sync_lock = threading.Lock()
status = {"kev_source": "", "kev_count": 0, "osv_source": "", "last_sync": None, "error": ""}


def norm_pkg(ecosystem: str, name: str) -> str:
    n = (name or "").strip()
    if (ecosystem or "").lower() == "pypi":
        return n.lower().replace("_", "-").replace(".", "-")
    return n


# ------------------------------------------------------------------ KEV
def fetch_kev() -> tuple[list[dict], str]:
    for url in KEV_URLS:
        try:
            r = httpx.get(url, headers=UA, timeout=40, follow_redirects=True)
            if r.status_code == 200:
                return r.json().get("vulnerabilities", []), url
        except Exception as e:  # pragma: no cover - mạng
            log.info("KEV %s lỗi: %s", url, e)
    data = json.loads(KEV_SNAPSHOT.read_text(encoding="utf-8"))
    return data.get("vulnerabilities", []), "snapshot"


def upsert_kev(db: Session, entries: list[dict]) -> int:
    existing = {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.like("CVE-%")))}
    n = 0
    for e in entries:
        cve = e.get("cveID")
        if not cve:
            continue
        v = existing.get(cve)
        if v is None:
            v = Vulnerability(id=cve, source="kev", aliases=[], affected=[])
            db.add(v)
            existing[cve] = v
        v.kev = True
        v.kev_date_added = e.get("dateAdded", "")
        v.kev_product = f"{e.get('vendorProject', '')} {e.get('product', '')}".strip()
        if not v.title:
            v.title = e.get("vulnerabilityName", "")
        if not v.details:
            v.details = e.get("shortDescription", "")
        if not v.published:
            v.published = e.get("dateAdded", "")
        if not v.source_url:
            v.source_url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        n += 1
    db.flush()
    return n


# ------------------------------------------------------------------ OSV
def _compact_affected(osv: dict) -> list[dict]:
    out = []
    for a in osv.get("affected", []) or []:
        pkg = a.get("package") or {}
        eco = pkg.get("ecosystem", "")
        if ":" in eco and not eco.startswith("Maven"):
            eco = eco.split(":")[0]
        ranges = [r for r in a.get("ranges", []) or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        entry = {"ecosystem": eco, "package": norm_pkg(eco, pkg.get("name", "")), "ranges": ranges}
        if not ranges:
            entry["versions"] = (a.get("versions") or [])[:300]
        out.append(entry)
    return out


def upsert_osv(db: Session, osv: dict) -> Vulnerability:
    aliases = osv.get("aliases", []) or []
    cves = [a for a in aliases if a.startswith("CVE-")]
    if osv["id"].startswith("CVE-"):
        cves.insert(0, osv["id"])
    vid = cves[0] if cves else osv["id"]
    v = db.get(Vulnerability, vid)
    if v is None:
        v = Vulnerability(id=vid, source="osv", aliases=[], affected=[])
        db.add(v)
    al = set(v.aliases or [])
    al.update(a for a in aliases + [osv["id"]] if a != vid)
    v.aliases = sorted(al)
    # gộp affected theo (ecosystem, package)
    # gộp affected theo (ecosystem, package); một gói có thể có nhiều khoảng phiên bản
    merged: dict = {}
    for a in list(v.affected or []) + _compact_affected(osv):
        key = (a["ecosystem"], a["package"])
        cur = merged.setdefault(key, {"ecosystem": a["ecosystem"], "package": a["package"], "ranges": [], "versions": []})
        for r in a.get("ranges", []):
            if r not in cur["ranges"]:
                cur["ranges"].append(r)
        for ver in a.get("versions", []) or []:
            if ver not in cur["versions"]:
                cur["versions"].append(ver)
    v.affected = list(merged.values())
    sc, vec = score_from_osv(osv)
    if sc is not None and (v.cvss is None or v.source != "osv-cve"):
        v.cvss, v.cvss_vector = sc, vec
    if osv.get("summary") and (not v.title or v.source == "kev"):
        v.title = osv["summary"]
    if not v.details or v.source != "kev":
        v.details = (osv.get("details") or osv.get("summary") or v.details or "")[:4000]
    v.published = v.published or (osv.get("published") or "")[:10]
    if not v.source_url:
        v.source_url = f"https://osv.dev/vulnerability/{osv['id']}"
    if v.source == "kev":
        v.source = "kev+osv"
    v.updated_at = utcnow()
    return v


def osv_query_ids(components: list[dict], timeout: float = 25) -> dict[int, list[str]]:
    """Gọi OSV querybatch. Trả {chỉ số component: [id lỗ hổng]}."""
    out: dict[int, list[str]] = {}
    for start in range(0, len(components), 500):
        chunk = components[start : start + 500]
        queries = [{"package": {"name": c["name"], "ecosystem": c["ecosystem"]}, "version": c["version"]} for c in chunk]
        r = httpx.post(f"{OSV_API}/querybatch", json={"queries": queries}, headers=UA, timeout=timeout)
        r.raise_for_status()
        for i, res in enumerate(r.json().get("results", [])):
            ids = [v["id"] for v in res.get("vulns", []) or []]
            if ids:
                out[start + i] = ids
    return out


def osv_get(vid: str, timeout: float = 20) -> dict | None:
    r = httpx.get(f"{OSV_API}/vulns/{vid}", headers=UA, timeout=timeout)
    if r.status_code != 200:
        return None
    return r.json()


def load_osv_snapshot(db: Session) -> int:
    if not OSV_SNAPSHOT.exists():
        return 0
    data = json.loads(OSV_SNAPSHOT.read_text(encoding="utf-8"))
    for osv in data.get("vulns", []):
        upsert_osv(db, osv)
    db.flush()
    return len(data.get("vulns", []))


def refresh_components(db: Session, components: list[dict], online: bool = True) -> str:
    """Đảm bảo DB có dữ liệu lỗ hổng cho các component. Trả nguồn đã dùng."""
    if not online or not components:
        return "cache"
    try:
        ids = osv_query_ids(components)
    except Exception as e:
        log.info("OSV lỗi, dùng dữ liệu đã có: %s", e)
        status["error"] = f"OSV: {e}"
        return "cache"
    known_alias = set()
    for v in db.scalars(select(Vulnerability).where(Vulnerability.source != "kev")):
        known_alias.add(v.id)
        known_alias.update(v.aliases or [])
    need = sorted({i for lst in ids.values() for i in lst} - known_alias)
    for vid in need[:150]:
        try:
            osv = osv_get(vid)
            if osv:
                upsert_osv(db, osv)
        except Exception as e:  # pragma: no cover
            log.info("OSV %s lỗi: %s", vid, e)
    db.flush()
    return "osv.dev"


# ------------------------------------------------------------------ so khớp (tất định)
def match_components(db: Session, components: list[dict]) -> list[tuple[dict, Vulnerability, dict]]:
    """So khớp component với kho lỗ hổng theo tên gói + khoảng phiên bản. Không dùng LLM."""
    index: dict[tuple[str, str], list[tuple[Vulnerability, dict]]] = {}
    for v in db.scalars(select(Vulnerability)):
        for a in v.affected or []:
            index.setdefault((a.get("ecosystem", "").lower(), a.get("package", "")), []).append((v, a))
    out = []
    for c in components:
        key = (c.get("ecosystem", "").lower(), norm_pkg(c.get("ecosystem", ""), c.get("name", "")))
        seen = set()
        for v, a in index.get(key, []):
            if v.id in seen:
                continue
            if is_affected(c["version"], a):
                seen.add(v.id)
                out.append((c, v, a))
    return out


# ------------------------------------------------------------------ job đồng bộ
def sync_all(db: Session, online: bool = True) -> dict:
    from ..models import Asset

    with _sync_lock:
        if online:
            kev, src = fetch_kev()
        else:
            kev, src = json.loads(KEV_SNAPSHOT.read_text(encoding="utf-8")).get("vulnerabilities", []), "snapshot"
        n_osv = load_osv_snapshot(db)
        n = upsert_kev(db, kev)
        comps = {}
        for a in db.scalars(select(Asset)):
            for c in a.components or []:
                comps[(c.get("ecosystem"), c.get("name"), c.get("version"))] = c
        osv_src = refresh_components(db, list(comps.values()), online=online)
        db.commit()
        label = {KEV_URLS[0]: "cisa.gov", KEV_URLS[1]: "github.com/cisagov/kev-data"}.get(src, src)
        status.update(kev_source=label, kev_count=n, osv_source=osv_src if online else f"snapshot ({n_osv})",
                      last_sync=datetime.utcnow().isoformat() + "Z")
        return dict(status)
