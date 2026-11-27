"""Tạo snapshot dữ liệu lỗ hổng trong repo (dùng khi CISA/OSV lỗi hoặc chạy offline).

Chạy: python -m scripts.build_snapshots   (từ thư mục backend)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import DATA_DIR, REPO_DIR  # noqa: E402
from app.intel.sync import KEV_SNAPSHOT, OSV_SNAPSHOT, fetch_kev, osv_get, osv_query_ids  # noqa: E402
from app.parsers.deps import parse  # noqa: E402

KEV_FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
              "knownRansomwareCampaignUse")


def trim_osv(v: dict) -> dict:
    aff = []
    for a in v.get("affected", []) or []:
        ranges = [r for r in a.get("ranges", []) or [] if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        e = {"package": a.get("package", {}), "ranges": ranges}
        if not ranges:
            e["versions"] = (a.get("versions") or [])[:300]
        aff.append(e)
    return {
        "id": v["id"],
        "aliases": v.get("aliases", []),
        "summary": v.get("summary", ""),
        "details": (v.get("details") or "")[:1500],
        "published": v.get("published", ""),
        "severity": v.get("severity", []),
        "database_specific": {"severity": (v.get("database_specific") or {}).get("severity", "")},
        "affected": aff,
    }


def main() -> None:
    kev, src = fetch_kev()
    print("KEV", len(kev), "từ", src)
    KEV_SNAPSHOT.write_text(json.dumps({"source": src, "vulnerabilities": [{k: e.get(k, "") for k in KEV_FIELDS} for e in kev]},
                                       ensure_ascii=False), encoding="utf-8")

    comps = []
    sbom = json.loads((DATA_DIR / "sample_sbom.json").read_text(encoding="utf-8"))
    for a in sbom["assets"]:
        comps += a["components"]
    for f in sorted((REPO_DIR / "samples").glob("*")):
        if f.suffix in (".json", ".txt", ".xml", ".mod") or f.name in ("go.mod",):
            try:
                comps += parse(f.name, f.read_text(encoding="utf-8"))[1]
            except Exception as e:
                print("bỏ qua", f.name, e)
    ids = osv_query_ids(comps)
    all_ids = sorted({i for lst in ids.values() for i in lst})
    print("OSV ids", len(all_ids))
    vulns = []
    for vid in all_ids:
        v = osv_get(vid)
        if v:
            vulns.append(trim_osv(v))
    OSV_SNAPSHOT.write_text(json.dumps({"vulns": vulns}, ensure_ascii=False), encoding="utf-8")
    print("đã ghi", len(vulns), "bản ghi OSV")


if __name__ == "__main__":
    main()
