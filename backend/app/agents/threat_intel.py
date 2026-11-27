"""Threat Intel Agent: tóm tắt tiếng Việt và trích thông tin từ advisory văn bản tự do (US-3.1)."""
from __future__ import annotations

import json
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..llm.client import llm
from ..models import Finding, Vulnerability
from ..schemas import AdvisoryExtraction, VulnSummary

SUM_SYSTEM = """Bạn là Threat Intel Agent. Tóm tắt lỗ hổng bằng tiếng Việt, DƯỚI 60 TỪ, cho analyst ATTT.
Chỉ dùng thông tin trong dữ liệu được cung cấp (mã CVE, sản phẩm, phiên bản, CVSS, có trong KEV hay không, mô tả).
Không bịa thêm phiên bản, tác động hay cách khai thác không có trong nguồn."""

ADV_SYSTEM = """Bạn là Threat Intel Agent. Đọc advisory bảo mật dạng văn bản tự do (có thể tiếng Anh) và trích:
vendor, product, package (tên gói nếu có, ví dụ org.apache.logging.log4j:log4j-core), ecosystem (npm, PyPI, Maven, Go nếu xác định được),
affected_ranges (mỗi nhánh phiên bản một khoảng; introduced = phiên bản đầu tiên bị ảnh hưởng mà văn bản nêu, chỉ dùng "0" khi văn bản không nêu điểm bắt đầu;
fixed = phiên bản đã vá; last_affected = phiên bản cuối bị ảnh hưởng khi văn bản nói "through/to/up to X"). Mọi trường phiên bản CHỈ chứa số phiên bản, ví dụ "2.0.0".
fixed_versions, exploit_conditions (điều kiện khai thác, tiếng Việt),
summary_vi (dưới 60 từ). Chỉ trích những gì văn bản nói, không suy đoán phiên bản."""


def summarize(v: Vulnerability) -> str | None:
    payload = {"id": v.id, "title": v.title, "details": (v.details or "")[:1500], "cvss": v.cvss, "kev": v.kev,
               "product": v.kev_product, "affected": [{"package": a.get("package"), "ecosystem": a.get("ecosystem")} for a in (v.affected or [])][:5]}
    res = llm.complete_json("vuln_summary", SUM_SYSTEM, "Tóm tắt lỗ hổng.\n\nDỮ LIỆU:" + json.dumps(payload, ensure_ascii=False),
                            VulnSummary, max_tokens=300, max_wait=10)
    return res.summary_vi if res else None


_VER_RE = re.compile(r"\d+(?:\.\d+)+(?:[.-]?(?:beta|alpha|rc|m|M)\.?\d*)?|\d+\.x", re.I)


def _clean_ver(v: str | None, text: str) -> str | None:
    """Lớp tất định sau LLM: chỉ giữ số phiên bản, và chỉ khi nó thật sự có trong văn bản gốc (chống bịa)."""
    if not v or v == "0":
        return v
    m = _VER_RE.search(v)
    if not m:
        return None
    ver = m.group(0)
    if ver.lower().endswith(".x"):
        ver = ver[:-2] + ".0"
        return ver if m.group(0) in text else None
    return ver if re.search(r"(?<![\d.])" + re.escape(ver) + r"(?![\d])", text) else None


def extract_advisory(text: str) -> AdvisoryExtraction | None:
    res = _extract_llm(text)
    if res is None:  # mô hình tắt / mạch ngắt / trả rỗng: trích bằng quy tắc, chỉ lấy điều văn bản nói rõ
        res = extract_rule_based(text)
    rngs = []
    for r in res.affected_ranges:
        r.introduced = _clean_ver(r.introduced, text) or "0"
        r.fixed = _clean_ver(r.fixed, text)
        r.last_affected = _clean_ver(r.last_affected, text)
        r.versions = [x for x in (_clean_ver(v, text) for v in r.versions) if x]
        if r.fixed or r.last_affected or r.introduced != "0" or r.versions:
            rngs.append(r)
    res.affected_ranges = rngs
    res.fixed_versions = list(dict.fromkeys(x for x in (_clean_ver(v, text) for v in res.fixed_versions) if x))
    return res


# ------------------------------------------------------------------ trích theo quy tắc (dự phòng khi mô hình không sẵn sàng)
RULE_MARK = "Trích theo quy tắc, chưa qua mô hình"
_V = r"\d+(?:\.\d+)+(?:[-.]?(?:beta|alpha|rc|M)\.?\d*)?(?:\.x)?|\d+\.x"
_VT = rf"v?({_V})"
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
GHSA_RE = re.compile(r"\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b", re.I)
CVSS_VEC_RE = re.compile(r"\bCVSS:[234]\.\d(?:/[A-Za-z]{1,3}:[A-Za-z]{1,2})+")
CVSS_SCORE_RE = re.compile(r"\b(?:CVSS(?:\s*v?[234](?:\.\d)?)?(?:\s+base)?(?:\s+score)?|base\s+score)\s*(?:of|is|:|=)?\s+(\d{1,2}\.\d)\b(?!/)"
                           r"|\b(\d{1,2}\.\d)\s*\((?:critical|high|medium|low)\)", re.I)
_VENDORS = ("Apache", "Oracle", "Microsoft", "Atlassian", "VMware", "Cisco", "Fortinet", "Jenkins", "Google", "IBM", "SAP", "Adobe",
            "Citrix", "Ivanti", "Elastic", "Grafana", "GitLab", "Red Hat", "Palo Alto Networks", "Progress", "SolarWinds", "Zoho")
_FAMILIES = ("Spring", "Node.js", "Django", "Flask", "Laravel", "Rails", "WordPress", "Drupal", "OpenSSL", "OpenSSH", "Nginx")
_NAME_TOK = r"(?:[A-Z][\w+-]*(?:\.[\w+-]+)*|\d+(?![.\d]))"
_VENDOR_RE = re.compile(rf"\b({'|'.join(re.escape(v) for v in _VENDORS + _FAMILIES)})((?:\s+{_NAME_TOK}){{0,3}})")
_STOP = {"the", "in", "of", "a", "an", "and", "or", "for", "to", "version", "versions", "running", "when", "if", "on", "with",
         "starting", "from", "all", "affected", "npm", "package", "library", "module", "is", "are", "as", "by", "this", "that", "prior"}
_ECOS = [("npm", r"\bnpm\b"), ("PyPI", r"\bpypi\b|\bpip install\b"), ("Maven", r"\bmaven\b"), ("Go", r"\bgo module\b|\bgolang\b"),
         ("NuGet", r"\bnuget\b"), ("RubyGems", r"\brubygems\b"), ("crates.io", r"\bcrates\.io\b"), ("Packagist", r"\bpackagist\b|\bcomposer\b")]


def _product(text: str) -> tuple[str, str]:
    """Sản phẩm được nhắc sớm nhất: "<Hãng> <Tên>", "X is a ...", hoặc các từ ngay trước lần nhắc phiên bản đầu tiên."""
    cands: list[tuple[int, str, str]] = []
    m = _VENDOR_RE.search(text)
    if m:
        head, rest = m.group(1), m.group(2).strip()
        cands.append((m.start(), head, rest) if head in _VENDORS and rest else (m.start(), "", f"{head} {rest}".strip()))
    m = re.match(r"\s*([A-Za-z@][\w@/.+-]*)\s+is\s+an?\s", text)
    if m:
        cands.append((m.start(1), "", m.group(1)))
    # ví dụ "Lodash versions prior to", "In jQuery versions greater than", "jQuery before 3.4.0"
    m = re.search(rf"(?:{_V})|\bversions?\b|\bbefore\b|\bprior to\b|<=?", text, re.I)
    if m:
        toks = list(re.finditer(r"[\w@/+-]+(?:\.[\w@/+-]+)*", text[:m.start()]))[-4:]
        name: list = []
        for tk in reversed(toks):
            if tk.group(0).lower() in _STOP or re.fullmatch(_V, tk.group(0)):
                if name:
                    break
                continue
            name.insert(0, tk)
        if name and not re.search(r"[.;:!?,]\s|[\"'()]", text[name[0].start():name[-1].end()]):
            cands.append((name[0].start(), "", " ".join(tk.group(0) for tk in name)))
    if cands:
        _, vendor, product = min(cands, key=lambda c: c[0])
        return vendor, product
    m = re.search(r"\bof\s+([\w@/.-]+)\s+(?:library|package|module)\b", text, re.I)
    return ("", m.group(1)) if m else ("", "")


def _package(text: str) -> tuple[str, str]:
    m = re.search(r"\bpkg:(npm|pypi|maven|golang|nuget|gem|cargo|composer)/([^\s@?#]+)", text, re.I)
    if m:
        eco = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems",
               "cargo": "crates.io", "composer": "Packagist"}[m.group(1).lower()]
        return eco, m.group(2).replace("/", ":") if eco == "Maven" else m.group(2)
    m = re.search(r"(?<![/\w])([a-z][\w-]*(?:\.[\w-]+)+):([a-z][\w.-]*[a-z0-9])\b", text)
    if m and not m.group(1).startswith(("http", "www")):
        return "Maven", f"{m.group(1)}:{m.group(2)}"
    m = re.search(r"\b((?:github\.com|golang\.org/x|gopkg\.in|go\.etcd\.io|k8s\.io|go\.uber\.org)/[\w.-]+(?:/[\w.-]+)*)", text)
    if m:
        return "Go", m.group(1).rstrip(".")
    m = re.search(r"\b(npm|pip)\s+install\s+([@\w/.-]+)", text, re.I)
    if m:
        return ("npm" if m.group(1).lower() == "npm" else "PyPI"), m.group(2)
    m = re.search(r"\b(?:package|module)\s+[`'\"]([@\w/.-]+)[`'\"]", text, re.I) or re.search(r"\bof\s+([\w@/.-]+)\s+(?:library|package|module)\b", text, re.I)
    found = [e for e, rx in _ECOS if re.search(rx, text, re.I)]
    eco = found[0] if len(found) == 1 else ""
    return eco, (m.group(1) if m else "")


def extract_rule_based(text: str) -> AdvisoryExtraction:
    """Trích bằng regex: CVE/GHSA, sản phẩm, gói, khoảng phiên bản, bản vá, CVSS. Không thấy thì để trống, không đoán."""
    from ..schemas import AffectedRange

    t = re.sub(r"\s+", " ", text or "")
    used: list[tuple[int, int]] = []

    def free(m) -> bool:
        return not any(a < m.end() and m.start() < b for a, b in used)

    def take(m) -> None:
        used.append((m.start(), m.end()))

    ranges: list[dict] = []
    fixed: list[str] = []
    # bản vá trước, để "upgrade to 1.10.0" / "Version 4.2.0 contains a patch" không bị đọc thành phiên bản bị ảnh hưởng
    vlist = rf"{_VT}((?:\s*(?:,|\bor\b|\band\b)\s*v?(?:{_V}))*)"
    for rx in (rf"\b(?:fixed|patched|addressed|resolved)\s+in\s+(?:version\s+)?(?:[A-Za-z][\w.-]*\s+){{0,4}}?{vlist}",
               rf"\b(?:upgrade|update|upgrading|updating|migrate)\s+to\s+(?:version\s+)?(?:[A-Za-z][\w.-]*\s+){{0,4}}?{vlist}",
               rf"\bversion\s+{_VT}\s+(?:contains|includes|provides)\s+(?:a\s+|the\s+)?(?:patch|fix)",
               rf"{_VT}(?:\s*\([^)]*\))?(?:\s+and\s+v?({_V})(?:\s*\([^)]*\))?)?\s+(?:fix|fixes|patch|patches|address|addresses)\s+this"):
        for m in re.finditer(rx, t, re.I):
            if free(m):
                take(m)
                fixed += [v for g in m.groups() if g for v in re.findall(_V, g, re.I)]
    pats = [  # (regex, hàm dựng khoảng)
        (rf"(?:\bgreater than or equal to|>=)\s*{_VT}\s*,?\s*(?:and\s+)?(?:before|less than|<)\s*{_VT}", lambda a, b: {"introduced": a, "fixed": b}),
        (rf"\bfrom\s+(?:version\s+)?{_VT}\s+(?:before|prior to|until)\s+{_VT}", lambda a, b: {"introduced": a, "fixed": b}),
        (rf"\bstarting (?:with|from|in) (?:version\s+)?{_VT}\s+(?:and\s+)?(?:continuing\s+)?(?:through|to|up to)\s+(?:version\s+)?{_VT}",
         lambda a, b: {"introduced": a, "last_affected": b}),
        (rf"{_VT}\s*(?:through|thru|to|up to|-|–|until)\s*(?:version\s+)?{_VT}", lambda a, b: {"introduced": a, "last_affected": b}),
        (rf"(?:\b{_VT}\s+)?(?:\bbefore|\bprior to|\bearlier than|\blower than|\bbelow|<(?!=))\s*(?:version\s+)?{_VT}",
         lambda a, b: {"introduced": a or "0", "fixed": b}),
        (rf"(?:<=|\bup to\b|\bthrough\b)\s*(?:version\s+)?{_VT}", lambda a: {"introduced": "0", "last_affected": a}),
        (rf"{_VT}\s+(?:and|or)\s+(?:earlier|prior|below|older)", lambda a: {"introduced": "0", "last_affected": a}),
        (rf"\b(?:only affects|affects|affected:?|vulnerable versions?:?)\s+(?:[A-Za-z][\w.-]*\s+){{0,4}}?{_VT}(?!\s*(?:through|to|-))",
         lambda a: {"versions": [a]}),
        (rf"\b(?:package|library|version)\s+{_VT}\s+(?:contains|is|has)\b", lambda a: {"versions": [a]}),
        # "the fix in X 2.15.0 was incomplete": phiên bản đó vẫn bị ảnh hưởng
        (rf"{_VT}\s+(?:was|is|were)\s+(?:found to be\s+)?incomplete", lambda a: {"versions": [a]}),
    ]
    for rx, mk in pats:
        for m in re.finditer(rx, t, re.I):
            if free(m):
                take(m)
                ranges.append(mk(*m.groups()))
    vendor, product = _product(t)
    eco, pkg = _package(t)
    if not product and pkg:  # chỉ có tọa độ gói: lấy tên artifact / phần cuối đường dẫn làm tên sản phẩm
        product = pkg.rsplit(":", 1)[-1].rsplit("/", 1)[-1]
    rngs = [AffectedRange(ecosystem=eco, package=pkg or product, **r) for r in ranges]
    fixed = list(dict.fromkeys(fixed + [r["fixed"] for r in ranges if r.get("fixed")]))
    ids = list(dict.fromkeys(x.upper() for x in CVE_RE.findall(t))) + list(dict.fromkeys(x for x in GHSA_RE.findall(t)))
    vec = CVSS_VEC_RE.search(t)
    sc = CVSS_SCORE_RE.search(t)
    score = (sc.group(1) or sc.group(2)) if sc else ""
    parts = [RULE_MARK + "."]
    if ids:
        parts.append("Mã: " + ", ".join(ids[:4]) + ".")
    if product or pkg:
        parts.append(f"Sản phẩm: {' '.join(x for x in (vendor, product) if x) or pkg}" + (f" (gói {pkg}, {eco})" if pkg and eco else "") + ".")
    aff = [f"{r.introduced or '0'} tới {r.last_affected} (gồm)" if r.last_affected else f"{r.introduced or '0'} tới trước {r.fixed}"
           if r.fixed else ", ".join(r.versions) for r in rngs]
    if aff:
        parts.append("Phiên bản bị ảnh hưởng: " + "; ".join(aff[:4]) + ".")
    if fixed:
        parts.append("Bản vá: " + ", ".join(fixed[:4]) + ".")
    if vec or score:
        parts.append("CVSS: " + " ".join(x for x in (score, vec.group(0) if vec else "") if x) + ".")
    if len(parts) == 1:
        parts.append("Không tìm thấy mã lỗ hổng, sản phẩm hay phiên bản nào trong văn bản; cần người đọc trực tiếp.")
    parts.append("Điều kiện khai thác chưa được trích, cần người đọc.")
    return AdvisoryExtraction(vendor=vendor, product=product, package=pkg, ecosystem=eco, affected_ranges=rngs,
                              fixed_versions=fixed, exploit_conditions="", summary_vi=" ".join(parts))


def _extract_llm(text: str) -> AdvisoryExtraction | None:
    return llm.complete_json("advisory", ADV_SYSTEM, "Trích thông tin advisory.\n\nDỮ LIỆU:" + json.dumps({"text": text[:6000]}, ensure_ascii=False),
                             AdvisoryExtraction, max_tokens=800, max_wait=30)


def summarize_pending(db: Session, limit: int = 8) -> int:
    """Ưu tiên tóm tắt lỗ hổng đang đánh trúng tài sản, sau đó KEV mới nhất."""
    hit_ids = [r for r in db.scalars(select(Finding.vuln_id).where(Finding.kind == "exposure").distinct())]
    todo = list(db.scalars(select(Vulnerability).where(Vulnerability.id.in_(hit_ids), Vulnerability.summary_vi == "").limit(limit)))
    if len(todo) < limit:
        todo += list(db.scalars(select(Vulnerability).where(Vulnerability.kev.is_(True), Vulnerability.summary_vi == "")
                                .order_by(Vulnerability.kev_date_added.desc()).limit(limit - len(todo))))
    n = 0
    for v in todo:
        s = summarize(v)
        if s is None:
            break
        v.summary_vi = s
        n += 1
        for f in db.scalars(select(Finding).where(Finding.vuln_id == v.id, Finding.kind == "exposure")):
            f.explanation = s
    db.commit()
    return n
