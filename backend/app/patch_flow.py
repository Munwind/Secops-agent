"""Vòng đời vá lỗ hổng (exposure finding): giao vá, Dev/Test, CR, Production, quét lại xác minh, đóng.

Dữ liệu vòng đời lưu trong `Finding.data["patch"]` (không thêm cột). Trạng thái cũ `Finding.status`
(open / in_progress / resolved / accepted) vẫn được cập nhật song song để các màn hình và API cũ chạy như trước.

Quy trình bám định nghĩa quản lý bản vá của NIST SP 800-40 Rev.4: xác định, ưu tiên, lấy bản vá, cài đặt
và *xác minh việc cài đặt*. Vì vậy một mục chỉ được đóng sau khi quét lại SBOM của tài sản và không còn phiên bản lỗi.
Mức nghiêm trọng theo thang CVSS v3.1 của FIRST (intel/cvss.py), cộng thêm bối cảnh khai thác (KEV, PoC, RCE, 0-day).
"""
from __future__ import annotations

import copy
import ipaddress
import re
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset, AuditEntry, Finding, Vulnerability, utcnow

# ------------------------------------------------------------------ trạng thái
STATES: list[tuple[str, str]] = [
    ("new", "Mới"),
    ("assigned", "Đã giao"),
    ("dev_test", "Dev/Test"),
    ("wait_cr", "Chờ CR"),
    ("production", "Production"),
    ("wait_rescan", "Chờ quét lại"),
    ("closed", "Đã đóng"),
    ("mitigated", "Biện pháp tạm"),
    ("escalated_mm", "Chờ quản lý quyết"),
    ("risk_accepted", "Chấp nhận rủi ro"),
]
STATE_VI = dict(STATES)
ACTIVE = ("new", "assigned", "dev_test", "wait_cr", "production", "wait_rescan")  # đang chờ vá, tính hạn vá
PATCHING = ("assigned", "dev_test", "wait_cr", "production", "wait_rescan")

# trạng thái mới -> Finding.status cũ (giữ tương thích)
LEGACY = {"new": "open", "escalated_mm": "open", "closed": "resolved", "risk_accepted": "accepted",
          **{s: "in_progress" for s in PATCHING}, "mitigated": "in_progress"}

# chuyển trạng thái tuyến tính: action -> (từ các trạng thái, sang trạng thái, tier tối thiểu)
FLOW: dict[str, tuple[tuple[str, ...], str, int]] = {
    "start_dev": (("assigned",), "dev_test", 2),
    "request_cr": (("dev_test",), "wait_cr", 2),
    "deploy": (("wait_cr",), "production", 3),        # trưởng nhóm xác nhận CR đã duyệt và đã lên Production
    "request_rescan": (("production",), "wait_rescan", 2),
}
BACK = {"dev_test": "assigned", "wait_cr": "dev_test", "production": "dev_test", "wait_rescan": "production"}

MITIGATION_KINDS: dict[str, dict] = {
    "virtual_patch": {"vi": "Vá ảo (chặn payload ở lớp API)", "executes": True},
    "ip_block": {"vi": "Chặn IP nguồn tấn công", "executes": True},
    "ips": {"vi": "Chữ ký IPS", "executes": False},
    "firewall": {"vi": "Rule tường lửa", "executes": False},
    "endpoint": {"vi": "Chính sách bảo mật endpoint", "executes": False},
    "waf": {"vi": "Rule WAF", "executes": False},
}
REASON_CODES = {"incompatible": "Không tương thích", "no_fix": "Hãng chưa có bản vá", "business": "Lý do nghiệp vụ"}

_RCE = re.compile(r"remote code execution|\bRCE\b|arbitrary code|execute arbitrary|code injection|command injection|"
                  r"deserializ|JNDI|thực thi mã", re.I)
_URL = re.compile(r"^https?://\S{3,}$")
URGENT_DAYS = 7   # giả định của đội, cùng mốc với KEV_DAYS trong agents/exposure.py


class FlowError(Exception):
    """Lỗi nghiệp vụ; `code` là mã HTTP API sẽ trả."""

    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code = code


# ------------------------------------------------------------------ đọc / ghi dữ liệu vòng đời
def _now_iso() -> str:
    return utcnow().isoformat(timespec="seconds") + "Z"


def _iso(d: datetime | None) -> str | None:
    return d.isoformat(timespec="seconds") + "Z" if d else None


def _parse_day(s: str) -> datetime | None:
    try:
        return datetime.strptime((s or "")[:10], "%Y-%m-%d")
    except ValueError:
        return None


def _initial_state(status: str) -> str:
    return {"open": "new", "in_progress": "assigned", "resolved": "closed", "accepted": "risk_accepted"}.get(status, "new")


def get_patch(f: Finding) -> dict:
    """Bản sao dữ liệu vòng đời, đã đồng bộ với Finding.status nếu status bị đổi bởi API cũ (/decision)."""
    d = f.data or {}
    p = copy.deepcopy(d.get("patch") or {})
    if not p:
        p = {"state": _initial_state(f.status), "history": [], "mitigations": [], "synced_status": f.status}
        if f.status == "resolved":
            p["verified"] = False
        if f.status == "accepted":
            p["mm"] = {"status": "decided", "decision": "accept_risk", "until": d.get("accept_until"), "reason": d.get("accept_reason"),
                       "by": "", "at": None, "via": "legacy"}
        return p
    if p.get("synced_status") != f.status:  # trạng thái bị đổi qua nút quyết định cũ
        old = p.get("state")
        if f.status == "open":
            new = "new"
        elif f.status == "in_progress":
            new = old if old in PATCHING else "assigned"
        elif f.status == "resolved":
            new, p["verified"] = "closed", False
        elif f.status == "accepted":
            new = "risk_accepted"
            p["mm"] = {"status": "decided", "decision": "accept_risk", "until": d.get("accept_until"), "reason": d.get("accept_reason"),
                       "by": "", "at": None, "via": "legacy"}
        else:
            new = old
        if new != old:
            p.setdefault("history", []).append({"ts": _now_iso(), "actor": d.get("resolved_by") or d.get("assigned_by") or "",
                                                "action": "legacy", "from": old, "to": new,
                                                "note": f"Đổi qua nút quyết định cũ (status={f.status})"
                                                        + ("; đóng chưa qua quét lại xác minh" if new == "closed" else "")})
            p["state"] = new
        p["synced_status"] = f.status
    return p


def _save(f: Finding, p: dict) -> None:
    d = dict(f.data or {})
    f.status = LEGACY.get(p["state"], f.status)
    p["synced_status"] = f.status
    d["patch"] = p
    f.data = d


def _audit(db: Session, f: Finding, actor: str, action: str, text: str) -> None:
    db.add(AuditEntry(workspace_id=f.workspace_id, actor=actor, action=f"patch_{action}"[:40],
                      detail=f"Lỗ hổng #{f.id} {f.vuln_id} trong {f.package} {f.version}: {text}"[:4000]))


def _move(db: Session, f: Finding, p: dict, actor: str, action: str, to: str, note: str = "") -> None:
    frm = p.get("state")
    if to != frm:
        p["prev_state"] = frm
    p["state"] = to
    p.setdefault("history", []).append({"ts": _now_iso(), "actor": actor, "action": action, "from": frm, "to": to, "note": note})
    _save(f, p)
    arrow = f"{STATE_VI.get(frm, frm)} → {STATE_VI.get(to, to)}" if frm != to else STATE_VI.get(to, to)
    _audit(db, f, actor, action, arrow + (f". {note}" if note else ""))


# ------------------------------------------------------------------ bối cảnh khai thác và hạn vá
def exploit_context(f: Finding, v: Vulnerability | None, p: dict) -> dict:
    d = f.data or {}
    kev = bool(d.get("kev") or (v and v.kev))
    text = f"{(v.title if v else '') or ''} {(v.details if v else '') or ''} {f.explanation or ''}"
    rce = bool(_RCE.search(text))
    poc = p.get("poc") or None
    zero_day = not (f.fixed_version or "").strip()
    # khẩn: nghiêm trọng kèm RCE, PoC hoặc KEV; hoặc log cho thấy đang bị dò khai thác đúng CVE này
    urgent = (f.severity == "critical" and (rce or bool(poc) or kev)) or bool(d.get("exploit_seen"))
    return {"kev": kev, "kev_date_added": v.kev_date_added if v else "", "poc": poc, "rce": rce,
            "rce_source": "từ khóa trong mô tả advisory" if rce else "", "zero_day": zero_day,
            "exploit_seen": d.get("exploit_seen"), "urgent": urgent}


def sla_due(f: Finding, ctx: dict) -> datetime | None:
    """Hạn vá theo chính sách; 0-day (hãng chưa có bản vá) không có hạn vá, thay bằng theo dõi + biện pháp tạm."""
    if ctx["zero_day"]:
        return None
    due = f.due_date
    if ctx["urgent"]:
        cap = (f.first_seen or f.created_at or utcnow()) + timedelta(days=URGENT_DAYS)
        due = min(due, cap) if due else cap
    return due


def view(db: Session, f: Finding, v: Vulnerability | None = None) -> dict:
    p = get_patch(f)
    v = v if v is not None else (db.get(Vulnerability, f.vuln_id) if f.vuln_id else None)
    ctx = exploit_context(f, v, p)
    due = _parse_day(p["due"]) if p.get("due") else sla_due(f, ctx)
    if ctx["zero_day"] and not p.get("due"):
        due = None
    now = utcnow()
    overdue = bool(due and due < now and p["state"] in ACTIVE)
    mm = p.get("mm") or None
    accept_expired = bool(p["state"] == "risk_accepted" and mm and mm.get("until") and (_parse_day(mm["until"]) or now) < now)
    return {"state": p["state"], "state_vi": STATE_VI.get(p["state"], p["state"]), "prev_state": p.get("prev_state"),
            "owner": p.get("owner", ""), "impact": p.get("impact", ""), "compat": p.get("compat", ""),
            "due": _iso(due), "days_left": (due - now).days if due else None, "overdue": overdue,
            "cr": p.get("cr"), "cannot_patch": p.get("cannot_patch"), "mitigations": p.get("mitigations", []),
            "mm": mm, "accept_expired": accept_expired, "last_scan": p.get("last_scan"),
            "verified": p.get("verified", p["state"] == "closed"), "history": p.get("history", [])[-50:],
            "exploit": ctx, "vendor_watch": ctx["zero_day"] and p["state"] not in ("closed",)}


# ------------------------------------------------------------------ hành động
def _need_tier(tier: int, need: int) -> None:
    if tier < need:
        raise FlowError(403, "Cần quyền Quản lý ATTT" if need >= 3 else "Cần quyền Đội điều tra trở lên")


def assign(db: Session, f: Finding, actor: str, tier: int, owner: str, due: str = "", impact: str = "", compat: str = "",
           note: str = "", action: str = "assign") -> None:
    _need_tier(tier, 2)
    p = get_patch(f)
    allowed = ("new", "assigned", "mitigated") if action == "assign" else ("escalated_mm",)
    if p["state"] not in allowed:
        raise FlowError(409, f"Không giao vá được khi đang ở trạng thái {STATE_VI.get(p['state'])}")
    v = db.get(Vulnerability, f.vuln_id) if f.vuln_id else None
    ctx = exploit_context(f, v, p)
    if ctx["zero_day"]:
        raise FlowError(409, "Hãng chưa có bản vá (0-day): không giao vá được. Ghi biện pháp tạm và theo dõi bản vá của hãng; "
                             "khi quét lại thấy có bản vá thì mới giao.")
    if len(owner.strip()) < 2:
        raise FlowError(422, "Cần ghi người/nhóm phụ trách ứng dụng (app owner)")
    policy = sla_due(f, ctx)
    if due:
        d = _parse_day(due)
        if not d:
            raise FlowError(422, "Hạn vá phải theo dạng YYYY-MM-DD")
        if policy and d.date() > policy.date() and tier < 3:
            raise FlowError(403, f"Hạn vá muộn hơn hạn theo chính sách ({policy.date().isoformat()}): cần trưởng nhóm đặt")
    else:
        d = policy
    p["owner"], p["due"] = owner.strip()[:120], d.date().isoformat() if d else None
    if impact:
        p["impact"] = impact.strip()[:500]
    if compat:
        p["compat"] = compat.strip()[:500]
    text = f"Giao {p['owner']}, hạn {p['due']}" + (f". {note.strip()}" if note.strip() else "")
    _move(db, f, p, actor, action, "assigned", text)


def step(db: Session, f: Finding, actor: str, tier: int, action: str, *, note: str = "", impact: str = "", compat: str = "",
         cr_id: str = "", cr_link: str = "", window_start: str = "", window_end: str = "") -> None:
    p = get_patch(f)
    if action == "back":
        _need_tier(tier, 2)
        if p["state"] not in BACK:
            raise FlowError(409, f"Không lùi được từ trạng thái {STATE_VI.get(p['state'])}")
        if len(note.strip()) < 3:
            raise FlowError(422, "Lùi trạng thái phải ghi lý do (vd: test lỗi, CR bị từ chối, rollback)")
        _move(db, f, p, actor, "back", BACK[p["state"]], note.strip())
        return
    if action == "close":
        _need_tier(tier, 2)
        ls = p.get("last_scan") or {}
        if p["state"] != "wait_rescan" or ls.get("result") != "fixed":
            raise FlowError(409, "Chỉ đóng được sau khi quét lại xác minh không còn phiên bản lỗi (bấm Quét lại)")
        p["verified"] = True
        _move(db, f, p, actor, "close", "closed", note.strip())
        return
    if action == "update":
        _need_tier(tier, 2)
        changed = []
        for k, val in (("impact", impact), ("compat", compat)):
            if val.strip():
                p[k] = val.strip()[:500]
                changed.append(k)
        if not changed and not note.strip():
            raise FlowError(422, "Không có gì để cập nhật")
        _move(db, f, p, actor, "update", p["state"], "Cập nhật " + ", ".join({"impact": "ảnh hưởng vận hành", "compat": "tương thích"}[c] for c in changed)
              + (f". {note.strip()}" if note.strip() else ""))
        return
    if action not in FLOW:
        raise FlowError(400, "Hành động không hợp lệ")
    frm, to, need = FLOW[action]
    _need_tier(tier, need)
    if p["state"] not in frm:
        raise FlowError(409, f"Không thực hiện được khi đang ở trạng thái {STATE_VI.get(p['state'])}")
    if impact.strip():
        p["impact"] = impact.strip()[:500]
    if compat.strip():
        p["compat"] = compat.strip()[:500]
    text = note.strip()
    if action == "request_cr":
        if len(cr_id.strip()) < 2:
            raise FlowError(422, "Cần mã change request (CR)")
        if cr_link and not _URL.match(cr_link.strip()):
            raise FlowError(422, "Link CR phải là http(s)")
        ws_, we_ = _parse_day(window_start), _parse_day(window_end)
        if not ws_:
            raise FlowError(422, "Cần ngày bắt đầu cửa sổ triển khai (YYYY-MM-DD)")
        if we_ and we_ < ws_:
            raise FlowError(422, "Ngày kết thúc cửa sổ phải sau ngày bắt đầu")
        p["cr"] = {"id": cr_id.strip()[:80], "link": cr_link.strip()[:300], "window_start": ws_.date().isoformat(),
                   "window_end": we_.date().isoformat() if we_ else ""}
        text = f"CR {p['cr']['id']}, cửa sổ {p['cr']['window_start']}" + (f" đến {p['cr']['window_end']}" if we_ else "") + (f". {text}" if text else "")
    _move(db, f, p, actor, action, to, text)


def _asset_component(asset: Asset, f: Finding) -> dict | None:
    from .intel.sync import norm_pkg

    eco = ((f.data or {}).get("ecosystem") or "").lower()
    target = norm_pkg(eco, f.package)
    for c in asset.components or []:
        if c.get("name") == f.package or (c.get("ecosystem", "").lower() == eco and norm_pkg(eco, c.get("name", "")) == target):
            return c
    return None


def rescan(db: Session, f: Finding, actor: str, tier: int) -> dict:
    """Quét lại tài sản theo SBOM đang giữ. Ở 'Chờ quét lại': hết phiên bản lỗi thì đóng, còn thì quay về trạng thái trước."""
    from .agents.exposure import due_date, scan_assets
    from .intel.sync import match_components
    from .intel.versions import best_fix

    _need_tier(tier, 2)
    p = get_patch(f)
    asset = db.get(Asset, f.asset_id) if f.asset_id else None
    v = db.get(Vulnerability, f.vuln_id) if f.vuln_id else None
    result, found = "fixed", ""
    new_findings: list[int] = []
    fix_now = ""
    if not asset or asset.workspace_id != f.workspace_id:
        result = "asset_missing"
    else:
        comp = _asset_component(asset, f)
        if comp:
            found = comp.get("version", "")
            hits = [x for x in match_components(db, [comp]) if x[1].id == f.vuln_id]
            if hits:
                result = "still_vulnerable"
                fix_now = best_fix(found, hits[0][2])
        new_findings = [x.id for x in scan_assets(db, f.workspace_id, [asset], online=False, ai_top=0)]
    scan = {"at": _now_iso(), "by": actor, "result": result, "version_found": found, "sbom_upload_id": asset.upload_id if asset else None,
            "new_findings": new_findings}
    p["last_scan"] = scan
    vendor_note = ""
    if result == "still_vulnerable" and fix_now and not (f.fixed_version or "").strip():
        f.fixed_version = fix_now  # hãng đã ra bản vá: hết 0-day, có hạn vá
        if v:
            f.due_date = due_date(v, utcnow())
        vendor_note = f" Hãng đã có bản vá {fix_now}: có thể giao vá."
    state = p["state"]
    if result == "fixed":
        txt = f"Quét lại: không còn {f.package} bản lỗi" + (f" (đang chạy {found})" if found else " (đã gỡ thư viện)")
    elif result == "still_vulnerable":
        txt = f"Quét lại: vẫn còn {f.package} {found} bị ảnh hưởng"
    else:
        txt = "Quét lại: không tìm thấy tài sản"
    if new_findings:
        txt += f". Phát hiện mới trên tài sản: {len(new_findings)}"
    if state == "wait_rescan":
        if result == "fixed":
            p["verified"] = True
            _move(db, f, p, actor, "rescan", "closed", txt + ". Đóng sau xác minh")
        else:
            back = p.get("prev_state") if p.get("prev_state") in PATCHING else "production"
            _move(db, f, p, actor, "rescan", back, txt + ". Chưa đóng được, quay về trạng thái trước" + vendor_note)
    else:
        _move(db, f, p, actor, "rescan", state, txt + ". Chỉ ghi nhận, không đổi trạng thái" + vendor_note)
    return scan


def _sig_cve(f: Finding, v: Vulnerability | None) -> str:
    from .agents.detect import EXPLOIT_SIGS

    ids = {f.vuln_id, *((v.aliases or []) if v else [])}
    for _, _, cve in EXPLOIT_SIGS:
        if cve and cve in ids:
            return cve
    return ""


def _execute_mitigation(db: Session, f: Finding, m: dict, actor: str) -> str:
    """Chỉ vá ảo và chặn IP chạy thật trong môi trường mẫu; dùng lại cơ chế phòng ngừa có sẵn (actions.execute)."""
    from .actions import execute
    from .models import ActionProposal, PreventionPolicy

    if m["kind"] == "virtual_patch":
        p = ActionProposal(workspace_id=f.workspace_id, action="enable_virtual_patch", target=m["target"], decided_by=actor,
                           reason=f"Biện pháp tạm cho lỗ hổng #{f.id}")
        res = execute(db, p)
        db.flush()
        pol = db.scalar(select(PreventionPolicy).where(PreventionPolicy.workspace_id == f.workspace_id,
                                                       PreventionPolicy.kind == "virtual_patch", PreventionPolicy.target == m["target"]))
        m["policy_id"] = pol.id if pol else None
        return res
    res = []
    for ip in m["target"].split(","):
        p = ActionProposal(workspace_id=f.workspace_id, action="block_ip", target=ip.strip(), decided_by=actor,
                           reason=f"Biện pháp tạm cho lỗ hổng #{f.id} ({f.vuln_id})")
        res.append(execute(db, p))
    return "; ".join(res)


def _build_mitigation(f: Finding, v: Vulnerability | None, raw: dict, actor: str) -> dict:
    kind = (raw.get("kind") or "").strip()
    if kind not in MITIGATION_KINDS:
        raise FlowError(422, f"Biện pháp không hợp lệ: {kind}")
    m = {"kind": kind, "kind_vi": MITIGATION_KINDS[kind]["vi"], "executes": MITIGATION_KINDS[kind]["executes"],
         "owner": (raw.get("owner") or "").strip()[:120], "evidence": (raw.get("evidence") or "").strip()[:300],
         "note": (raw.get("note") or "").strip()[:300], "by": actor, "at": _now_iso(), "target": ""}
    if kind == "virtual_patch":
        cve = _sig_cve(f, v)
        if not cve:
            raise FlowError(422, f"{f.vuln_id} chưa có chữ ký vá ảo trong môi trường mẫu (chỉ có Log4Shell, Spring4Shell). "
                                 "Chọn WAF hoặc IPS và ghi nhận thủ công.")
        m["target"] = cve
    elif kind == "ip_block":
        ips = [x.strip() for x in str(raw.get("target") or "").replace(";", ",").split(",") if x.strip()]
        if not ips or len(ips) > 20:
            raise FlowError(422, "Chặn IP cần 1 đến 20 địa chỉ IP, cách nhau dấu phẩy")
        for ip in ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise FlowError(422, f"IP không hợp lệ: {ip}")
        m["target"] = ",".join(ips)
    else:
        if len(m["owner"]) < 2:
            raise FlowError(422, f"{m['kind_vi']}: cần người/nhóm chịu trách nhiệm triển khai")
        if not _URL.match(m["evidence"]):
            raise FlowError(422, f"{m['kind_vi']}: cần link bằng chứng http(s) (ticket, ảnh cấu hình, change log)")
        m["target"] = (raw.get("target") or "").strip()[:200]
    return m


def cannot_patch(db: Session, f: Finding, actor: str, tier: int, reason_code: str, reason: str, mitigations: list[dict]) -> dict:
    """Không vá được: ghi lý do và biện pháp tạm. Không chọn biện pháp nào thì chuyển quản lý (MM) quyết."""
    _need_tier(tier, 2)
    p = get_patch(f)
    if p["state"] in ("closed", "risk_accepted"):
        raise FlowError(409, f"Mục đang ở trạng thái {STATE_VI.get(p['state'])}: mở lại trước")
    if reason_code not in REASON_CODES:
        raise FlowError(422, "Lý do phải là incompatible, no_fix hoặc business")
    if len(reason.strip()) < 5:
        raise FlowError(422, "Cần ghi rõ lý do không vá được")
    v = db.get(Vulnerability, f.vuln_id) if f.vuln_id else None
    built = [_build_mitigation(f, v, m, actor) for m in mitigations[:6]]
    executed = []
    for m in built:
        if m["executes"]:
            if tier >= 3:
                m["result"], m["status"] = _execute_mitigation(db, f, m, actor), "active"
                executed.append(m["result"])
            else:
                m["status"] = "pending_approval"
        else:
            m["status"] = "recorded"
    p["cannot_patch"] = {"reason_code": reason_code, "reason_vi": REASON_CODES[reason_code], "reason": reason.strip()[:500],
                         "by": actor, "at": _now_iso()}
    p["mitigations"] = (p.get("mitigations") or []) + built
    if p["mitigations"]:
        if (p.get("mm") or {}).get("status") == "pending":
            p["mm"] = {**p["mm"], "status": "superseded"}
        names = ", ".join(f"{m['kind_vi']} ({ {'active': 'đã bật', 'pending_approval': 'chờ Quản lý ATTT bật', 'recorded': 'ghi nhận thủ công'}[m['status']]})" for m in built)
        _move(db, f, p, actor, "cannot_patch", "mitigated", f"{REASON_CODES[reason_code]}: {reason.strip()}. Biện pháp tạm: {names or 'giữ biện pháp đã có'}")
    else:
        p["mm"] = {"status": "pending", "requested_by": actor, "requested_at": _now_iso()}
        _move(db, f, p, actor, "escalate_mm", "escalated_mm",
              f"{REASON_CODES[reason_code]}: {reason.strip()}. Không có biện pháp tạm: chuyển Quản lý ATTT quyết")
    return {"executed": executed}


def apply_mitigation(db: Session, f: Finding, actor: str, tier: int, idx: int) -> str:
    _need_tier(tier, 3)
    p = get_patch(f)
    ms = p.get("mitigations") or []
    if not (0 <= idx < len(ms)):
        raise FlowError(404, "Không có biện pháp này")
    m = ms[idx]
    if m.get("status") != "pending_approval":
        raise FlowError(409, "Biện pháp không ở trạng thái chờ bật")
    m["result"] = _execute_mitigation(db, f, m, actor)
    m["status"], m["approved_by"], m["approved_at"] = "active", actor, _now_iso()
    _move(db, f, p, actor, "apply_mitigation", p["state"], f"Bật {m['kind_vi']} {m['target']}: {m['result']}")
    return m["result"]


def mm_decision(db: Session, f: Finding, actor: str, tier: int, decision: str, reason: str = "", until: str = "",
                owner: str = "", due: str = "") -> None:
    _need_tier(tier, 3)
    p = get_patch(f)
    if p["state"] != "escalated_mm":
        raise FlowError(409, "Mục không chờ quản lý quyết")
    if decision == "accept_risk":
        if len(reason.strip()) < 5:
            raise FlowError(422, "Chấp nhận rủi ro phải ghi lý do")
        u = _parse_day(until)
        now = utcnow()
        if not u or not (now < u <= now + timedelta(days=90)):
            raise FlowError(422, "Hạn chấp nhận rủi ro phải trong vòng 90 ngày tới (YYYY-MM-DD)")
        v = db.get(Vulnerability, f.vuln_id) if f.vuln_id else None
        if exploit_context(f, v, p)["kev"] and u > now + timedelta(days=30):
            raise FlowError(422, "Lỗ hổng đang bị khai thác (KEV) chỉ được chấp nhận rủi ro tối đa 30 ngày")
        p["mm"] = {**(p.get("mm") or {}), "status": "decided", "decision": "accept_risk", "until": u.date().isoformat(),
                   "reason": reason.strip()[:500], "by": actor, "at": _now_iso()}
        d = dict(f.data or {})
        d["accept_until"], d["accept_reason"] = p["mm"]["until"], p["mm"]["reason"]  # để màn hình/API cũ đọc được
        f.data = d
        _move(db, f, p, actor, "mm_accept_risk", "risk_accepted", f"Quản lý chấp nhận rủi ro đến {p['mm']['until']}. Lý do: {p['mm']['reason']}")
    elif decision == "force_patch":
        p["mm"] = {**(p.get("mm") or {}), "status": "decided", "decision": "force_patch", "reason": reason.strip()[:500],
                   "by": actor, "at": _now_iso()}
        _save(f, p)
        assign(db, f, actor, tier, owner, due, note=("Quản lý yêu cầu bắt buộc vá. " + reason.strip()).strip(), action="mm_force_patch")
    else:
        raise FlowError(400, "Quyết định phải là accept_risk hoặc force_patch")


def reopen(db: Session, f: Finding, actor: str, tier: int, note: str) -> None:
    _need_tier(tier, 3)
    p = get_patch(f)
    if p["state"] not in ("closed", "risk_accepted", "mitigated"):
        raise FlowError(409, "Chỉ mở lại mục đã đóng, đã chấp nhận rủi ro hoặc đang dùng biện pháp tạm")
    if len(note.strip()) < 3:
        raise FlowError(422, "Mở lại phải ghi lý do")
    p["verified"] = False
    _move(db, f, p, actor, "reopen", "new", note.strip())


def set_poc(db: Session, f: Finding, actor: str, tier: int, url: str, note: str = "") -> None:
    """Đánh dấu có PoC công khai: dữ liệu KEV/OSV không có trường PoC tin cậy nên chuyên viên đặt tay, kèm link nguồn."""
    p = get_patch(f)
    if not url:
        _need_tier(tier, 2)
        if not p.get("poc"):
            raise FlowError(409, "Chưa đánh dấu PoC")
        p["poc"] = None
        _move(db, f, p, actor, "poc_clear", p["state"], note.strip() or "Bỏ đánh dấu PoC")
        return
    if not _URL.match(url.strip()):
        raise FlowError(422, "Link PoC phải là http(s)")
    p["poc"] = {"url": url.strip()[:300], "note": note.strip()[:300], "by": actor, "at": _now_iso()}
    _move(db, f, p, actor, "poc_flag", p["state"], f"Đánh dấu có PoC công khai: {p['poc']['url']}")


def add_note(db: Session, f: Finding, actor: str, note: str) -> None:
    if len(note.strip()) < 3:
        raise FlowError(422, "Ghi chú quá ngắn")
    p = get_patch(f)
    _move(db, f, p, actor, "note", p["state"], note.strip()[:500])


# ------------------------------------------------------------------ tổng hợp SLA
def sla(db: Session, ws: str) -> dict:
    fs = list(db.scalars(select(Finding).where(Finding.workspace_id == ws, Finding.kind == "exposure")))
    vulns = {v.id: v for v in db.scalars(select(Vulnerability).where(Vulnerability.id.in_({f.vuln_id for f in fs} or {""})))}
    by_state = {s: {"total": 0, "overdue": 0} for s, _ in STATES}
    wait_cr, wait_rescan, overdue, mm, expired, zero_day = [], [], [], [], [], []
    for f in fs:
        vw = view(db, f, vulns.get(f.vuln_id))
        st = vw["state"]
        by_state.setdefault(st, {"total": 0, "overdue": 0})
        by_state[st]["total"] += 1
        item = {"id": f.id, "vuln_id": f.vuln_id, "package": f.package, "version": f.version, "state": st, "state_vi": vw["state_vi"],
                "owner": vw["owner"], "due": vw["due"], "days_left": vw["days_left"], "score": f.score}
        if vw["overdue"]:
            by_state[st]["overdue"] += 1
            overdue.append(item)
        if st == "wait_cr":
            wait_cr.append({**item, "cr": vw["cr"]})
        if st == "wait_rescan":
            wait_rescan.append(item)
        if st == "escalated_mm":
            mm.append(item)
        if vw["accept_expired"]:
            expired.append(item)
        if vw["exploit"]["zero_day"] and st not in ("closed",):
            zero_day.append({**item, "mitigations": len(vw["mitigations"])})
    key = lambda x: (x["days_left"] if x["days_left"] is not None else 10**6)  # noqa: E731
    return {"by_state": [{"state": s, "state_vi": STATE_VI[s], **by_state[s]} for s, _ in STATES],
            "overdue": sorted(overdue, key=key), "wait_cr": sorted(wait_cr, key=key), "wait_rescan": sorted(wait_rescan, key=key),
            "escalated_mm": mm, "accept_expired": expired, "zero_day": zero_day}
