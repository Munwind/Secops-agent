"""Orchestrator: gộp phát hiện thành sự cố, chấm rủi ro, suy luận chuỗi tấn công, đề xuất hành động.

Agent KHÔNG tự thực thi đề xuất nào; chỉ tạo ActionProposal chờ trưởng nhóm ATTT duyệt.
"""
from __future__ import annotations

import json
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..llm.client import llm
from ..llm.fake import _incident as fallback_plan
from ..models import ActionProposal, Asset, Finding, Incident, utcnow
from ..schemas import ACTION_TYPES, POLICY_KIND, PREVENTIVE, IncidentAnalysis

WINDOW = timedelta(minutes=10)
# Hành động được phép theo loại tấn công (nghiệp vụ ví). Ví dụ: dò mật khẩu không khóa tài khoản nạn nhân,
# vì kẻ tấn công chưa vào được và khóa hàng loạt sẽ chặn khách thật (đúng mục tiêu của kẻ tấn công).
ALLOWED_ACTIONS = {
    "brute_force": {"block_ip", "enable_login_throttle"},
    "ipn_forgery": {"block_ip", "notify_merchant"},
    "idor_enumeration": {"revoke_sessions", "block_ip", "lock_account"},
    "account_takeover": {"lock_account", "notify_user", "block_ip", "revoke_sessions", "enable_beneficiary_cooldown"},
    "exploit_attempt": {"block_ip", "enable_virtual_patch"},
    "money_mule": {"block_recipient", "notify_user"},
    "session_hijack": {"revoke_sessions", "block_ip", "notify_user", "lock_account"},
    "otp_abuse": {"revoke_sessions", "notify_user", "block_ip", "lock_account"},
    "api_abuse": {"block_ip"},
    "admin_abuse": {"revoke_sessions", "block_ip", "lock_account"},
    # hạ tầng mẫu: chỉ thực thi trên AD mẫu / EDR mẫu (actions.py), không bao giờ trên hệ thống thật
    "kerberoasting": {"disable_ad_account", "reset_ad_password"},
    "dcsync": {"disable_ad_account", "isolate_host", "reset_krbtgt"},
    "ticket_forgery": {"reset_krbtgt", "isolate_host", "disable_ad_account"},
    "ransomware": {"isolate_host", "disable_ad_account"},
    "suspicious": {"block_ip"},
}
INFRA_TYPES = {"kerberoasting", "dcsync", "ticket_forgery", "ransomware"}
# Đề xuất tất định cho sự cố hạ tầng: (hành động, khóa entities chứa đối tượng, số đối tượng tối đa, lý do)
INFRA_PLAN = {
    "kerberoasting": [("disable_ad_account", "ad_accounts", 2, "Vô hiệu tạm tài khoản vừa xin hàng loạt vé dịch vụ, vì nhiều khả năng tài khoản này đang bị kẻ tấn công dùng."),
                      ("reset_ad_password", "services", 6, "Đặt lại mật khẩu dài, ngẫu nhiên cho tài khoản dịch vụ bị xin vé: vé đã lấy ra không còn bẻ được thành mật khẩu đang dùng (MITRE M1027).")],
    "dcsync": [("disable_ad_account", "ad_accounts", 2, "Vô hiệu tài khoản đã dùng quyền sao chép thư mục từ máy không phải DC; rà lại ai được cấp quyền này (MITRE M1026)."),
               ("isolate_host", "hosts", 2, "Cô lập máy đã gửi yêu cầu sao chép thư mục để chặn kẻ tấn công dùng tiếp mã băm vừa lấy."),
               ("reset_krbtgt", "krbtgt", 1, "Đổi khóa krbtgt (làm hai lần theo khuyến nghị) vì mã băm krbtgt có thể đã bị lấy, kẻ tấn công tạo được vé giả.")],
    "ticket_forgery": [("reset_krbtgt", "krbtgt", 1, "Đổi khóa krbtgt để vé TGT tự tạo không còn được DC chấp nhận."),
                       ("isolate_host", "hosts", 2, "Cô lập máy đã trình vé giả và máy đích vừa bị đăng nhập bằng vé đó.")],
    "ransomware": [("isolate_host", "hosts", 2, "Cô lập máy chủ đang bị mã hóa tệp để chặn lan sang máy khác và giữ hiện trường."),
                   ("disable_ad_account", "ad_accounts", 2, "Vô hiệu tài khoản chạy tiến trình mã hóa tệp.")],
}
SEV_BASE = {"low": 25, "medium": 45, "high": 65, "critical": 80}
NEEDS_VALIDATION_RISK = 30
SEV_VI = {"low": "thấp (25)", "medium": "trung bình (45)", "high": "cao (65)", "critical": "nghiêm trọng (80)"}
PAYMENT_TYPES = {"ipn_forgery", "account_takeover", "idor_enumeration", "money_mule", "session_hijack", "otp_abuse"}
ACTION_TARGET = {"block_recipient": "accounts", "enable_virtual_patch": "vulns", "enable_login_throttle": "all", "enable_beneficiary_cooldown": "all",
                 "block_ip": "ips", "lock_account": "users", "revoke_sessions": "users", "notify_user": "users",
                 "notify_merchant": "merchants", "disable_ad_account": "ad_accounts", "reset_ad_password": "services", "isolate_host": "hosts",
                 "reset_krbtgt": "krbtgt"}
ACTION_VI = {"block_recipient": "Tạm chặn nhận tiền vào tài khoản", "enable_virtual_patch": "Bật vá ảo cho", "enable_login_throttle": "Bật siết đăng nhập theo IP",
             "enable_beneficiary_cooldown": "Bật thời gian chờ với người thụ hưởng mới", "block_ip": "Chặn IP", "lock_account": "Khóa tạm tài khoản", "revoke_sessions": "Vô hiệu phiên",
             "notify_user": "Gửi cảnh báo người dùng", "notify_merchant": "Báo merchant",
             "disable_ad_account": "Vô hiệu tài khoản AD (miền mẫu)", "reset_ad_password": "Đặt lại mật khẩu tài khoản AD (miền mẫu)",
             "isolate_host": "Cô lập máy bằng EDR (máy mẫu)", "reset_krbtgt": "Đổi khóa krbtgt (miền mẫu)"}

SYSTEM = """Bạn là Orchestrator của đội SOC ví điện tử. Bạn nhận một sự cố gồm nhiều phát hiện từ các agent.
Hãy: (1) đặt tiêu đề ngắn tiếng Việt; (2) tóm tắt sự cố 2-4 câu tiếng Việt cho trưởng nhóm ATTT; (3) suy luận chuỗi tấn công
(attack_chain, ví dụ "Dò mật khẩu → Chiếm tài khoản → Chuyển tiền"); (4) đề xuất 1-3 hành động, CHỈ chọn trong:
block_ip (target là IP), lock_account (target là username), revoke_sessions (username), notify_user (username),
notify_merchant (mã merchant), block_recipient (số tài khoản nhận trong entities.accounts). target phải lấy đúng từ entities. Mỗi hành động có lý do cụ thể và evidence_ids lấy từ dữ liệu.
risk_adjust: -5..10 để điều chỉnh điểm rủi ro nếu có lý do. Bạn không tự thực thi hành động.
QUY TẮC CHỐNG NÓI QUÁ:
- Chỉ mô tả những gì có trong findings. Không thêm bước tấn công không có finding tương ứng.
- related_vulns là lỗ hổng ĐANG TỒN TẠI trên tài sản. Chỉ khi có phát hiện exploit_attempt với CVE trùng thì mới được viết "đang bị dò khai thác"; dò khai thác KHÔNG có nghĩa là đã khai thác thành công.
- Không tự diễn giải mã kỹ thuật ATT&CK (chỉ ghi mã, ví dụ T1078). Dùng "kẻ tấn công" thay cho "attacker", "máy giả lập" thay cho "emulator".
- Viết tiếng Việt tự nhiên cho trưởng nhóm ATTT, không dùng tên trường nội bộ (như emulator_device, R-ATO, transfer_ratio) và không dùng tiếng Anh khi có từ tiếng Việt."""


TYPE_VI = {"exploit_attempt": "Dò khai thác lỗ hổng", "brute_force": "Dò mật khẩu", "ipn_forgery": "Giả mạo IPN", "idor_enumeration": "Dò mã giao dịch",
           "account_takeover": "Chiếm tài khoản", "money_mule": "Tài khoản nhận tiền đáng ngờ",
           "session_hijack": "Phiên đăng nhập bị đánh cắp", "otp_abuse": "Dò hoặc dội mã OTP", "api_abuse": "Lạm dụng tần suất API", "admin_abuse": "Truy cập bất thường trang quản trị",
           "kerberoasting": "Kerberoasting tài khoản dịch vụ", "dcsync": "DCSync (sao chép thư mục trái phép)", "ticket_forgery": "Vé Kerberos tự tạo",
           "ransomware": "Mã hóa dữ liệu đòi tiền", "suspicious": "Hoạt động đáng ngờ"}
from .wording import clean as _clean, vn_time  # noqa: E402


# khóa dùng để nối phát hiện vào cùng sự cố: IP, tài khoản ví, merchant, số tài khoản nhận, máy (hạ tầng mẫu), tài khoản AD.
# "services" (tài khoản dịch vụ bị xin vé) chỉ để đề xuất đặt lại mật khẩu, không dùng để nối vì nhiều người dùng chung dịch vụ.
LINK_KEYS = ("ips", "users", "merchants", "accounts", "hosts", "ad_accounts")


def _union(a: dict, b: dict) -> dict:
    out = {}
    for k in LINK_KEYS + ("services",):
        v = sorted(set(a.get(k, [])) | set(b.get(k, [])))[:30]
        if v or k in ("ips", "users", "merchants"):
            out[k] = v
    return out


def _overlap(a: dict, b: dict) -> bool:
    for k in LINK_KEYS:
        if set(a.get(k, [])) & set(b.get(k, [])):
            return True
    return False


def correlate(db: Session, ws_id: str, findings: list[Finding], *, use_llm: bool = True) -> list[Incident]:
    touched: dict[int, Incident] = {}
    for f in findings:
        if f.kind != "anomaly" or f.status != "open":
            continue
        if f.incident_id:
            inc = db.get(Incident, f.incident_id)
            if inc:
                inc.entities = _union(inc.entities or {}, f.entities or {})
                touched[inc.id] = inc
            continue
        q = select(Incident).where(Incident.workspace_id == ws_id, Incident.status == "open")
        q = q.where(Incident.upload_id == f.upload_id) if f.upload_id else q.where(Incident.upload_id.is_(None))
        cands = [i for i in db.scalars(q) if i.last_seen and f.first_seen and i.last_seen >= f.first_seen - WINDOW
                 and _overlap(i.entities or {}, f.entities or {})]
        inc = cands[0] if cands else None
        if inc is None:
            inc = Incident(workspace_id=ws_id, title=f.title, entities=f.entities or {}, first_seen=f.first_seen,
                           last_seen=f.last_seen, source="upload" if f.upload_id else "live", upload_id=f.upload_id)
            db.add(inc)
            db.flush()
        else:
            inc.entities = _union(inc.entities or {}, f.entities or {})
        f.incident_id = inc.id
        touched[inc.id] = inc
    db.flush()
    for inc in touched.values():
        analyze(db, inc, use_llm=use_llm)
    return list(touched.values())


def _related_vulns(db: Session, ws_id: str, types: set[str]) -> list[str]:
    if not types & (PAYMENT_TYPES | {"brute_force"}):
        return []
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.workspace_id == ws_id, Asset.source == "sample"))}
    want = [a.id for a in assets.values() if a.internet_facing and (a.payment_flow or "brute_force" in types)]
    q = select(Finding).where(Finding.workspace_id == ws_id, Finding.kind == "exposure", Finding.asset_id.in_(want)).order_by(Finding.score.desc()).limit(3)
    return [f.vuln_id for f in db.scalars(q)]


def _preventive_plan(types: set[str], exploited: list[str]) -> list:
    """Biện pháp phòng ngừa đề xuất kèm (tất định), để cùng kiểu tấn công lần sau bị chặn từ đầu."""
    from ..schemas import ActionProposal as AP

    out = []
    for cve in exploited[:2]:
        out.append(AP(action="enable_virtual_patch", target=cve,
                      reason=f"Chặn payload khai thác {cve} ngay tại lớp API trong lúc chờ vá thật (MITRE M1050 Exploit Protection)."))
    if "brute_force" in types:
        out.append(AP(action="enable_login_throttle", target="all",
                      reason="Tự khóa tạm đăng nhập từ IP sai quá 10 lần trong 5 phút, chống dò mật khẩu (MITRE M1036, OWASP API2:2023)."))
    if "account_takeover" in types:
        out.append(AP(action="enable_beneficiary_cooldown", target="all",
                      reason="Chặn chuyển trên 2 triệu đồng tới người thụ hưởng vừa thêm trong 30 phút, chống rút tiền nhanh sau khi chiếm tài khoản (MITRE T1657 M1018)."))
    return out


def _exploited_vulns(db: Session, ws_id: str, fs: list[Finding]) -> list[str]:
    """CVE trong payload khai thác mà tài sản của workspace đang dính: đánh dấu lỗ hổng 'đang bị dò khai thác'."""
    cves = {c for f in fs if f.attack_type == "exploit_attempt" for c in ((f.data or {}).get("features") or {}).get("cves", [])}
    if not cves:
        return []
    hit = []
    for e in db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.kind == "exposure", Finding.vuln_id.in_(list(cves)))):
        d = dict(e.data or {})
        if not d.get("exploit_seen"):
            d["exploit_seen"] = utcnow().isoformat() + "Z"
            e.data = d
        hit.append(e.vuln_id)
    return sorted(set(hit))


def analyze(db: Session, inc: Incident, *, use_llm: bool = True) -> None:
    from .. import telemetry

    with telemetry.scope(inc.workspace_id, f"incident:{inc.id}"):
        _analyze(db, inc, use_llm=use_llm)


def _analyze(db: Session, inc: Incident, *, use_llm: bool = True) -> None:
    fs = list(db.scalars(select(Finding).where(Finding.incident_id == inc.id).order_by(Finding.first_seen)))
    if not fs:
        return
    types = {f.attack_type for f in fs}
    techs = {f.technique for f in fs if f.technique}
    if types & {"account_takeover", "ipn_forgery"}:
        techs.add("T1657")  # Financial Theft: tác động tài chính của chiếm tài khoản + chuyển tiền, IPN giả
    if any(f.attack_type == "ransomware" and ((f.data or {}).get("features") or {}).get("shadow_delete") for f in fs):
        techs.add("T1490")  # Inhibit System Recovery: xóa bản sao bóng đi kèm mã hóa dữ liệu
    inc.techniques = sorted(techs)
    inc.first_seen = min(f.first_seen for f in fs if f.first_seen)
    inc.last_seen = max(f.last_seen for f in fs if f.last_seen)
    exploited = _exploited_vulns(db, inc.workspace_id, fs) if "exploit_attempt" in types else []
    if inc.source == "live":
        inc.related_vulns = list(dict.fromkeys(exploited + _related_vulns(db, inc.workspace_id, types)))[:5]
    ev_ids = [i for f in fs for i in (f.evidence_ids or [])[:20]]
    from .detect import RULE_DEFAULTS
    nv = [f for f in fs if (f.data or {}).get("verdict") == "needs_validation"]
    if nv and len(nv) == len(fs):
        # mọi phát hiện đều "cần xác minh": chưa kết luận là tấn công -> không chấm mức độ, không đề xuất hành động
        qs = list(dict.fromkeys(q for q in ((f.data or {}).get("open_question") for f in nv) if q))
        inc.title = ("Cần xác minh: " + " · ".join(dict.fromkeys(TYPE_VI.get(f.attack_type, f.attack_type) for f in fs)))[:200]
        inc.summary = ("Tác tử phân tích và tác tử phản biện chưa thống nhất, nên hệ thống chưa kết luận đây là tấn công. "
                       + ("Cần làm rõ: " + " ".join(qs) if qs else "Cần người trực xem lại các dòng log liên quan."))
        inc.attack_chain = ""
        inc.risk = NEEDS_VALIDATION_RISK
        inc.risk_breakdown = [{"label": "Cần xác minh: hai tác tử chưa thống nhất nên chưa chấm mức độ; điểm cố định, không bật popup",
                               "points": NEEDS_VALIDATION_RISK}]
        inc.ai_status = "done"
        inc.updated_at = utcnow()
        db.flush()
        return
    fs = [f for f in fs if f not in nv] or fs  # phát hiện "cần xác minh" không đóng góp vào mức độ
    # mức độ không thấp hơn mức mặc định của rule (tất định), để điểm rủi ro không dao động theo LLM
    def _sev(f):
        floor = RULE_DEFAULTS.get(f.rule_id, ("", "", "low"))[2]
        return max((SEV_BASE.get(f.severity, 45), f.severity), (SEV_BASE.get(floor, 25), floor))
    top = max(fs, key=lambda f: _sev(f)[0])
    pts, sev = _sev(top)
    bd = [{"label": f"Mức độ cao nhất: {SEV_VI.get(sev, sev)} (rule {top.rule_id or 'tải lên'}, mức sàn của rule nếu tác tử chấm thấp hơn)",
           "points": pts, "rule": top.rule_id}]
    if len(fs) > 1:
        bd.append({"label": f"Nhiều phát hiện cùng đối tượng ({len(fs)} phát hiện, +5 mỗi phát hiện thêm, tối đa +10)",
                   "points": min(5 * (len(fs) - 1), 10)})
    if types & PAYMENT_TYPES:
        bd.append({"label": "Đánh vào luồng tiền (IPN, chiếm tài khoản hoặc dò giao dịch)", "points": 5})
    conf_types = {f.attack_type for f in fs}
    if conf_types & INFRA_TYPES:
        bd.append({"label": "Đánh vào hạ tầng định danh (AD) hoặc dữ liệu máy chủ", "points": 5})
        if conf_types - INFRA_TYPES:
            bd.append({"label": "Chuỗi đi qua nhiều lớp (từ dịch vụ ví ra hạ tầng nội bộ)", "points": 5})
    if inc.related_vulns:
        bd.append({"label": f"Tài sản liên quan còn lỗ hổng chưa vá ({', '.join(inc.related_vulns[:3])})", "points": 3})
    if exploited:
        bd.append({"label": f"Đang bị dò khai thác đúng CVE tài sản còn dính ({', '.join(exploited)})", "points": 15})
    base = sum(x["points"] for x in bd)
    payload = {"incident": {
        "entities": inc.entities, "related_vulns": inc.related_vulns, "evidence_ids": ev_ids[:40],
        "findings": [{"id": f.id, "attack_type": f.attack_type, "technique": f.technique, "severity": f.severity,
                      "explanation": f.explanation, "first_seen": vn_time(f.first_seen) + " (giờ Việt Nam)", "evidence_ids": (f.evidence_ids or [])[:10]}
                     for f in fs]},
        "allowed_actions": list(ACTION_TYPES)}
    from .log_anomaly import UNTRUSTED_NOTE

    user = "Phân tích sự cố sau. " + UNTRUSTED_NOTE + "\n\nDỮ LIỆU:" + json.dumps(payload, ensure_ascii=False, default=str)
    res = llm.complete_json("incident", SYSTEM, user, IncidentAnalysis, large=True, max_tokens=1200) if use_llm else None
    if res is None:
        res = IncidentAnalysis.model_validate(fallback_plan(payload))
        inc.ai_status = "pending" if use_llm else "rule_only"
    else:
        inc.ai_status = "done"
    inc.title = (_infra_title(fs, conf_types) or _clean(res.title))[:200]
    inc.summary = _clean(res.summary_vi)
    # chuỗi tấn công lấy tất định từ các phát hiện có thật, theo thứ tự thời gian
    inc.attack_chain = " → ".join(dict.fromkeys(TYPE_VI.get(f.attack_type, f.attack_type) for f in fs))
    adj = max(-5, min(10, res.risk_adjust))
    if adj:
        bd.append({"label": "Tác tử điều phối điều chỉnh theo ngữ cảnh (giới hạn từ −5 đến +10)", "points": adj})
    inc.risk = int(max(0, min(100, base + adj)))
    if base + adj > 100:
        bd.append({"label": "Điểm tối đa là 100", "points": 100 - (base + adj)})
    inc.risk_breakdown = bd
    inc.updated_at = utcnow()
    # đề xuất hành động: chỉ tập cố định, target phải có trong entities
    existing = {(p.action, p.target) for p in db.scalars(select(ActionProposal).where(ActionProposal.incident_id == inc.id))}
    valid_ev = set(ev_ids) | {i for f in fs for i in (f.evidence_ids or [])}
    n_new = 0
    # Hành động bắt buộc theo playbook (tất định) luôn có mặt; LLM chỉ cung cấp lý do và có thể bổ sung
    baseline = IncidentAnalysis.model_validate(fallback_plan(payload)).actions + _preventive_plan(types, exploited)
    llm_by_key = {(a.action, a.target): a for a in res.actions}
    planned = [llm_by_key.get((b.action, b.target), b) for b in baseline]
    allowed = set().union(*(ALLOWED_ACTIONS.get(t, {"block_ip"}) for t in types)) if types else {"block_ip"}
    planned += [a for a in res.actions if (a.action, a.target) not in {(p.action, p.target) for p in planned} and a.action in allowed]
    from ..models import PreventionPolicy

    active = {(x.kind, x.target) for x in db.scalars(select(PreventionPolicy).where(
        PreventionPolicy.workspace_id == inc.workspace_id, PreventionPolicy.enabled.is_(True)))}
    if inc.source != "live":
        planned = []  # log của khách đưa vào: chỉ phân tích và khuyến nghị, không thao tác lên ví mẫu
    for a in planned[:5]:
        kind = ACTION_TARGET[a.action]
        if kind == "vulns":
            pool = list(exploited)
        elif kind == "all":
            pool = ["all"]
        else:
            pool = (inc.entities or {}).get(kind, [])
        if a.action in PREVENTIVE and (POLICY_KIND[a.action], a.target) in active:
            continue  # biện pháp đã bật
        if a.target not in pool or (a.action, a.target) in existing:
            continue
        evid = [i for i in a.evidence_ids if i in valid_ev] or ev_ids[:5]
        db.add(ActionProposal(workspace_id=inc.workspace_id, incident_id=inc.id, action=a.action, target=a.target,
                              reason=a.reason, evidence_ids=evid))
        existing.add((a.action, a.target))
        n_new += 1
    if inc.source == "live" and conf_types & INFRA_TYPES:
        n_new += _infra_proposals(db, inc, fs, conf_types, existing)
    db.flush()


def _infra_title(fs: list[Finding], types: set[str]) -> str:
    """Tiêu đề tất định cho sự cố có mã hóa dữ liệu: nêu máy chủ bị mã hóa và các lớp chuỗi tấn công đã đi qua."""
    if "ransomware" not in types:
        return ""
    from ..target.ad import SERVERS

    hosts = _infra_targets([f for f in fs if f.attack_type == "ransomware"], "hosts")  # từ khóa tín hiệu: entities của phát hiện có thể đã bị rút gọn
    host = hosts[0] if hosts else "máy chủ"
    desc = SERVERS.get(host, ("", ""))[1]
    layers = []
    if types - INFRA_TYPES:
        layers.append("dịch vụ ví")
    if types & {"kerberoasting", "dcsync", "ticket_forgery"}:
        layers.append("AD")
    layers.append("máy chủ")
    return f"Mã hóa máy chủ {host}" + (f" – {desc}" if desc else "") + (f" (chuỗi {' → '.join(layers)})" if len(layers) > 1 else "")


def _infra_targets(fs: list[Finding], key: str) -> list[str]:
    """Đối tượng của từng loại phát hiện hạ tầng, lấy từ khóa tín hiệu và đặc trưng (không phụ thuộc entities của phát hiện,
    vốn chỉ giữ IP / tài khoản ví / merchant khi phát hiện được cập nhật ở lượt sau)."""
    from ..target.ad import DCS

    out: list[str] = []
    for f in fs:
        feat = (f.data or {}).get("features") or {}
        entity = (f.signal_key or "").split(":", 2)[-1]
        if key == "ad_accounts":
            out += feat.get("accounts", []) if f.rule_id == "R-RANSOM" else [entity]
        elif key == "hosts":
            if f.rule_id == "R-RANSOM":
                out.append(entity)
            elif f.rule_id == "R-DCSYNC":
                out += feat.get("source_hosts", [])
            elif f.rule_id == "R-TICKET":
                out += feat.get("target_hosts", []) + ([feat["source_host"]] if feat.get("source_host") and not feat["source_host"][0].isdigit() else [])
        elif key == "services":
            out += feat.get("services", [])
    return [x for x in dict.fromkeys(out) if x and x.upper() not in DCS]


def _infra_proposals(db: Session, inc: Incident, fs: list[Finding], types: set[str], existing: set) -> int:
    """Đề xuất tất định cho AD mẫu / EDR mẫu. Không qua LLM; chỉ đối tượng có trong entities của sự cố; bỏ qua đối tượng đã xử lý."""
    from ..target import lab_state

    st = lab_state.current(db, inc.workspace_id)
    done = ({("disable_ad_account", a) for a in st.disabled} | {("isolate_host", h) for h in st.isolated}
            | {("reset_ad_password", a) for a in st.password_reset} | ({("reset_krbtgt", "krbtgt")} if st.krbtgt_reset_at else set()))
    n = 0
    for t in [x for x in ("ransomware", "dcsync", "ticket_forgery", "kerberoasting") if x in types]:
        ft = [f for f in fs if f.attack_type == t]
        ev = [i for f in ft for i in (f.evidence_ids or [])][:5]
        for action, key, cap, reason in INFRA_PLAN[t]:
            pool = ["krbtgt"] if key == "krbtgt" else [x for x in _infra_targets(ft, key) if x.lower() != "krbtgt" and not x.endswith("$")]
            for target in pool[:cap]:
                if (action, target) in existing or (action, target) in done:
                    continue
                db.add(ActionProposal(workspace_id=inc.workspace_id, incident_id=inc.id, action=action, target=target, reason=reason, evidence_ids=ev))
                existing.add((action, target))
                n += 1
    return n
