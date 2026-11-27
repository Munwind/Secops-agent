"""So sánh phương án ứng phó có tính đến rủi ro cho một sự cố.

Mỗi phương án được chấm 0-100 trên 4 tiêu chí bằng công thức trong code (không dùng LLM):
- containment (khả năng ngăn chặn): bảng điểm theo loại tấn công, lấy mức cao nhất trong các loại tấn công của sự cố;
- customer_impact (ít ảnh hưởng khách hàng thật, cao = ít ảnh hưởng): ước lượng từ log 24 giờ, ví dụ số tài khoản khác
  đăng nhập thành công từ IP định chặn;
- operational_cost (chi phí vận hành, cao = rẻ): bảng cố định theo phương án;
- reversibility (khả năng hoàn tác): bảng cố định theo cách hệ thống gỡ biện pháp.
Tổng = 0,4 × ngăn chặn + 0,3 × ảnh hưởng khách hàng + 0,1 × chi phí + 0,2 × hoàn tác.

Chỉ đọc. Không tạo ActionProposal, không bật PreventionPolicy, không thực thi gì. Quyết định cuối cùng thuộc trưởng nhóm ATTT.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .agents.orchestrator import ACTION_VI, ALLOWED_ACTIONS, TYPE_VI
from .models import ActionProposal, Finding, Incident, LogRow, PreventionPolicy, utcnow
from .schemas import POLICY_KIND

WEIGHTS = {"containment": 0.4, "customer_impact": 0.3, "operational_cost": 0.1, "reversibility": 0.2}
FORMULA_VI = ("Tổng = 0,4 × ngăn chặn + 0,3 × ít ảnh hưởng khách hàng + 0,1 × chi phí vận hành thấp + 0,2 × dễ hoàn tác "
              "(mỗi tiêu chí 0-100, cao là tốt; ảnh hưởng khách hàng ước lượng từ log 24 giờ qua).")
DECISION_VI = "Đây là bảng so sánh để tham khảo. Hệ thống không tự thực thi phương án nào; trưởng nhóm ATTT quyết định và duyệt đề xuất."
IMPACT_WINDOW = timedelta(hours=24)
ROW_LIMIT = 20000

EXTRA_VI = {"monitor": "Chỉ theo dõi thêm, chưa can thiệp", "step_up_otp": "Bắt xác thực OTP bổ sung cho tài khoản (làm tay)"}
# mức ngăn chặn theo (phương án, loại tấn công); thiếu thì dùng "_"
CONTAIN: dict[str, dict[str, int]] = {
    "monitor": {"_": 10},
    "block_ip": {"brute_force": 85, "ipn_forgery": 80, "api_abuse": 85, "exploit_attempt": 75, "idor_enumeration": 60,
                 "session_hijack": 55, "account_takeover": 50, "otp_abuse": 50, "admin_abuse": 40, "suspicious": 50, "money_mule": 5, "_": 40},
    "enable_login_throttle": {"brute_force": 75, "otp_abuse": 15, "_": 5},
    "lock_account": {"account_takeover": 95, "session_hijack": 90, "otp_abuse": 85, "idor_enumeration": 85, "admin_abuse": 85,
                     "brute_force": 70, "money_mule": 10, "_": 50},
    "revoke_sessions": {"session_hijack": 85, "account_takeover": 60, "idor_enumeration": 60, "admin_abuse": 60, "otp_abuse": 50, "_": 30},
    "notify_user": {"otp_abuse": 50, "money_mule": 50, "account_takeover": 40, "session_hijack": 40, "_": 20},
    "notify_merchant": {"ipn_forgery": 60, "_": 10},
    "block_recipient": {"money_mule": 90, "account_takeover": 70, "session_hijack": 70, "otp_abuse": 60, "_": 30},
    "enable_beneficiary_cooldown": {"account_takeover": 50, "session_hijack": 45, "money_mule": 30, "_": 10},
    "enable_virtual_patch": {"exploit_attempt": 90, "_": 5},
    "step_up_otp": {"session_hijack": 60, "account_takeover": 40, "_": 20},
    # hạ tầng mẫu (AD mẫu, EDR mẫu); bổ sung cùng các rule R-KERBEROAST, R-DCSYNC, R-TICKET, R-RANSOM
    "disable_ad_account": {"kerberoasting": 80, "dcsync": 75, "ransomware": 50, "ticket_forgery": 30, "_": 40},
    "reset_ad_password": {"kerberoasting": 85, "_": 20},
    "isolate_host": {"ransomware": 95, "dcsync": 70, "ticket_forgery": 65, "_": 50},
    "reset_krbtgt": {"ticket_forgery": 90, "dcsync": 70, "_": 10},
}
CONTAIN_WHY = {
    "monitor": "Không chặn gì; chỉ hợp khi chưa chắc là tấn công.",
    "block_ip": "Chặn mọi request từ IP; kẻ tấn công có thể đổi IP, và không có tác dụng với tài khoản nhận tiền.",
    "enable_login_throttle": "Tự khóa đăng nhập 15 phút khi một IP sai quá 10 lần trong 5 phút; chỉ có tác dụng với dò mật khẩu.",
    "lock_account": "Khóa tài khoản và vô hiệu mọi phiên, chặn được kẻ đã có mật khẩu hoặc token.",
    "revoke_sessions": "Thu hồi token đang dùng; kẻ có mật khẩu vẫn đăng nhập lại được.",
    "notify_user": "Người dùng được cảnh báo, không đọc OTP cho người lạ; không tự chặn giao dịch.",
    "notify_merchant": "Merchant không giao hàng cho đơn chưa xác nhận; không chặn IPN giả.",
    "block_recipient": "Chặn tiền chảy vào tài khoản nhận, kể cả khi kẻ gian đổi IP hay tài khoản nguồn.",
    "enable_beneficiary_cooldown": "Hạn chế chuyển trên 2 triệu đồng tới người nhận vừa thêm trong 30 phút; làm chậm rút tiền nhưng không đuổi kẻ gian khỏi tài khoản.",
    "enable_virtual_patch": "Chặn payload khai thác CVE ngay ở lớp API trong lúc chờ vá thật.",
    "step_up_otp": "Ví đã bắt OTP với thiết bị mới hoặc giao dịch lớn; kẻ gian vẫn có thể lừa lấy OTP.",
    "disable_ad_account": "DC mẫu từ chối cấp vé cho tài khoản; vé đã cấp vẫn dùng được tới khi hết hạn.",
    "reset_ad_password": "Mật khẩu bẻ được từ vé dịch vụ không còn đúng; không chặn được kẻ đã có vé hoặc mã băm khác.",
    "isolate_host": "EDR mẫu cắt mạng của máy trừ kênh quản lý, chặn mã hóa lan sang máy khác và chặn lệnh từ xa.",
    "reset_krbtgt": "Vé TGT tự tạo bằng khóa krbtgt cũ bị từ chối; phải làm hai lần để vô hiệu cả khóa trước đó.",
}
COST = {"monitor": (90, "Chỉ cần người trực xem lại log."), "block_ip": (90, "Một thao tác, không cần liên hệ khách hàng."),
        "enable_login_throttle": (80, "Bật một chính sách chung, cần theo dõi khiếu nại khóa nhầm."),
        "lock_account": (55, "Khách phải gọi tổng đài và xác minh danh tính để mở lại."),
        "revoke_sessions": (85, "Khách chỉ cần đăng nhập lại."), "notify_user": (85, "Gửi tin tự động."),
        "notify_merchant": (85, "Gửi tin tự động; merchant cần kiểm tra đơn."),
        "block_recipient": (70, "Cần phối hợp đối soát, xử lý khiếu nại của chủ tài khoản nhận."),
        "enable_beneficiary_cooldown": (75, "Bật chính sách chung, có thể tăng cuộc gọi hỏi vì sao giao dịch bị hoãn."),
        "enable_virtual_patch": (70, "Cần kiểm tra chữ ký không chặn nhầm request hợp lệ; vẫn phải vá thật."),
        "step_up_otp": (40, "Hệ thống chưa có nút bật OTP bổ sung theo tài khoản; phải cấu hình tay ở hệ thống ví."),
        "disable_ad_account": (75, "Một thao tác trên AD; cần báo chủ tài khoản hoặc chủ dịch vụ."),
        "reset_ad_password": (55, "Phải cập nhật mật khẩu mới vào mọi dịch vụ dùng tài khoản này."),
        "isolate_host": (60, "Máy ngừng phục vụ trong lúc điều tra; cần người đến xử lý tại máy."),
        "reset_krbtgt": (35, "Làm hai lần cách nhau ít nhất bằng thời hạn vé; mọi phiên Kerberos phải xin vé lại.")}
REVERSE = {"monitor": (100, "Không thay đổi gì."),
           "block_ip": (70, "Chưa có nút gỡ chặn trên dashboard; gỡ bằng thao tác quản trị cơ sở dữ liệu."),
           "enable_login_throttle": (90, "Tắt được bằng một nút ở mục biện pháp phòng ngừa."),
           "lock_account": (55, "Chưa có nút mở khóa trên dashboard; mở khóa thủ công sau khi xác minh khách."),
           "revoke_sessions": (85, "Không gỡ được nhưng tự hết tác dụng khi khách đăng nhập lại."),
           "notify_user": (30, "Tin đã gửi không thu hồi được."), "notify_merchant": (30, "Tin đã gửi không thu hồi được."),
           "block_recipient": (90, "Tắt được bằng một nút ở mục biện pháp phòng ngừa."),
           "enable_beneficiary_cooldown": (90, "Tắt được bằng một nút ở mục biện pháp phòng ngừa."),
           "enable_virtual_patch": (90, "Tắt được bằng một nút ở mục biện pháp phòng ngừa."),
           "step_up_otp": (80, "Gỡ cấu hình ở hệ thống ví."),
           "disable_ad_account": (80, "Bật lại tài khoản trên AD sau khi xác minh."),
           "reset_ad_password": (40, "Không quay lại mật khẩu cũ được."),
           "isolate_host": (85, "Gỡ cô lập trên bảng điều khiển EDR."),
           "reset_krbtgt": (20, "Không quay lại khóa cũ được.")}
# loại tấn công mà tài khoản trong sự cố đang bị kẻ gian điều khiển (khác dò mật khẩu: nạn nhân chưa bị vào)
COMPROMISED = {"account_takeover", "session_hijack", "otp_abuse"}
TARGET_KEY = {"block_ip": "ips", "lock_account": "users", "revoke_sessions": "users", "notify_user": "users",
              "notify_merchant": "merchants", "block_recipient": "accounts", "step_up_otp": "users",
              "disable_ad_account": "ad_accounts", "reset_ad_password": "services", "isolate_host": "hosts"}


def _clip(x: float) -> int:
    return int(max(0, min(100, round(x))))


def _rows(db: Session, ws: str, since, *conds):
    q = select(LogRow.ts, LogRow.user, LogRow.ip, LogRow.event_type, LogRow.result, LogRow.extra).where(
        LogRow.workspace_id == ws, LogRow.upload_id.is_(None), LogRow.ts >= since, *conds)
    return list(db.execute(q.order_by(LogRow.ts.desc()).limit(ROW_LIMIT)))


def _impact(db: Session, ws: str, action: str, targets: list[str], inc_users: set[str], inc_ips: set[str],
            compromised: bool = False) -> tuple[int, str, dict]:
    """Ước lượng khách hàng thật bị ảnh hưởng nếu áp dụng phương án. Trả (điểm, lý do, số liệu)."""
    since = utcnow() - IMPACT_WINDOW
    if action == "monitor":
        return 100, "Không ảnh hưởng khách hàng.", {}
    if action == "block_ip":
        per, legit_all, txns = [], set(), 0
        for ip in targets:
            rows = _rows(db, ws, since, LogRow.ip == ip)
            seen = {r[1] for r in rows if r[1]}
            legit = {r[1] for r in rows if r[1] and r[4] == "success" and r[1] not in inc_users}
            t = sum(1 for r in rows if r[3] == "transfer" and r[4] == "success" and r[1] in legit)
            per.append({"target": ip, "accounts_seen": len(seen), "legit_accounts": len(legit), "legit_transfers": t})
            legit_all |= legit
            txns += t
        n = len(legit_all)
        why = (f"Trong 24 giờ qua có {n} tài khoản khác (không thuộc sự cố) dùng thành công IP này, {txns} giao dịch chuyển tiền thành công; "
               f"chặn IP sẽ chặn cả các khách này. Trừ 10 điểm mỗi tài khoản và 2 điểm mỗi giao dịch." if n else
               "Trong 24 giờ qua không có tài khoản nào ngoài sự cố dùng thành công IP này.")
        return _clip(100 - 10 * n - 2 * txns), why, {"legit_accounts": n, "legit_transfers": txns, "per_target": per}
    if action in ("lock_account", "revoke_sessions", "notify_user", "step_up_otp"):
        n = len(targets)
        per_acc = {"lock_account": 25, "revoke_sessions": 8, "notify_user": 2, "step_up_otp": 5}[action]
        if action == "lock_account" and compromised:
            per_acc = 10  # tài khoản đang bị kẻ gian dùng: khóa là bảo vệ chủ tài khoản, chỉ gây phiền lúc mở lại
        base = 90 if action == "step_up_otp" else 100
        effect = {"lock_account": "không đăng nhập, không chuyển tiền được tới khi mở khóa",
                  "revoke_sessions": "phải đăng nhập lại", "notify_user": "nhận một tin cảnh báo",
                  "step_up_otp": "phải nhập thêm OTP mỗi giao dịch"}[action]
        why = f"{n} tài khoản ví {effect}. Trừ {per_acc} điểm mỗi tài khoản"
        why += (" (thấp hơn mức 25 vì tài khoản đang bị kẻ gian dùng, khóa là để bảo vệ chủ tài khoản)." if action == "lock_account" and compromised
                else ".")
        return _clip(base - per_acc * n), why, {"accounts_affected": n}
    if action == "notify_merchant":
        return 95, f"{len(targets)} merchant nhận một tin cảnh báo; khách mua hàng không bị ảnh hưởng.", {"merchants_affected": len(targets)}
    if action == "block_recipient":
        rows = _rows(db, ws, since, LogRow.event_type == "transfer", LogRow.result == "success")
        senders = defaultdict(set)
        for r in rows:
            to = (r[5] or {}).get("to")
            if to in targets and r[1] and r[1] not in inc_users:
                senders[to].add(r[1])
        n = len(set().union(*senders.values())) if senders else 0
        why = (f"{n} người gửi khác (không thuộc sự cố) đã chuyển tiền thành công tới tài khoản này trong 24 giờ; họ sẽ không chuyển tiếp được. "
               "Trừ 15 điểm mỗi người." if n else "Không có người gửi nào ngoài sự cố chuyển tiền tới tài khoản này trong 24 giờ.")
        return _clip(100 - 15 * n), why, {"legit_senders": n}
    if action == "enable_login_throttle":
        rows = _rows(db, ws, since, LogRow.event_type == "login", LogRow.result == "fail")
        by_ip = defaultdict(list)
        for r in rows:
            if r[2] and r[2] not in inc_ips:
                by_ip[r[2]].append(r[0])
        hit = 0
        for ts in by_ip.values():
            ts.sort()
            if any(ts[k + 9] - ts[k] <= timedelta(minutes=5) for k in range(len(ts) - 9)):
                hit += 1
        why = (f"Áp dụng cho mọi khách; trong 24 giờ có {hit} IP khác ngoài sự cố từng sai quá 10 lần trong 5 phút và sẽ bị khóa tạm. "
               "Mức gốc 95, trừ 10 điểm mỗi IP.")
        return _clip(95 - 10 * hit), why, {"other_ips_would_trip": hit}
    if action == "enable_beneficiary_cooldown":
        rows = _rows(db, ws, since, LogRow.event_type.in_(("transfer", "beneficiary_add")))
        added = {r[1] for r in rows if r[3] == "beneficiary_add" and r[4] == "success"}
        big = sum(1 for r in rows if r[3] == "transfer" and r[4] == "success" and r[1] in added and r[1] not in inc_users
                  and int((r[5] or {}).get("amount") or 0) > 2_000_000)
        why = (f"Áp dụng cho mọi khách; trong 24 giờ có {big} giao dịch trên 2 triệu đồng của khách vừa thêm người nhận, "
               "các giao dịch như vậy sẽ bị hoãn 30 phút. Mức gốc 95, trừ 5 điểm mỗi giao dịch.")
        return _clip(95 - 5 * big), why, {"transfers_delayed": big}
    if action == "enable_virtual_patch":
        return 95, "Chỉ chặn request mang payload khai thác; request bình thường không bị ảnh hưởng.", {}
    if action in ("disable_ad_account", "reset_ad_password", "isolate_host", "reset_krbtgt"):
        # hạ tầng nội bộ mẫu: không ảnh hưởng khách hàng của ví, chỉ ảnh hưởng nhân viên / dịch vụ nội bộ
        effect = {"disable_ad_account": (85, "Chỉ nhân viên hoặc dịch vụ dùng tài khoản này bị gián đoạn; khách hàng ví không bị ảnh hưởng."),
                  "reset_ad_password": (80, "Dịch vụ dùng tài khoản này gián đoạn tới khi cập nhật mật khẩu mới; khách hàng ví không bị ảnh hưởng trực tiếp."),
                  "isolate_host": (70, "Máy bị cô lập ngừng phục vụ nội bộ; nếu là máy chủ tệp thì nhân viên không mở được tệp trong lúc điều tra."),
                  "reset_krbtgt": (60, "Mọi người dùng trong miền phải xin vé Kerberos lại; có thể gián đoạn ngắn các dịch vụ nội bộ.")}[action]
        return effect[0], effect[1], {"targets": len(targets)}
    return 50, "Chưa có cách ước lượng.", {}


def _exploited(fs: list[Finding]) -> list[str]:
    return sorted({c for f in fs if f.attack_type == "exploit_attempt" for c in ((f.data or {}).get("features") or {}).get("cves", [])})


def options(db: Session, ws_id: str, incident_id: int) -> dict | None:
    """Danh sách phương án ứng phó kèm điểm từng tiêu chí và phương án khuyến nghị. None nếu sự cố không thuộc workspace."""
    inc = db.get(Incident, incident_id)
    if not inc or inc.workspace_id != ws_id:
        return None
    fs = list(db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.incident_id == inc.id)))
    types = {f.attack_type for f in fs if f.attack_type} or {"suspicious"}
    needs_validation = bool(fs) and all((f.data or {}).get("verdict") == "needs_validation" for f in fs)
    ents = inc.entities or {}
    inc_users, inc_ips = set(ents.get("users", [])), set(ents.get("ips", []))
    props = list(db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws_id, ActionProposal.incident_id == inc.id)))
    active = {(p.kind, p.target) for p in db.scalars(select(PreventionPolicy).where(
        PreventionPolicy.workspace_id == ws_id, PreventionPolicy.enabled.is_(True)))}
    allowed = set().union(*(ALLOWED_ACTIONS.get(t, {"block_ip"}) for t in types))
    cands = {"monitor"} | allowed | {p.action for p in props} | {"lock_account"}
    if types & {"account_takeover", "session_hijack"}:
        cands.add("step_up_otp")
    if "brute_force" in types:
        cands.add("enable_login_throttle")
    exploited = _exploited(fs)

    out = []
    for act in sorted(cands):
        if act == "monitor":
            targets = []
        elif act == "enable_virtual_patch":
            targets = exploited[:5]
        elif act in ("enable_login_throttle", "enable_beneficiary_cooldown"):
            targets = ["all"]
        else:
            targets = list(ents.get(TARGET_KEY.get(act, ""), []))[:20]
        mine = [p for p in props if p.action == act]
        targets = list(dict.fromkeys(targets + [p.target for p in mine if p.target not in targets]))
        if act != "monitor" and not targets:
            continue
        is_policy = act in POLICY_KIND
        already = is_policy and targets and all((POLICY_KIND[act], t) in active for t in targets)
        c_scores = {t: CONTAIN.get(act, {}).get(t, CONTAIN.get(act, {}).get("_", 10)) for t in types}
        best_t = max(c_scores, key=lambda t: c_scores[t])
        cont = c_scores[best_t]
        imp, imp_why, metrics = _impact(db, ws_id, act, targets, inc_users, inc_ips, compromised=bool(types & COMPROMISED))
        cost, cost_why = COST[act]
        rev, rev_why = REVERSE[act]
        scores = {"containment": cont, "customer_impact": imp, "operational_cost": cost, "reversibility": rev}
        overall = round(sum(WEIGHTS[k] * v for k, v in scores.items()), 1)
        in_playbook = act == "monitor" or act in allowed
        manual = act == "step_up_otp"
        executable = act not in ("monitor", "step_up_otp") and inc.source == "live" and not already
        notes = []
        if not in_playbook:
            notes.append(f"Playbook không dùng phương án này cho {', '.join(TYPE_VI.get(t, t) for t in sorted(types))}"
                         + ("; khóa hàng loạt tài khoản nạn nhân của dò mật khẩu chặn chính khách thật." if act == "lock_account" and "brute_force" in types else "."))
        if manual:
            notes.append("Hệ thống chưa thực thi được phương án này; cần làm tay ở hệ thống ví.")
        if already:
            notes.append("Biện pháp này đang bật.")
        if inc.source != "live":
            notes.append("Sự cố từ log tải lên: chỉ khuyến nghị, không thao tác lên ví mẫu.")
        out.append({
            "key": act, "action": act, "label": ACTION_VI.get(act) or EXTRA_VI.get(act, act), "targets": targets,
            "source": "playbook" if mine else "alternative",
            "proposals": [{"id": p.id, "target": p.target, "status": p.status} for p in mine],
            "in_playbook": in_playbook, "executable": executable, "manual": manual, "already_active": bool(already),
            "scores": scores, "overall": overall, "metrics": metrics,
            "reasons": {"containment": f"{CONTAIN_WHY[act]} Mức {cont} với {TYPE_VI.get(best_t, best_t)}.",
                        "customer_impact": imp_why, "operational_cost": cost_why, "reversibility": rev_why},
            "notes": notes,
        })
    eligible = [o for o in out if o["in_playbook"] and not o["already_active"] and (o["executable"] or o["key"] == "monitor")]
    if needs_validation:
        rec = next(o for o in out if o["key"] == "monitor")
        rec_why = "Mọi phát hiện của sự cố đều đang ở trạng thái cần xác minh, nên khuyến nghị theo dõi thêm trước khi can thiệp."
    else:
        rec = max(eligible or out, key=lambda o: (o["overall"], o["scores"]["containment"]))
        rec_why = (f"Điểm tổng cao nhất ({rec['overall']}) trong các phương án playbook cho phép"
                   + (" và hệ thống thực thi được." if rec["executable"] else "."))
    for o in out:
        o["recommended"] = o is rec
    out.sort(key=lambda o: (not o["recommended"], -o["overall"]))
    return {"incident": {"id": inc.id, "title": inc.title, "risk": inc.risk, "source": inc.source,
                         "attack_types": sorted(types), "needs_validation": needs_validation},
            "weights": WEIGHTS, "formula_vi": FORMULA_VI, "options": out, "recommended": rec["key"],
            "recommended_reason_vi": rec_why, "decision_vi": DECISION_VI, "auto_execute": False,
            "impact_window_hours": int(IMPACT_WINDOW.total_seconds() // 3600)}
