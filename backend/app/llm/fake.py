"""LLM GIẢ cho tầng test T1: trả lời theo kịch bản cố định, tất định.

Chỉ dùng để kiểm luồng code, schema và giao diện mà không tốn quota NVIDIA.
Mọi con số đưa vào slide phải lấy từ NVIDIA thật (tầng T2/T3).
"""
from __future__ import annotations

import json
import re

MARK = "DỮ LIỆU:"


def _payload(user: str) -> dict:
    i = user.find(MARK)
    raw = user[i + len(MARK):] if i >= 0 else user
    try:
        return json.loads(raw)
    except Exception:
        return {}


def fake_complete(task: str, system: str, user: str) -> str:
    p = _payload(user)
    fn = {
        "triage": _triage,
        "review": _review,
        "incident": _incident,
        "advisory": _advisory,
        "vuln_summary": _vuln_summary,
        "remediation": _remediation,
        "vuln_score": _vuln_score,
        "field_mapping": _field_mapping,
        "rule_draft": _rule_draft,
        "log_query": _log_query,
        "investigate": _investigate,
        "assistant": _assistant,
    }.get(task)
    if fn is None:
        return "{}"
    return json.dumps(fn(p), ensure_ascii=False)


def _review(p: dict) -> dict:
    """Phản biện giả: giữ nguyên kết luận của analyst (để test luồng tất định)."""
    return {"reviews": [{"signal_id": s.get("signal_id", ""), "upheld": True, "confidence": 0.85, "missing_fact_vi": "",
                         "reason_vi": "Không tìm được dữ kiện mâu thuẫn với kết luận."} for s in p.get("signals", [])]}


# ------------------------------------------------------------------ triage
def _triage(p: dict) -> dict:
    out = []
    for s in p.get("signals", []):
        f = s.get("features", {})
        rule = s.get("rule", "")
        sid = s.get("signal_id", "")
        if rule == "R-BRUTE":
            single_user = f.get("distinct_users", 0) <= 1
            benign = single_user and f.get("known_device", False) and f.get("fail_count", 0) <= 8
            if benign:
                out.append(_v(sid, False, "", "", "low", 0.8,
                              "Một người dùng nhập sai mật khẩu vài lần trên thiết bị quen thuộc, nhịp chậm, sau đó đăng nhập thành công: nhiều khả năng là người thật quên mật khẩu."))
            else:
                tech = "T1110.003" if f.get("distinct_users", 0) >= 5 else "T1110.001"
                out.append(_v(sid, True, "brute_force", tech, "high", 0.9,
                              f"IP thử đăng nhập thất bại {f.get('fail_count')} lần vào {f.get('distinct_users')} tài khoản trong {int(f.get('duration_s', 0))} giây: dấu hiệu dò mật khẩu hàng loạt."))
        elif rule == "R-IPN":
            if f.get("invalid_sig", 0) > 0 or f.get("amount_mismatch", 0) > 0:
                out.append(_v(sid, True, "ipn_forgery", "T1657", "critical", 0.93,
                              f"Có {f.get('invalid_sig', 0)} IPN sai chữ ký và {f.get('amount_mismatch', 0)} IPN lệch số tiền gửi tới merchant: dấu hiệu giả mạo thông báo thanh toán để nhận hàng không trả tiền."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.8,
                              "Các IPN gửi lặp đều có chữ ký hợp lệ và đúng số tiền: merchant/cổng thanh toán gửi lại theo cơ chế retry, không phải tấn công."))
        elif rule == "R-ENUM":
            if f.get("denied_ratio", 0) >= 0.5 and f.get("distinct_orders", 0) >= 10:
                out.append(_v(sid, True, "idor_enumeration", "T1213", "high", 0.88,
                              f"Một tài khoản truy cập {f.get('distinct_orders')} mã giao dịch liên tiếp, {int(f.get('denied_ratio', 0) * 100)}% bị từ chối: dấu hiệu dò mã giao dịch (BOLA/IDOR) qua API."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.7, "Truy cập giao dịch chủ yếu thành công và thuộc chính người dùng: hành vi bình thường."))
        elif rule == "R-ATO":
            if f.get("emulator_device") or (f.get("new_device") and f.get("transfer_ratio", 0) >= 0.7):
                out.append(_v(sid, True, "account_takeover", "T1078", "critical", 0.92,
                              f"Đăng nhập từ thiết bị lạ{' (máy giả lập)' if f.get('emulator_device') else ''}, thêm người thụ hưởng mới rồi chuyển {int(f.get('transfer_ratio', 0) * 100)}% số dư sau {f.get('minutes_login_to_transfer')} phút: dấu hiệu chiếm tài khoản."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.7, "Thiết bị mới nhưng là điện thoại thật, số tiền chuyển nhỏ so với số dư: nhiều khả năng người dùng đổi máy."))
        elif rule == "R-MULE":
            if f.get("new_beneficiary_senders", 0) >= 3:
                out.append(_v(sid, True, "money_mule", "T1657", "high", 0.9,
                              f"{f.get('distinct_senders')} người khác nhau vừa thêm cùng một tài khoản nhận rồi chuyển tiền: dấu hiệu tài khoản nhận tiền lừa đảo."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.85, "Người nhận đã được lưu từ trước bởi những người gửi: nhiều khả năng là quỹ chung hoặc khoản thu định kỳ."))
        elif rule == "R-HIJACK":
            if f.get("device_changed") or f.get("sensitive_from_new_ip", 0):
                out.append(_v(sid, True, "session_hijack", "T1550.004", "critical", 0.9,
                              "Cùng một phiên đăng nhập được dùng từ IP và thiết bị khác: dấu hiệu token phiên bị đánh cắp."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.85, "Cùng thiết bị, chỉ đổi IP và không có thao tác tiền: nhiều khả năng đổi mạng wifi sang 4G."))
        elif rule == "R-OTP":
            if f.get("otp_invalid", 0) >= 3 or f.get("otp_sent", 0) >= 5:
                out.append(_v(sid, True, "otp_abuse", "T1621", "high", 0.88, "Nhiều lần nhập sai hoặc yêu cầu OTP liên tục cho một tài khoản: dấu hiệu dò mã hoặc dội OTP."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.85, "Người dùng nhập nhầm OTP một hai lần rồi nhập đúng."))
        elif rule == "R-RATE":
            if f.get("denied_ratio", 0) >= 0.3:
                out.append(_v(sid, True, "api_abuse", "T1499.003", "medium", 0.85, "Một IP gọi API rất dày, nhiều lần bị từ chối: dấu hiệu cào dữ liệu hoặc làm cạn tài nguyên."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.85, "Lưu lượng cao nhưng thuộc nhiều tài khoản và phần lớn thành công: có thể là mạng dùng chung."))
        elif rule == "R-ADMIN":
            if f.get("denied", 0) >= 3 or f.get("off_hours"):
                out.append(_v(sid, True, "admin_abuse", "T1078", "high", 0.85, "Truy cập bất thường vào trang quản trị."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.85, "Quản trị viên thao tác nhiều trong giờ làm việc."))
        elif rule == "R-EXPLOIT":
            out.append(_v(sid, True, "exploit_attempt", "T1190", "high", 0.95,
                          f"IP gửi {f.get('requests')} request chứa payload khai thác ({', '.join(f.get('signatures', []))})."))
        elif rule == "R-KERBEROAST":
            if f.get("rc4_services", 0) >= 4:
                out.append(_v(sid, True, "kerberoasting", "T1558.003", "high", 0.9,
                              f"Một tài khoản xin vé RC4 cho {f.get('rc4_services')} tài khoản dịch vụ trong thời gian ngắn: dấu hiệu Kerberoasting."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.7, "Phần lớn vé là AES và tài khoản có phiên quản trị: có thể là bảo trì."))
        elif rule == "R-DCSYNC":
            out.append(_v(sid, True, "dcsync", "T1003.006", "critical", 0.9,
                          f"Tài khoản {f.get('account')} không phải DC dùng quyền sao chép thư mục: dấu hiệu DCSync."))
        elif rule == "R-TICKET":
            out.append(_v(sid, True, "ticket_forgery", "T1558.001", "critical", 0.88,
                          f"Vé TGT có thời hạn {f.get('max_tgt_lifetime_h')} giờ, vượt chính sách của miền: dấu hiệu vé tự tạo."))
        elif rule == "R-RANSOM":
            if f.get("unknown_ext") or f.get("shadow_delete") or f.get("ransom_notes"):
                out.append(_v(sid, True, "ransomware", "T1486", "critical", 0.93,
                              f"Đổi tên {f.get('renames')} tệp sang phần mở rộng lạ và xóa bản sao bóng trên một máy: dấu hiệu mã hóa dữ liệu đòi tiền."))
            else:
                out.append(_v(sid, False, "", "", "low", 0.75, "Tiến trình sao lưu hoặc triển khai ghi nhiều tệp, giữ nguyên phần mở rộng."))
        else:
            out.append(_v(sid, True, "suspicious", "", "medium", 0.5, "Hoạt động bất thường cần analyst xem thêm."))
    return {"verdicts": out}


def _v(sid, is_attack, at, tech, sev, conf, expl):
    return {"signal_id": sid, "is_attack": is_attack, "attack_type": at, "technique": tech,
            "severity": sev, "confidence": conf, "explanation_vi": expl}


# ------------------------------------------------------------------ incident
_ACTIONS_BY_TYPE = {
    "brute_force": [("block_ip", "ip", "Chặn IP đang dò mật khẩu hàng loạt để dừng tấn công.")],
    "ipn_forgery": [("block_ip", "ip", "Chặn IP gửi IPN giả mạo."),
                    ("notify_merchant", "merchant", "Báo merchant không giao hàng cho đơn có IPN giả mạo.")],
    "idor_enumeration": [("revoke_sessions", "user", "Vô hiệu phiên của tài khoản đang dò mã giao dịch."),
                         ("block_ip", "ip", "Chặn IP thực hiện dò mã giao dịch.")],
    "exploit_attempt": [("block_ip", "ip", "Chặn IP đang gửi payload khai thác lỗ hổng vào hệ thống.")],
    "money_mule": [("block_recipient", "account", "Tạm chặn nhận tiền vào tài khoản đang nhận tiền từ nhiều nạn nhân, chờ đối soát."),
                   ("notify_user", "users2", "Cảnh báo người đã chuyển tiền: tài khoản nhận có dấu hiệu lừa đảo, liên hệ tổng đài để tra soát.")],
    "otp_abuse": [("revoke_sessions", "user", "Hủy mọi phiên của tài khoản đang bị dò hoặc dội OTP."),
                  ("notify_user", "user", "Nhắc chủ tài khoản không cung cấp OTP cho bất kỳ ai và đổi mật khẩu."),
                  ("block_ip", "ip", "Chặn IP đang gửi yêu cầu OTP.")],
    "api_abuse": [("block_ip", "ip", "Chặn IP đang gọi API với tần suất bất thường.")],
    "admin_abuse": [("revoke_sessions", "user", "Hủy phiên của tài khoản đang dò quyền trên trang quản trị."),
                    ("block_ip", "ip", "Chặn IP truy cập trái phép trang quản trị.")],
    "session_hijack": [("revoke_sessions", "user", "Hủy mọi phiên của tài khoản để vô hiệu token bị đánh cắp."),
                       ("block_ip", "ip", "Chặn IP đang dùng phiên đăng nhập của người khác."),
                       ("notify_user", "user", "Báo chủ tài khoản đăng nhập lại và kiểm tra thiết bị, không cài ứng dụng lạ.")],
    "account_takeover": [("lock_account", "user", "Khóa tạm tài khoản có dấu hiệu bị chiếm để chặn chuyển tiền tiếp."),
                         ("notify_user", "user", "Cảnh báo chủ tài khoản đổi mật khẩu và kiểm tra giao dịch."),
                         ("block_ip", "ip", "Chặn IP của máy giả lập đã đăng nhập trái phép.")],
}
_VI = {"brute_force": "Dò mật khẩu hàng loạt", "ipn_forgery": "Giả mạo IPN thanh toán",
       "idor_enumeration": "Dò mã giao dịch qua API", "account_takeover": "Chiếm tài khoản ví", "exploit_attempt": "Dò khai thác lỗ hổng",
       "money_mule": "Tài khoản nhận tiền đáng ngờ", "session_hijack": "Phiên đăng nhập bị đánh cắp",
       "otp_abuse": "Dò hoặc dội mã OTP", "api_abuse": "Lạm dụng tần suất API", "admin_abuse": "Truy cập bất thường trang quản trị",
       "kerberoasting": "Kerberoasting tài khoản dịch vụ", "dcsync": "DCSync: sao chép thư mục trái phép",
       "ticket_forgery": "Vé Kerberos tự tạo", "ransomware": "Mã hóa dữ liệu đòi tiền"}


def _incident(p: dict) -> dict:
    inc = p.get("incident", {})
    types = [f.get("attack_type", "") for f in inc.get("findings", [])]
    ents = inc.get("entities", {})
    main = next((t for t in ("ransomware", "dcsync", "ticket_forgery", "kerberoasting", "account_takeover", "session_hijack", "otp_abuse", "admin_abuse", "money_mule", "exploit_attempt", "ipn_forgery", "idor_enumeration", "brute_force") if t in types), types[0] if types else "")
    actions = []
    seen = set()
    for t in [main] + [x for x in types if x != main]:
        for act, kind, reason in _ACTIONS_BY_TYPE.get(t, []):
            pool = {"ip": ents.get("ips", []), "user": ents.get("users", []), "users2": ents.get("users", [])[:2],
                    "merchant": ents.get("merchants", []), "account": ents.get("accounts", [])}[kind]
            for target in (pool if kind == "users2" else pool[:1]):
                key = (act, target)
                if key in seen:
                    continue
                seen.add(key)
                actions.append({"action": act, "target": target, "reason": reason, "evidence_ids": inc.get("evidence_ids", [])[:5]})
    actions = actions[:3]
    chain = " → ".join(_VI.get(t, t) for t in dict.fromkeys(types))
    who = (", ".join(ents.get("users", [])[:3]) or ", ".join(ents.get("merchants", [])[:3]) or ", ".join(ents.get("hosts", [])[:3])
           or ", ".join(ents.get("ad_accounts", [])[:3]) or ", ".join(ents.get("ips", [])[:3]))
    return {
        "title": f"{_VI.get(main, 'Hoạt động đáng ngờ')} ({who})",
        "summary_vi": f"Phát hiện {len(types)} tín hiệu liên quan tới {who}. Chuỗi: {chain}. Cần trưởng nhóm ATTT duyệt các hành động đề xuất.",
        "attack_chain": chain,
        "risk_adjust": 5 if main in ("account_takeover", "ipn_forgery", "session_hijack", "money_mule") else 0,
        "actions": actions,
    }


# ------------------------------------------------------------------ advisory
_VER = r"v?(\d+(?:\.\d+){0,3}(?:[-.]?(?:rc|beta|alpha|m)\d*)?)"


def _advisory(p: dict) -> dict:
    text = p.get("text", "")
    ranges = []
    fixed = []
    for m in re.finditer(rf"(?:from|between)\s+{_VER}\s+(?:through|to|and)\s+{_VER}", text, re.I):
        ranges.append({"package": "", "introduced": m.group(1), "last_affected": m.group(2)})
    for m in re.finditer(rf"(?:before|prior to|earlier than|<)\s*{_VER}", text, re.I):
        ranges.append({"package": "", "introduced": "0", "fixed": m.group(1)})
        fixed.append(m.group(1))
    for m in re.finditer(rf"{_VER}\s+(?:and|or)\s+(?:earlier|prior|below|older)", text, re.I):
        ranges.append({"package": "", "introduced": "0", "last_affected": m.group(1)})
    for m in re.finditer(rf"(?:fixed|patched|addressed|resolved) in (?:version )?{_VER}", text, re.I):
        fixed.append(m.group(1))
    prod = ""
    m = re.search(r"(?:in|affects?|vulnerability in)\s+((?:[A-Z][\w.+-]*\s?){1,4})", text)
    if m:
        prod = m.group(1).strip()
    return {"vendor": "", "product": prod, "package": "", "ecosystem": "",
            "affected_ranges": ranges, "fixed_versions": list(dict.fromkeys(fixed)),
            "exploit_conditions": "", "summary_vi": ""}


# ------------------------------------------------------------------ tóm tắt / hướng xử lý
def _vuln_summary(p: dict) -> dict:
    kev = "đã bị khai thác ngoài thực tế (có trong CISA KEV)" if p.get("kev") else "chưa ghi nhận khai thác trong CISA KEV"
    pk = ", ".join(sorted({a.get("package", "") for a in p.get("affected", []) if a.get("package")}))[:80] or p.get("product", "sản phẩm liên quan")
    cv = p.get("cvss")
    return {"summary_vi": f"Lỗ hổng {p.get('id')} ảnh hưởng {pk}, mức CVSS {cv if cv is not None else 'chưa rõ'}, {kev}. Cần kiểm tra phiên bản đang dùng và nâng cấp lên bản đã vá."}


def _vuln_score(p: dict) -> dict:
    """Gợi ý chỉnh điểm tất định cho test: tăng khi KEV + luồng thanh toán, giảm khi tài sản không ra Internet và không xử lý tiền."""
    a, v = p.get("asset", {}), p.get("vuln", {})
    if v.get("kev") and a.get("payment_flow"):
        return {"adjust": 5, "reasons_vi": ["Lỗ hổng đang bị khai thác ngoài thực tế và tài sản xử lý tiền."], "confidence": 0.7}
    if not a.get("internet_facing") and not a.get("payment_flow"):
        return {"adjust": -5, "reasons_vi": ["Tài sản không ra Internet và không thuộc luồng thanh toán."], "confidence": 0.6}
    return {"adjust": 0, "reasons_vi": ["Không đủ căn cứ để chỉnh."], "confidence": 0.5}


def _remediation(p: dict) -> dict:
    fixed = p.get("fixed_version") or ""
    asset = p.get("asset", {})
    why = []
    if asset.get("payment_flow"):
        why.append("nằm trong luồng thanh toán")
    if asset.get("internet_facing"):
        why.append("tiếp xúc trực tiếp Internet")
    pkg = p.get("package")
    return {
        "upgrade_to": fixed,
        "workaround_vi": "Nếu chưa nâng được ngay: giới hạn truy cập tới thành phần này qua WAF/API gateway, tắt tính năng bị ảnh hưởng và tăng giám sát log liên quan.",
        "why_important_vi": f"Tài sản {asset.get('name', '')} {' và '.join(why) or 'là thành phần nội bộ'}.",
        "remediation_vi": f"Nâng {pkg} từ {p.get('version')} lên {fixed or 'phiên bản mới nhất đã vá'}; chạy lại kiểm thử hồi quy luồng thanh toán trước khi triển khai.",
    }


# ------------------------------------------------------------------ nhận diện trường log
_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")


def _field_mapping(p: dict) -> dict:
    lines = [l for l in p.get("sample_lines", []) if l.strip()]
    if not lines:
        return {"fields": {}, "note_vi": "Không có dòng mẫu."}
    first = lines[0]
    delim = max(["|", ";", "\t", ","], key=lambda d: first.count(d))
    if first.count(delim) == 0:
        delim = " "
    parts = [x.strip() for x in first.split(delim)]
    fields: dict = {}
    for i, part in enumerate(parts):
        if "ts" not in fields and _TS.search(part):
            fields["ts"] = i
        elif "ip" not in fields and _IP.match(part):
            fields["ip"] = i
        elif "endpoint" not in fields and part.startswith("/"):
            fields["endpoint"] = i
        elif "status" not in fields and re.fullmatch(r"[1-5]\d\d", part):
            fields["status"] = i
        elif "result" not in fields and part.lower() in ("ok", "fail", "failed", "success", "denied", "error"):
            fields["result"] = i
        elif "method" not in fields and part.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH"):
            fields["method"] = i
        elif "user" not in fields and re.fullmatch(r"[A-Za-z][\w.@-]{2,}", part):
            fields["user"] = i
    return {"delimiter": delim, "fields": fields, "note_vi": "Đoán trường theo dạng dữ liệu của dòng đầu (LLM giả)."}


# ------------------------------------------------------------------ soạn rule
def _rule_draft(p: dict) -> dict:
    t, cve = p.get("technique", ""), p.get("cve", "")
    if cve == "CVE-2022-22965":
        conds = [{"field": "endpoint", "op": "contains", "values": ["class.module.classLoader"]}]
    elif cve:
        conds = [{"field": "endpoint", "op": "contains", "values": ["${jndi:", "../", "%2e%2e"]}]
    else:
        conds = [{"field": "event_type", "op": "equals", "values": ["login"]}, {"field": "result", "op": "equals", "values": ["fail"]}]
    return {"title": f"Phát hiện thử nghiệm cho {cve or t}", "description": f"Rule nháp do tác tử soạn cho {cve or t}, cần kiểm tra trước khi dùng.",
            "level": "high", "conditions": conds, "falsepositives": ["Quét bảo mật nội bộ"]}


def _log_query(p: dict) -> dict:
    from ..log_query import rule_parse

    return rule_parse(p.get("question", "")).model_dump()


def _investigate(p: dict) -> dict:
    """Supervisor điều tra giả: dùng đúng bộ lập kế hoạch tất định của investigator (không đọc chuỗi trong log)."""
    from ..agents.investigator import heuristic_step

    return heuristic_step(p)


def _assistant(p: dict) -> dict:
    from ..agents.investigator import heuristic_answer

    return heuristic_answer(p)
