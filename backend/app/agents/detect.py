"""Tầng 1 của Log Anomaly: rule thống kê tất định, chạy trước, không dùng LLM.

Đầu vào: danh sách sự kiện (dict) đã chuẩn hóa theo LogEvent, có `id` thật trong DB.
Đầu ra: các `Signal` đáng ngờ; tầng 2 (LLM) sẽ phân loại tấn công thật hay không.
KHÔNG đọc trường `attack_id` (nhãn ẩn của bộ mô phỏng).
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

LOGIN_RE = re.compile(r"(login|signin|sign-in|auth|wp-login|session)", re.I)
ID_SEG_RE = re.compile(r"/(\d{2,}|[A-Z]{2,5}-?\d{3,}|[0-9a-f]{8,})(?=/|$|\?)", re.I)
# máy đã root/jailbreak hoặc app bị can thiệp (Frida, Xposed, bản build không chính thức); đọc từ chuỗi thiết bị và cờ toàn vẹn của app
TAMPER_RE = re.compile(r"(rooted|magisk|supersu|jailbr(eak|oken)|cydia|frida|xposed|lsposed|substrate|repackaged|unofficial build|debug build)", re.I)
OTP_WINDOW = timedelta(minutes=10)
OTP_INVALID = 2            # >= 2 lần nhập sai OTP cho một tài khoản trong 10 phút (hạ từ 3)
OTP_SENT = 3               # >= 3 lần yêu cầu gửi OTP trong 10 phút (hạ từ 5)
RATE_WINDOW = timedelta(seconds=60)
RATE_REQS = 100            # >= 100 request từ một IP trong 60 giây (không tính IPN của cổng thanh toán)
ADMIN_WINDOW = timedelta(minutes=10)
ADMIN_DENIED = 1           # tài khoản thường gọi trang quản trị bị từ chối, dù chỉ 1 lần (hạ từ 3)
ADMIN_BURST = 30           # quản trị viên gọi >= 30 lần trong 10 phút
EMULATOR_RE = re.compile(r"(emulator|sdk_gphone|generic_x86|android sdk built|genymotion|bluestacks|nox|ldplayer|memu)", re.I)

# Ngưỡng (ghi trong docs/architecture.md)
BRUTE_FAILS = 5
BRUTE_GAP = timedelta(minutes=5)
IPN_BAD = 2
IPN_DUP = 2
IPN_GAP = timedelta(minutes=10)
ENUM_DISTINCT = 10
ENUM_DENIED_RATIO = 0.3
ENUM_GAP = timedelta(minutes=2)
ATO_WINDOW = timedelta(minutes=15)
# Chống lách
BRUTE_SLOW_FAILS = 15          # dò chậm: >= 15 lần sai từ một IP trong 1 giờ, bất kể khoảng cách
BRUTE_SLOW_WINDOW = timedelta(hours=1)
SPRAY_SLOW_DISTINCT = 10       # rải mật khẩu rất chậm: >= 10 tài khoản khác nhau bị sai từ một IP trong 6 giờ
SPRAY_SLOW_WINDOW = timedelta(hours=6)
SPRAY_SLOW_MAX_SUCC = 0.2      # ... và IP đó gần như không đăng nhập thành công (NAT trường học/công ty thì có nhiều lần thành công)
DIST_WINDOWS = ((timedelta(minutes=5), 6), (timedelta(hours=1), 15), (timedelta(hours=6), 20))  # dò chia qua nhiều IP chỉ toàn thất bại: (cửa sổ, số tài khoản)
DIST_MIN_IPS = 2
SCRIPT_RE = re.compile(r"(python-requests|curl/|go-http-client|wget/|aiohttp|libwww|scrapy|postmanruntime)", re.I)
STUFF_FAILS = 5                # dò phân tán: >= 5 lần sai vào MỘT tài khoản từ >= 3 IP trong 15 phút
STUFF_IPS = 3
STUFF_WINDOW = timedelta(minutes=15)
STUFF_SLOW_FAILS = 10          # dò phân tán chậm: >= 10 lần sai vào MỘT tài khoản từ >= 5 IP trong 6 giờ (botnet xoay IP, mỗi lần cách nhau nhiều phút)
STUFF_SLOW_IPS = 5
STUFF_SLOW_WINDOW = timedelta(hours=6)
ENUM_OPEN_DISTINCT = 25        # BOLA thật (dữ liệu trả 200): >= 25 mã khác nhau trong cụm thì báo dù không bị từ chối
ENUM_SLOW_DISTINCT = 20        # dò chậm: >= 20 mã khác nhau trong 1 giờ
ENUM_SLOW_WINDOW = timedelta(hours=1)
ENUM_SLOWER_DISTINCT = 30      # dò rất chậm: >= 30 mã khác nhau trong 3 giờ
ENUM_SLOWER_WINDOW = timedelta(hours=3)
ATO_DRAIN_RATIO = 0.5          # chuyển >= 50% số dư ngay sau đăng nhập thiết bị mới, kể cả tới người thụ hưởng cũ (hạ từ 80% ngày 24/11: ưu tiên bắt tối đa)

TECH_NAMES = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1190": "Exploit Public-Facing Application",
    "T1213": "Data from Information Repositories",
    "T1078": "Valid Accounts",
    "T1657": "Financial Theft",
    "T1550.004": "Use Alternate Authentication Material: Web Session Cookie",
    "T1621": "Multi-Factor Authentication Request Generation",
    "T1499.003": "Endpoint Denial of Service: Application Exhaustion Flood",
    # hạ tầng mẫu (AD mẫu, EDR mẫu)
    "T1558.003": "Steal or Forge Kerberos Tickets: Kerberoasting",
    "T1558.001": "Steal or Forge Kerberos Tickets: Golden Ticket",
    "T1550.003": "Use Alternate Authentication Material: Pass the Ticket",
    "T1003.006": "OS Credential Dumping: DCSync",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
}

# Chữ ký payload khai thác web/API: (tên, regex, CVE liên quan nếu có)
EXPLOIT_SIGS = [
    ("Log4Shell JNDI lookup", re.compile(r"(\$\{jndi:|%24%7bjndi|\$%7bjndi)", re.I), "CVE-2021-44228"),
    ("Spring4Shell classLoader", re.compile(r"class\.module\.classloader", re.I), "CVE-2022-22965"),
    ("Path traversal", re.compile(r"(\.\./|\.\.%2f|%2e%2e%2f|%2e%2e/|\.\.\\)", re.I), ""),
    ("Đọc file hệ thống", re.compile(r"(/etc/passwd|/proc/self/environ|win\.ini)", re.I), ""),
    ("SQL injection", re.compile(r"(union(\s|\+|%20)+select|'\s*or\s*'?1'?\s*=\s*'?1|%27(\s|\+|%20)*or|sleep\(\d+\)|benchmark\()", re.I), ""),
    ("XSS", re.compile(r"(<script|<svg[^>]{0,200}onload|<img[^>]{0,200}onerror|onerror\s{0,10}=|onload\s{0,10}=|javascript:)", re.I), ""),
    ("SQL injection (boolean/comment)", re.compile(r"(\b(or|and)\s+\d+\s*=\s*\d+|'\s*(--|#)|information_schema|;\s*(drop|delete|insert|update)\s)", re.I), ""),
    ("Command injection", re.compile(r"(;|\||&&|`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b", re.I), ""),
    ("SSRF tới metadata/nội bộ", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal|file://|gopher://|dict://)", re.I), ""),
    ("Template injection", re.compile(r"(\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\})", re.I), ""),
]
_L4J_NEST = re.compile(r"\$\{(?:[a-z]*:)*(?:-)?([^${}]*)\}", re.I)  # ${lower:j} ${::-n} ${env:X:-d} -> ký tự bên trong


def payload_blob(endpoint: str = "", query: str = "", ua: str = "", hdr: str = "", user: str = "", device: str = "", body: str = "") -> str:
    """Chuỗi dùng chung cho phát hiện (R-EXPLOIT) và chặn (vá ảo): cùng các trường, cùng giới hạn độ dài."""
    return " ".join(str(x)[:2000] for x in (endpoint, query, ua, hdr, device, user, body) if x)


def normalize_payload(s: str) -> str:
    """Giải mã URL tới 3 lớp (chống mã hóa kép), gỡ lớp lồng kiểu ${lower:j}${::-n}di để lộ ${jndi:."""
    from urllib.parse import unquote_plus

    s = s[:6000]
    for _ in range(3):
        d = unquote_plus(s)
        if d == s:
            break
        s = d
    for _ in range(6):
        if re.search(r"\$\{jndi:", s, re.I):
            break
        d = re.sub(r"\$\{(?!jndi:)(?:[a-z]*:)*-?([^${}:]?)\}", r"\1", s, flags=re.I)
        if d == s:
            break
        s = d
    return s
EXPLOIT_GAP = timedelta(minutes=10)
# lý do chặn do lớp bảo vệ ghi vào log (chặn IP, vá ảo, siết đăng nhập, thời gian chờ người thụ hưởng, khóa tài khoản)
BLOCK_REASONS = {"ip_blocked", "virtual_patch", "login_throttled", "beneficiary_cooldown", "locked", "session_revoked", "recipient_blocked"}

RULE_DEFAULTS = {
    "R-BRUTE": ("brute_force", "T1110", "high"),
    # IPN giả do kẻ gian tự gửi để nhận hàng không trả tiền: tác động tài chính (T1657), không phải sửa dữ liệu đang truyền (T1565.002)
    "R-IPN": ("ipn_forgery", "T1657", "critical"),
    # BOLA/IDOR (OWASP API1:2023): người dùng đã đăng nhập xem dữ liệu giao dịch của người khác -> T1213; ATT&CK không có kỹ thuật riêng cho BOLA
    "R-ENUM": ("idor_enumeration", "T1213", "medium"),
    "R-ATO": ("account_takeover", "T1078", "critical"),
    "R-EXPLOIT": ("exploit_attempt", "T1190", "high"),
    # nhiều nạn nhân cùng chuyển về một tài khoản (tài khoản nhận tiền lừa đảo / money mule)
    "R-MULE": ("money_mule", "T1657", "high"),
    # một phiên đăng nhập bị dùng từ IP/thiết bị khác (token bị đánh cắp)
    "R-HIJACK": ("session_hijack", "T1550.004", "critical"),
    # dò mã OTP hoặc dội yêu cầu OTP liên tục (MFA bombing) vào một tài khoản
    "R-OTP": ("otp_abuse", "T1621", "high"),
    # một IP gọi API với tần suất bất thường: cào dữ liệu hoặc làm cạn tài nguyên tầng ứng dụng
    "R-RATE": ("api_abuse", "T1499.003", "medium"),
    # trang quản trị: tài khoản thường dò quyền, hoặc quản trị viên truy cập dồn dập / ngoài giờ
    "R-ADMIN": ("admin_abuse", "T1078", "high"),
    # --- hạ tầng mẫu: Windows Security event của AD mẫu và telemetry của EDR mẫu (rule ở cuối file)
    # một tài khoản xin nhiều vé dịch vụ (RC4) trong thời gian ngắn để bẻ mật khẩu tài khoản dịch vụ ngoại tuyến
    "R-KERBEROAST": ("kerberoasting", "T1558.003", "high"),
    # quyền sao chép thư mục bị dùng bởi tài khoản hoặc máy không phải DC
    "R-DCSYNC": ("dcsync", "T1003.006", "critical"),
    # vé TGT được trình ra có thời hạn vượt chính sách của miền: dấu hiệu vé tự tạo (Golden Ticket)
    "R-TICKET": ("ticket_forgery", "T1558.001", "critical"),
    # đổi tên / ghi tệp hàng loạt trên một máy, xóa bản sao bóng (T1490 đi kèm)
    "R-RANSOM": ("ransomware", "T1486", "critical"),
    "R-IOC": ("ioc_match", "", "high"),   # khớp IOC: kỹ thuật ATT&CK ghi theo từng tín hiệu trong features["mitre_technique"]
}
MULE_WINDOW = timedelta(hours=24)
MULE_SENDERS = 2               # >= 2 người gửi khác nhau tới cùng một tài khoản trong 24 giờ (hạ từ 3: ưu tiên bắt tối đa, ca 2 người gửi để LLM xét)
MULE_NEW_BEN = timedelta(hours=1)
HIJACK_WINDOW = timedelta(hours=12)  # theo thời gian sống của phiên: token bị lấy cắp có thể được dùng lại sau nhiều chục phút (bộ holdout 24/11 lộ ra cửa sổ 30 phút bỏ sót 6/8 vụ)


@dataclass
class Signal:
    rule: str
    entity_type: str  # ip | user | merchant
    entity: str
    first_ts: datetime
    last_ts: datetime
    evidence_ids: list[int]
    features: dict
    entities: dict = field(default_factory=dict)
    hint: str = ""

    @property
    def key(self) -> str:
        return f"{self.rule}:{self.entity_type}:{self.entity}"

    @property
    def sid(self) -> str:
        return f"{self.key}:{int(self.first_ts.timestamp())}"


def is_login(e: dict) -> bool:
    return e.get("event_type") == "login" or (bool(LOGIN_RE.search(e.get("endpoint", ""))) and e.get("method", "POST") in ("POST", ""))


def is_fail(e: dict) -> bool:
    return e.get("result") == "fail" or e.get("status") in (401, 403)


def _clusters(events: list[dict], gap: timedelta) -> list[list[dict]]:
    evs = sorted(events, key=lambda e: (e["ts"], e["id"]))
    out: list[list[dict]] = []
    for e in evs:
        if out and e["ts"] - out[-1][-1]["ts"] <= gap:
            out[-1].append(e)
        else:
            out.append([e])
    return out


def _ents(evs: list[dict]) -> dict:
    ips = sorted({e["ip"] for e in evs if e.get("ip")})
    users = sorted({e["user"] for e in evs if e.get("user")})
    merchants = sorted({(e.get("extra") or {}).get("merchant") for e in evs if (e.get("extra") or {}).get("merchant")})
    accounts = sorted({(e.get("extra") or {}).get("to") for e in evs if e.get("event_type") == "transfer" and (e.get("extra") or {}).get("to")})
    out = {"ips": ips[:20], "users": users[:20], "merchants": merchants[:20]}
    if accounts:
        out["accounts"] = accounts[:20]
    return out


# ------------------------------------------------------------------ R-BRUTE
def rule_brute(events: list[dict], th: dict | None = None) -> list[Signal]:
    min_fails = int((th or {}).get("BRUTE_FAILS", BRUTE_FAILS))
    logins = [e for e in events if is_login(e)]
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in logins:
        by_ip[e.get("ip", "")].append(e)
    out = []
    for ip, evs in by_ip.items():
        if not ip:
            continue
        for cl in _clusters(evs, BRUTE_GAP):
            fails = [e for e in cl if is_fail(e)]
            if len(fails) < min_fails:
                continue
            last_fail = fails[-1]["ts"]
            succ_after = [e for e in cl if not is_fail(e) and e["ts"] >= fails[0]["ts"]]
            users = {e.get("user") for e in fails if e.get("user")}
            devices = {e.get("device") for e in cl if e.get("device")}
            new_dev_flags = [(e.get("extra") or {}).get("new_device") for e in cl if "new_device" in (e.get("extra") or {})]
            dur = max((last_fail - fails[0]["ts"]).total_seconds(), 1)
            known = bool(succ_after) and len(devices) <= 1 and not any(new_dev_flags)
            out.append(Signal(
                rule="R-BRUTE", entity_type="ip", entity=ip, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in fails][:200] + [e["id"] for e in succ_after][:5],
                features={
                    "fail_count": len(fails),
                    "distinct_users": len(users),
                    "success_after_fail": bool(succ_after),
                    "distinct_devices": len(devices),
                    "known_device": known,
                    "duration_s": round(dur, 1),
                    "fails_per_min": round(len(fails) / (dur / 60), 1) if dur >= 60 else len(fails),
                },
                entities=_ents(cl),
                hint="Nhiều lần đăng nhập thất bại từ một IP",
            ))
        # dò chậm: các lần sai cách nhau > 5 phút nên không thành cụm, nhưng cộng lại trong 1 giờ vẫn nhiều
        fails_all = sorted((e for e in evs if is_fail(e)), key=lambda e: (e["ts"], e["id"]))
        covered = {i for s in out if s.entity == ip for i in s.evidence_ids}
        j = 0
        for i, e in enumerate(fails_all):
            while e["ts"] - fails_all[j]["ts"] > BRUTE_SLOW_WINDOW:
                j += 1
            win = fails_all[j:i + 1]
            if len(win) >= BRUTE_SLOW_FAILS and not any(x["id"] in covered for x in win):
                users = {x.get("user") for x in win if x.get("user")}
                dur = max((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1)
                out.append(Signal(
                    rule="R-BRUTE", entity_type="ip", entity=ip, first_ts=win[0]["ts"], last_ts=win[-1]["ts"],
                    evidence_ids=[x["id"] for x in win][:200],
                    features={"fail_count": len(win), "distinct_users": len(users), "success_after_fail": False,
                              "distinct_devices": len({x.get("device") for x in win}), "known_device": False,
                              "duration_s": round(dur, 1), "fails_per_min": round(len(win) / (dur / 60), 2), "slow": True},
                    entities=_ents(win), hint="Đăng nhập sai rải rác nhưng đều đặn từ một IP (dò chậm)",
                ))
                covered |= {x["id"] for x in win}
        # rải mật khẩu rất chậm: một IP sai trên nhiều tài khoản khác nhau trong 6 giờ, hầu như không lần nào thành công
        succ_ip = sorted((e for e in evs if not is_fail(e)), key=lambda e: e["ts"])
        j = 0
        for i, e in enumerate(fails_all):
            while e["ts"] - fails_all[j]["ts"] > SPRAY_SLOW_WINDOW:
                j += 1
            win = fails_all[j:i + 1]
            users = {x.get("user") for x in win if x.get("user")}
            if len(users) < SPRAY_SLOW_DISTINCT or any(x["id"] in covered for x in win):
                continue
            k = i  # gom tiếp các lần sai còn nằm trong cửa sổ 6 giờ tính từ lần đầu
            while k + 1 < len(fails_all) and fails_all[k + 1]["ts"] - win[0]["ts"] <= SPRAY_SLOW_WINDOW:
                k += 1
            win = fails_all[j:k + 1]
            users = {x.get("user") for x in win if x.get("user")}
            n_succ = sum(1 for x in succ_ip if win[0]["ts"] <= x["ts"] <= win[-1]["ts"])
            if n_succ > SPRAY_SLOW_MAX_SUCC * (n_succ + len(win)):
                continue
            dur = max((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1)
            out.append(Signal(
                rule="R-BRUTE", entity_type="ip", entity=ip, first_ts=win[0]["ts"], last_ts=win[-1]["ts"],
                evidence_ids=[x["id"] for x in win][:200],
                features={"fail_count": len(win), "distinct_users": len(users), "success_after_fail": n_succ > 0, "success_count": n_succ,
                          "distinct_devices": len({x.get("device") for x in win}), "known_device": False,
                          "duration_s": round(dur, 1), "fails_per_min": round(len(win) / (dur / 60), 2), "slow": True, "spray": True},
                entities=_ents(win),
                hint="Một IP đăng nhập sai trên nhiều tài khoản khác nhau trong nhiều giờ, gần như không lần nào thành công (rải mật khẩu chậm)",
            ))
            covered |= {x["id"] for x in win}
    # dò chia qua nhiều IP: mỗi IP dưới ngưỡng, nhưng các IP chỉ toàn thất bại cộng lại thì nhiều tài khoản bị thử
    taken = {i for s in out for i in s.evidence_ids}
    succ_ips = {e.get("ip") for e in logins if not is_fail(e)}
    cand = sorted((e for e in logins if is_fail(e) and e.get("ip") and e["ip"] not in succ_ips and e["id"] not in taken),
                  key=lambda e: (e["ts"], e["id"]))
    hit: set[int] = set()
    for width, need in DIST_WINDOWS:
        j = 0
        for i, e in enumerate(cand):
            while e["ts"] - cand[j]["ts"] > width:
                j += 1
            win = cand[j:i + 1]
            if len({x.get("user") for x in win if x.get("user")}) >= need and len({x["ip"] for x in win}) >= DIST_MIN_IPS:
                hit |= {x["id"] for x in win}
    if hit:
        evs_hit = [e for e in cand if e["id"] in hit]
        groups = []
        for cl0 in _clusters(evs_hit, DIST_WINDOWS[-1][0]):
            # tách IP rải nhiều tài khoản (spray) khỏi IP chỉ nhắm một tài khoản: hai kiểu tấn công khác nhau,
            # gom chung thì một chiến dịch che mất chiến dịch kia
            ip_users: dict[str, set] = defaultdict(set)
            for x in cl0:
                ip_users[x["ip"]].add(x.get("user"))
            spray = [x for x in cl0 if len(ip_users[x["ip"]]) >= 2]
            rest = [x for x in cl0 if len(ip_users[x["ip"]]) < 2]
            groups += [g for g in (spray, rest) if g]
        for cl in groups:
            ips = Counter(x["ip"] for x in cl)
            if len(ips) < DIST_MIN_IPS or len({x.get("user") for x in cl if x.get("user")}) < DIST_WINDOWS[0][1]:
                continue
            users = {x.get("user") for x in cl if x.get("user")}
            dur = max((cl[-1]["ts"] - cl[0]["ts"]).total_seconds(), 1)
            top = ips.most_common(1)[0][0]
            out.append(Signal(
                rule="R-BRUTE", entity_type="ipgroup", entity=f"{top}+{len(ips) - 1}", first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[x["id"] for x in cl][:200],
                features={"fail_count": len(cl), "distinct_users": len(users), "distinct_ips": len(ips), "success_after_fail": False,
                          "distinct_devices": len({x.get("device") for x in cl}), "known_device": False,
                          "duration_s": round(dur, 1), "fails_per_min": round(len(cl) / max(dur / 60, 1), 2), "distributed": True,
                          "ips_without_success": True},
                entities=_ents(cl), hint="Nhiều IP chỉ toàn đăng nhập thất bại cùng thử nhiều tài khoản khác nhau (dò chia qua nhiều IP)",
            ))
    # dò phân tán: nhiều IP cùng nhắm một tài khoản (botnet xoay IP để né ngưỡng theo IP)
    by_user: dict[str, list[dict]] = defaultdict(list)
    for e in logins:
        if e.get("user") and is_fail(e):
            by_user[e["user"]].append(e)
    for user, fl in by_user.items():
        fl.sort(key=lambda e: (e["ts"], e["id"]))
        best, slow = None, False
        for width, need, n_ips, is_slow in ((STUFF_WINDOW, STUFF_FAILS, STUFF_IPS, False), (STUFF_SLOW_WINDOW, STUFF_SLOW_FAILS, STUFF_SLOW_IPS, True)):
            j = 0
            for i, e in enumerate(fl):
                while e["ts"] - fl[j]["ts"] > width:
                    j += 1
                w = fl[j:i + 1]
                if len(w) >= need and len({x.get("ip") for x in w if x.get("ip")}) >= n_ips:
                    best, slow = w, is_slow  # cửa sổ mới nhất
            if best:
                break
        if best:
            win = best
            ips = {x.get("ip") for x in win if x.get("ip")}
            dur = max((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1)
            out.append(Signal(
                rule="R-BRUTE", entity_type="user", entity=user, first_ts=win[0]["ts"], last_ts=win[-1]["ts"],
                evidence_ids=[x["id"] for x in win][-200:],
                features={"fail_count": len(win), "distinct_users": 1, "distinct_ips": len(ips), "success_after_fail": False,
                          "distinct_devices": len({x.get("device") for x in win}), "known_device": False,
                          "duration_s": round(dur, 1), "fails_per_min": round(len(win) / max(dur / 60, 1), 1), "distributed": True, "slow": slow},
                entities=_ents(win), hint="Một tài khoản bị đăng nhập sai từ nhiều IP khác nhau" + (" rải trong nhiều giờ (dò phân tán chậm)" if slow else " (dò phân tán)"),
            ))
    return out


# ------------------------------------------------------------------ R-IPN
def rule_ipn(events: list[dict], th: dict | None = None) -> list[Signal]:
    min_bad = 1  # cổng thanh toán thật không gửi IPN sai chữ ký: một lần cũng là dấu hiệu giả mạo
    min_dup = int((th or {}).get("IPN_DUP", IPN_DUP))
    ipns = [e for e in events if e.get("event_type") == "ipn"]
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in ipns:
        by_ip[e.get("ip", "")].append(e)
    out = []
    for ip, evs in by_ip.items():
        for cl in _clusters(evs, IPN_GAP):
            ex = [(e.get("extra") or {}) for e in cl]
            invalid = sum(1 for x in ex if x.get("sig_valid") is False)
            mismatch = sum(1 for x in ex if x.get("amount_match") is False)
            dups = sum(1 for x in ex if x.get("duplicate"))
            valid_dups = sum(1 for x in ex if x.get("duplicate") and x.get("sig_valid") and x.get("amount_match", True))
            if invalid + mismatch < min_bad and dups < min_dup:
                continue
            bad = [e for e, x in zip(cl, ex) if x.get("sig_valid") is False or x.get("amount_match") is False or x.get("duplicate")]
            out.append(Signal(
                rule="R-IPN", entity_type="ip", entity=ip or "unknown", first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in bad][:200],
                features={
                    "total": len(cl), "invalid_sig": invalid, "amount_mismatch": mismatch, "duplicates": dups,
                    "valid_duplicates": valid_dups, "distinct_orders": len({x.get("order") for x in ex}),
                    "distinct_merchants": len({x.get("merchant") for x in ex}),
                },
                entities=_ents(cl),
                hint="IPN sai chữ ký / lệch số tiền / gửi lặp",
            ))
    return out


# ------------------------------------------------------------------ R-ENUM
def _id_pattern(endpoint: str) -> tuple[str, str] | None:
    m = ID_SEG_RE.search(endpoint or "")
    if not m:
        return None
    return ID_SEG_RE.sub("/{id}", endpoint.split("?")[0]), m.group(1)


def rule_enum(events: list[dict], th: dict | None = None) -> list[Signal]:
    min_distinct = int((th or {}).get("ENUM_DISTINCT", ENUM_DISTINCT))
    groups: dict[tuple[str, str], list[tuple[dict, str]]] = defaultdict(list)
    for e in events:
        if e.get("event_type") in ("ipn", "login"):
            continue
        p = _id_pattern(e.get("endpoint", ""))
        if not p:
            continue
        who = e.get("user") or e.get("ip") or ""
        groups[(who, p[0])].append((e, p[1]))
    out = []
    for (who, pattern), items in groups.items():
        evs = [e for e, _ in items]
        idmap = {e["id"]: oid for e, oid in items}
        for cl in _clusters(evs, ENUM_GAP):
            ids = [idmap[e["id"]] for e in cl]
            distinct = list(dict.fromkeys(ids))
            if len(distinct) < min_distinct:
                continue
            denied = [e for e in cl if e.get("status") in (401, 403, 404)]
            ratio = len(denied) / len(cl)
            if ratio < ENUM_DENIED_RATIO and len(distinct) < ENUM_OPEN_DISTINCT:
                continue
            nums = sorted(int(re.sub(r"\D", "", x) or 0) for x in distinct)
            seq = sum(1 for a, b in zip(nums, nums[1:]) if 0 < b - a <= 2) / max(len(nums) - 1, 1)
            et = "user" if cl[0].get("user") else "ip"
            out.append(Signal(
                rule="R-ENUM", entity_type=et, entity=who, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in cl][:200],
                features={"pattern": pattern, "distinct_orders": len(distinct), "denied": len(denied),
                          "denied_ratio": round(ratio, 2), "sequential_ratio": round(seq, 2),
                          "duration_s": round((cl[-1]["ts"] - cl[0]["ts"]).total_seconds(), 1)},
                entities=_ents(cl),
                hint="Truy cập nhiều ID tài nguyên liên tiếp, nhiều lần bị từ chối",
            ))
        # dò chậm: mỗi lần cách nhau > 2 phút
        covered = {i for s in out if s.entity == who and s.features.get("pattern") == pattern for i in s.evidence_ids}
        evs_s = sorted(evs, key=lambda e: (e["ts"], e["id"]))
        j = 0
        for i, e in enumerate(evs_s):
            while e["ts"] - evs_s[j]["ts"] > ENUM_SLOW_WINDOW:
                j += 1
            win = evs_s[j:i + 1]
            distinct = list(dict.fromkeys(idmap[x["id"]] for x in win))
            if len(distinct) >= ENUM_SLOW_DISTINCT and not any(x["id"] in covered for x in win):
                denied = [x for x in win if x.get("status") in (401, 403, 404)]
                out.append(Signal(
                    rule="R-ENUM", entity_type="user" if win[0].get("user") else "ip", entity=who, first_ts=win[0]["ts"],
                    last_ts=win[-1]["ts"], evidence_ids=[x["id"] for x in win][:200],
                    features={"pattern": pattern, "distinct_orders": len(distinct), "denied": len(denied),
                              "denied_ratio": round(len(denied) / len(win), 2), "sequential_ratio": 0.0,
                              "duration_s": round((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1), "slow": True},
                    entities=_ents(win), hint="Truy cập rải rác nhiều mã giao dịch khác nhau trong 1 giờ (dò chậm)",
                ))
                covered |= {x["id"] for x in win}
        j = 0
        for i, e in enumerate(evs_s):  # dò rất chậm: cửa sổ 3 giờ, phần lớn bị từ chối
            while e["ts"] - evs_s[j]["ts"] > ENUM_SLOWER_WINDOW:
                j += 1
            win = evs_s[j:i + 1]
            distinct = list(dict.fromkeys(idmap[x["id"]] for x in win))
            if len(distinct) < ENUM_SLOWER_DISTINCT or any(x["id"] in covered for x in win):
                continue
            denied = [x for x in win if x.get("status") in (401, 403, 404)]
            if len(denied) / len(win) < ENUM_DENIED_RATIO:
                continue
            out.append(Signal(
                rule="R-ENUM", entity_type="user" if win[0].get("user") else "ip", entity=who, first_ts=win[0]["ts"],
                last_ts=win[-1]["ts"], evidence_ids=[x["id"] for x in win][:200],
                features={"pattern": pattern, "distinct_orders": len(distinct), "denied": len(denied),
                          "denied_ratio": round(len(denied) / len(win), 2), "sequential_ratio": 0.0,
                          "duration_s": round((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1), "slow": True},
                entities=_ents(win), hint="Truy cập rải rác nhiều mã giao dịch khác nhau trong 3 giờ, phần lớn bị từ chối (dò rất chậm)",
            ))
            covered |= {x["id"] for x in win}
    return out


# ------------------------------------------------------------------ R-ATO
def rule_ato(events: list[dict], th: dict | None = None) -> list[Signal]:
    by_user: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("user"):
            by_user[e["user"]].append(e)
    out = []
    for user, evs in by_user.items():
        evs.sort(key=lambda e: (e["ts"], e["id"]))
        last_end = datetime.min
        for i, e in enumerate(evs):
            if not (is_login(e) and not is_fail(e)):
                continue
            ex = e.get("extra") or {}
            emu = bool(EMULATOR_RE.search(e.get("device", "")))
            tampered = bool(TAMPER_RE.search(e.get("device", ""))) or ex.get("integrity") == "fail"
            if e["ts"] <= last_end:
                continue
            if not (ex.get("new_device") or emu or tampered or ex.get("new_ip")):
                continue
            after = [x for x in evs[i + 1:] if x["ts"] - e["ts"] <= ATO_WINDOW]
            ben = [x for x in after if x.get("event_type") == "beneficiary_add" and not is_fail(x)]
            tx = [x for x in after if x.get("event_type") == "transfer" and not is_fail(x)]
            if not tx:
                continue
            amount = sum(int((x.get("extra") or {}).get("amount", 0)) for x in tx)
            bal_known = int((tx[0].get("extra") or {}).get("balance_before", 0) or 0)
            bal = bal_known or 1
            new_dev = bool(ex.get("new_device") or emu or tampered)
            drain = bool(bal_known) and amount / bal >= ATO_DRAIN_RATIO
            # người nhận chưa từng xuất hiện trong các lần chuyển trước lần đăng nhập này của chính tài khoản
            seen_to = {(x.get("extra") or {}).get("to") for x in evs[:i] if x.get("event_type") == "transfer"}
            fresh_to = [x for x in tx if (x.get("extra") or {}).get("to") and (x.get("extra") or {}).get("to") not in seen_to]
            both_new = bool(ex.get("new_device")) and bool(ex.get("new_ip"))
            # cần: (thiết bị mới/giả lập + thêm người thụ hưởng) hoặc (thiết bị/IP mới + rút gần hết số dư)
            #   hoặc (thiết bị mới VÀ IP mới cùng lúc + chuyển tới người nhận chưa từng chuyển)
            if not ((new_dev and ben) or drain or (both_new and fresh_to)):
                continue
            mins = round((tx[0]["ts"] - e["ts"]).total_seconds() / 60, 1)
            out.append(Signal(
                rule="R-ATO", entity_type="user", entity=user, first_ts=e["ts"], last_ts=tx[-1]["ts"],
                evidence_ids=[e["id"]] + [x["id"] for x in ben + tx],
                features={"new_device": bool(ex.get("new_device")), "emulator_device": emu, "tampered_device": tampered, "device": e.get("device", "")[:80],
                          "ip_changed": bool(ex.get("new_ip")), "beneficiary_added": len(ben),
                          "transfer_count": len(tx), "transfer_amount": amount, "balance_before": bal,
                          "transfer_ratio": round(min(amount / bal, 1.0), 2) if bal_known else 0.0, "balance_known": bool(bal_known), "minutes_login_to_transfer": mins,
                          "otp_verified": any((x.get("extra") or {}).get("otp_verified") for x in tx),
                          "new_recipient": bool(fresh_to)},
                entities=_ents([e] + ben + tx),
                hint="Đăng nhập thiết bị mới rồi thêm người thụ hưởng và chuyển tiền" if ben
                else "Đăng nhập thiết bị/IP mới rồi chuyển gần hết số dư" if drain
                else "Đăng nhập từ thiết bị mới và IP mới rồi chuyển tới người nhận chưa từng chuyển",
            ))
            last_end = tx[-1]["ts"]
    return out


# ------------------------------------------------------------------ R-EXPLOIT
def exploit_hits(e: dict) -> list[tuple[str, str]]:
    ex = e.get("extra") or {}
    raw = payload_blob(e.get("endpoint", ""), ex.get("query", ""), ex.get("ua", ""), ex.get("hdr", ""), e.get("user", ""), e.get("device", ""), ex.get("body", ""))
    raw = raw[:6000]  # chặn độ dài trước khi chạy regex (log đẩy qua API/tải lên không bị cắt sẵn)
    blob = raw + " " + normalize_payload(raw)
    return [(name, cve) for name, rx, cve in EXPLOIT_SIGS if rx.search(blob)]


def rule_exploit(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Payload khai thác lỗ hổng ứng dụng web/API (Log4Shell, Spring4Shell, path traversal, SQLi, XSS...). Gom theo IP."""
    by_ip: dict[str, list[tuple[dict, list]]] = defaultdict(list)
    for e in events:
        h = exploit_hits(e)
        if h:
            by_ip[e.get("ip", "") or "unknown"].append((e, h))
    out = []
    for ip, items in by_ip.items():
        evs = [e for e, _ in items]
        hmap = {e["id"]: h for e, h in items}
        for cl in _clusters(evs, EXPLOIT_GAP):
            names = sorted({n for e in cl for n, _ in hmap[e["id"]]})
            cves = sorted({c for e in cl for _, c in hmap[e["id"]] if c})
            ok = [e for e in cl if 200 <= int(e.get("status") or 0) < 300]
            out.append(Signal(
                rule="R-EXPLOIT", entity_type="ip", entity=ip, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in cl][:200],
                features={"requests": len(cl), "signatures": names, "cves": cves, "distinct_endpoints": len({e.get("endpoint") for e in cl}),
                          "status_2xx": len(ok), "sample_endpoint": (cl[0].get("endpoint") or "")[:120]},
                entities=_ents(cl),
                hint="Payload khai thác lỗ hổng ứng dụng trong request",
            ))
    return out


# ------------------------------------------------------------------ R-MULE
def rule_mule(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Tài khoản nhận tiền đáng ngờ: nhiều người gửi khác nhau chuyển tới cùng một tài khoản trong 24 giờ."""
    tx = [e for e in events if e.get("event_type") == "transfer" and not is_fail(e) and (e.get("extra") or {}).get("to")]
    bens: dict[tuple[str, str], list] = defaultdict(list)
    for e in events:
        if e.get("event_type") == "beneficiary_add" and not is_fail(e):
            acct = (e.get("extra") or {}).get("account_no")
            if acct and e.get("user"):
                bens[(e["user"], acct)].append(e["ts"])
    by_to: dict[str, list[dict]] = defaultdict(list)
    for e in tx:
        by_to[e["extra"]["to"]].append(e)
    out = []
    for acct, evs in by_to.items():
        evs.sort(key=lambda e: (e["ts"], e["id"]))
        j, best = 0, None
        for i, e in enumerate(evs):
            while e["ts"] - evs[j]["ts"] > MULE_WINDOW:
                j += 1
            if len({x.get("user") for x in evs[j:i + 1] if x.get("user")}) >= MULE_SENDERS:
                best = evs[j:i + 1]  # giữ cửa sổ mới nhất: luôn chứa giao dịch mới, không bị cửa sổ cũ đã xử lý che mất
        if best:
            win = best
            senders = sorted({x.get("user") for x in win if x.get("user")})
            new_ben = {x["user"] for x in win if any(0 <= (x["ts"] - t).total_seconds() <= MULE_NEW_BEN.total_seconds()
                                                     for t in bens.get((x.get("user"), acct), []))}
            amount = sum(int((x.get("extra") or {}).get("amount", 0)) for x in win)
            hours = max((win[-1]["ts"] - win[0]["ts"]).total_seconds() / 3600, 0.01)
            out.append(Signal(
                rule="R-MULE", entity_type="account", entity=acct, first_ts=win[0]["ts"], last_ts=win[-1]["ts"],
                evidence_ids=[x["id"] for x in win][-200:],
                features={"distinct_senders": len(senders), "transfers": len(win), "total_amount": amount,
                          "new_beneficiary_senders": len(new_ben), "hours": round(hours, 2), "minutes": round(hours * 60, 1),
                          "senders_new_ben_ratio": round(len(new_ben) / len(senders), 2)},
                entities={"users": senders[:20], "accounts": [acct], "ips": [], "merchants": []},
                hint="Nhiều người khác nhau cùng chuyển tiền tới một tài khoản",
            ))
    return out


# ------------------------------------------------------------------ R-HIJACK
def rule_hijack(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Một phiên đăng nhập (sid) được dùng từ IP hoặc thiết bị khác: token có thể đã bị đánh cắp."""
    by_sid: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        sid = (e.get("extra") or {}).get("sid")
        if sid and e.get("user"):
            by_sid[sid].append(e)
    out = []
    for sid, evs in by_sid.items():
        evs.sort(key=lambda e: (e["ts"], e["id"]))
        first = evs[0]
        win = [e for e in evs if e["ts"] - first["ts"] <= HIJACK_WINDOW]
        ips = list(dict.fromkeys(e.get("ip") for e in win if e.get("ip")))
        if len(ips) < 2:
            continue
        devs = list(dict.fromkeys(e.get("device") for e in win if e.get("device")))
        origin_ip = first.get("ip")
        moved = [e for e in win if e.get("ip") != origin_ip]
        sensitive = [e for e in moved if e.get("event_type") in ("transfer", "beneficiary_add")]
        mins = round((moved[0]["ts"] - first["ts"]).total_seconds() / 60, 1)
        out.append(Signal(
            rule="R-HIJACK", entity_type="user", entity=first["user"], first_ts=first["ts"], last_ts=win[-1]["ts"],
            evidence_ids=[e["id"] for e in win][:200],
            features={"session": sid[:12], "origin_ip": origin_ip, "other_ips": [i for i in ips if i != origin_ip][:5],
                      "distinct_ips": len(ips), "device_changed": len(devs) >= 2, "devices": [d[:60] for d in devs[:3]],
                      "sensitive_from_new_ip": len(sensitive), "minutes_to_switch": mins},
            # chỉ IP mới vào entities: không đề xuất chặn IP của chính chủ tài khoản
            entities={"users": [first["user"]], "ips": [i for i in ips if i != origin_ip][:10], "merchants": []},
            hint="Cùng một phiên đăng nhập dùng từ IP/thiết bị khác",
        ))
    return out


# ------------------------------------------------------------------ R-OTP
def rule_otp(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Dò mã OTP (nhập sai nhiều lần) hoặc dội yêu cầu gửi OTP vào một tài khoản."""
    by_user: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        r = (e.get("extra") or {}).get("reason")
        if e.get("user") and r in ("otp_invalid", "step_up_otp_sent"):
            by_user[e["user"]].append(e)
    out = []
    for user, evs in by_user.items():
        for cl in _clusters(evs, OTP_WINDOW):
            bad = [e for e in cl if e["extra"]["reason"] == "otp_invalid"]
            sent = [e for e in cl if e["extra"]["reason"] == "step_up_otp_sent"]
            new_dev = any(EMULATOR_RE.search(e.get("device", "")) or TAMPER_RE.search(e.get("device", "")) for e in cl)
            scripted = any(SCRIPT_RE.search(e.get("device", "")) for e in cl)
            # thiết bị giả lập, đã can thiệp hoặc là công cụ script: một lần nhập sai OTP cũng đủ để báo
            if len(bad) < OTP_INVALID and len(sent) < OTP_SENT and not ((new_dev or scripted) and bad):
                continue
            ips = sorted({e.get("ip") for e in cl if e.get("ip")})
            out.append(Signal(
                rule="R-OTP", entity_type="user", entity=user, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in cl][:200],
                features={"otp_invalid": len(bad), "otp_sent": len(sent), "distinct_ips": len(ips), "suspicious_device": bool(new_dev),
                          "duration_s": round((cl[-1]["ts"] - cl[0]["ts"]).total_seconds(), 1)},
                entities=_ents(cl), hint="Nhập sai OTP nhiều lần hoặc yêu cầu gửi OTP liên tục cho một tài khoản",
            ))
    return out


# ------------------------------------------------------------------ R-RATE
def rule_rate(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Một IP gọi API với tần suất bất thường (cào dữ liệu, làm cạn tài nguyên tầng ứng dụng). Không tính IPN của cổng thanh toán."""
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("ip") and e.get("event_type") != "ipn":
            by_ip[e["ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        if len(evs) < RATE_REQS:
            continue
        evs.sort(key=lambda e: (e["ts"], e["id"]))
        j, best = 0, None
        for i, e in enumerate(evs):
            while e["ts"] - evs[j]["ts"] > RATE_WINDOW:
                j += 1
            if i - j + 1 >= RATE_REQS and (best is None or i - j + 1 >= len(best)):
                best = evs[j:i + 1]
        if best:
            eps = Counter(ID_SEG_RE.sub("/{id}", (e.get("endpoint") or "").split("?")[0]) for e in best)
            denied = sum(1 for e in best if int(e.get("status") or 0) in (401, 403, 404, 429))
            dur = max((best[-1]["ts"] - best[0]["ts"]).total_seconds(), 1)
            out.append(Signal(
                rule="R-RATE", entity_type="ip", entity=ip, first_ts=best[0]["ts"], last_ts=best[-1]["ts"],
                evidence_ids=[e["id"] for e in best][-200:],
                features={"requests": len(best), "per_minute": round(len(best) / dur * 60), "distinct_users": len({e.get("user") for e in best if e.get("user")}),
                          "top_endpoint": eps.most_common(1)[0][0][:80], "distinct_endpoints": len(eps), "denied_ratio": round(denied / len(best), 2)},
                entities=_ents(best), hint="Một IP gọi API với tần suất rất cao",
            ))
    return out


# ------------------------------------------------------------------ R-ADMIN
def rule_admin(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Trang quản trị: tài khoản thường dò quyền (bị từ chối nhiều lần), hoặc quản trị viên truy cập dồn dập / ngoài giờ làm việc."""
    by_user: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("event_type") == "admin" or "/admin/" in (e.get("endpoint") or ""):
            by_user[e.get("user") or e.get("ip") or ""].append(e)
    out = []
    for who, evs in by_user.items():
        for cl in _clusters(evs, ADMIN_WINDOW):
            denied = [e for e in cl if int(e.get("status") or 0) in (401, 403)]
            ok = [e for e in cl if 200 <= int(e.get("status") or 0) < 300]
            if len(denied) < ADMIN_DENIED and len(ok) < ADMIN_BURST:
                continue
            hour_vn = (cl[0]["ts"] + timedelta(hours=7)).hour
            out.append(Signal(
                rule="R-ADMIN", entity_type="user" if cl[0].get("user") else "ip", entity=who, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[e["id"] for e in cl][:200],
                features={"denied": len(denied), "allowed": len(ok), "off_hours": hour_vn < 6 or hour_vn >= 22,
                          "distinct_ips": len({e.get("ip") for e in cl if e.get("ip")}),
                          "duration_s": round((cl[-1]["ts"] - cl[0]["ts"]).total_seconds(), 1)},
                entities=_ents(cl), hint="Truy cập bất thường vào trang quản trị",
            ))
    return out


# ================================================================== hạ tầng mẫu: AD và EDR
# Event của DC mẫu (event_type ad_*) và EDR mẫu (edr_*) đi riêng: rule web ở trên không nhìn thấy chúng, rule dưới đây chỉ
# nhìn thấy chúng (run_rules tách hai nhóm). Ba bộ đánh giá cũ không có event ad_*/edr_* nên tín hiệu trên đó không đổi.
HOST_EVENT_PREFIXES = ("ad_", "edr_")
KERB_WINDOW = timedelta(minutes=10)
KERB_RC4_SERVICES = 4          # >= 4 tài khoản dịch vụ khác nhau được cấp vé RC4 cho cùng một người xin trong 10 phút
KERB_ANY_SERVICES = 8          # hoặc >= 8 tài khoản dịch vụ khác nhau bất kể kiểu mã hóa (Kerberoasting xin vé AES để né rule RC4)
KERB_SLOW_WINDOW = timedelta(hours=1)   # Kerberoasting chậm: tài khoản người dùng thường xin vé RC4 cho >= 3 tài khoản dịch vụ trong 1 giờ
KERB_SLOW_RC4 = 3
KERB_CONTEXT = timedelta(hours=1)  # tìm phiên đăng nhập từ xa / đặc quyền của người xin trong 1 giờ trước đó
DCSYNC_GAP = timedelta(minutes=10)
DCSYNC_HISTORY = timedelta(hours=24)  # đếm các lượt sao chép trước đó của cùng tài khoản từ cùng máy (đồng bộ định kỳ hợp lệ)
REPLICATION_GUIDS = {"1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes",
                     "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "DS-Replication-Get-Changes-All"}
TICKET_MAX_HOURS = 10.0        # thời hạn tối đa của vé người dùng theo chính sách Kerberos mặc định của miền
TICKET_SKEW_HOURS = 5 / 60     # chênh lệch đồng hồ cho phép mặc định (5 phút)
TICKET_RENEW_MAX_HOURS = 7 * 24  # thời hạn gia hạn tối đa mặc định (7 ngày)
TICKET_GAP = timedelta(minutes=10)
RANSOM_GAP = timedelta(minutes=3)
RANSOM_WINDOW = timedelta(minutes=5)
RANSOM_FILE_OPS = 100          # >= 100 lần ghi/đổi tên/xóa tệp bởi một tiến trình trên một máy trong 5 phút
RANSOM_NOTE_DIRS = 3           # cùng một tên tệp được tạo ở >= 3 thư mục (thư đòi tiền)
SHADOW_RE = re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete"
                       r"|bcdedit(\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no|wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup))", re.I)
# phần mở rộng thường gặp khi phần mềm hợp lệ đổi tên tệp (bản sao lưu, xoay vòng log, tệp tạm)
KNOWN_EXT = {"xlsx", "xls", "docx", "doc", "pdf", "pptx", "csv", "txt", "jpg", "png", "zip", "7z", "rar", "bak", "old", "tmp", "log",
             "dll", "js", "config", "css", "map", "json", "xml", "gz", "vhdx", "vbk", "1", "2", "3", "4", "5", "6", "7", "8", "9"}


def is_host_event(e: dict) -> bool:
    return str(e.get("event_type") or "").startswith(HOST_EVENT_PREFIXES)


def _x(e: dict) -> dict:
    return e.get("extra") or {}


def _short(name: str) -> str:
    return (name or "").split(".")[0].upper()


def _internal_ip(ip: str) -> bool:
    """Địa chỉ mạng nội bộ (RFC 1918, loopback, link-local). Không dùng ipaddress.is_private vì nó coi cả dải tài liệu RFC 5737 là nội bộ."""
    import ipaddress

    try:
        a = ipaddress.ip_address((ip or "").replace("::ffff:", ""))
    except ValueError:
        return True  # không đọc được thì không coi là IP công cộng (không đưa vào danh sách chặn)
    nets = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "::1/128", "fe80::/10")
    return any(a in ipaddress.ip_network(n) for n in nets if a.version == ipaddress.ip_network(n).version)


def _dc_hosts(events: list[dict]) -> set[str]:
    """DC là máy ghi event cấp vé Kerberos hoặc nhận yêu cầu sao chép (suy ra từ chính log, không cần danh sách cấu hình)."""
    return {_short(_x(e).get("computer", "")) for e in events if e.get("event_type") in ("ad_tgt", "ad_tgs", "ad_replication")}


def _host_ents(evs: list[dict], *, accounts: list[str], hosts: list[str], ips: list[str] | None = None, services: list[str] | None = None) -> dict:
    out = {"ips": sorted({i for i in (ips or []) if i and not _internal_ip(i)})[:20], "users": [], "merchants": [],
           "hosts": sorted({h for h in hosts if h})[:20], "ad_accounts": sorted({a for a in accounts if a})[:20]}
    if services:
        out["services"] = sorted(set(services))[:20]
    return out


def _windows(evs: list[dict], width: timedelta, ok) -> list[list[dict]]:
    """Các cửa sổ trượt không chồng nhau, mỗi cửa sổ mở rộng tối đa trong `width` kể từ sự kiện đầu, thỏa điều kiện ok(win)."""
    evs = sorted(evs, key=lambda e: (e["ts"], e["id"]))
    out, j, i = [], 0, 0
    while i < len(evs):
        while evs[i]["ts"] - evs[j]["ts"] > width:
            j += 1
        if ok(evs[j:i + 1]):
            k = i
            while k + 1 < len(evs) and evs[k + 1]["ts"] - evs[j]["ts"] <= width:
                k += 1
            out.append(evs[j:k + 1])
            i = j = k + 1
            continue
        i += 1
    return out


def _context(events: list[dict], account: str, lo: datetime, hi: datetime) -> tuple[list[dict], list[dict]]:
    """Phiên đăng nhập từ xa (4624 LogonType 10) và 4672 (đặc quyền) của tài khoản trong [lo, hi]."""
    remote, priv = [], []
    for e in events:
        if e.get("event_type") != "ad_logon" or (e.get("user") or "").lower() != account or not (lo <= e["ts"] <= hi):
            continue
        ex = _x(e)
        if ex.get("event_id") == 4624 and ex.get("logon_type") == 10:
            remote.append(e)
        elif ex.get("event_id") == 4672:
            priv.append(e)
    return remote, priv


# ------------------------------------------------------------------ R-KERBEROAST
def rule_kerberoast(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Một tài khoản xin vé dịch vụ cho nhiều tài khoản dịch vụ (có SPN) trong 10 phút, nhất là vé RC4 (T1558.003).

    Chỉ xét vé tới tài khoản người dùng có SPN: vé tới tài khoản máy (tên kết thúc bằng $) và krbtgt mã hóa bằng khóa ngẫu nhiên dài,
    không bẻ được nên không phải mục tiêu. Xin chậm: tài khoản người dùng thường (không phải tài khoản dịch vụ) xin vé RC4 cho
    >= 3 tài khoản dịch vụ trong 1 giờ cũng bị bắt; tài khoản dịch vụ gọi dịch vụ cũ chỉ hỗ trợ RC4 thì không tính.
    Giới hạn: kẻ tấn công xin vé AES và rải dưới 8 dịch vụ trong 10 phút thì lọt."""
    min_rc4 = int((th or {}).get("KERB_RC4_SERVICES", KERB_RC4_SERVICES))
    tgs = [e for e in events if e.get("event_type") == "ad_tgs" and e.get("result") != "fail"
           and _x(e).get("service") and not str(_x(e)["service"]).endswith("$") and str(_x(e)["service"]).lower() != "krbtgt"]
    by_acct: dict[str, list[dict]] = defaultdict(list)
    for e in tgs:
        by_acct[(e.get("user") or "").lower()].append(e)
    out = []

    def ok(win):
        svc = {_x(x)["service"] for x in win}
        rc4 = {_x(x)["service"] for x in win if _x(x).get("ticket_encryption") == "0x17"}
        return len(rc4) >= min_rc4 or len(svc) >= KERB_ANY_SERVICES

    # tài khoản dịch vụ = tài khoản từng là đích của vé dịch vụ (có SPN); người xin là tài khoản dịch vụ thì thường là ứng dụng gọi dịch vụ cũ
    svc_accts = {str(_x(e)["service"]).lower() for e in tgs}

    def ok_slow(win):
        return len({_x(x)["service"] for x in win if _x(x).get("ticket_encryption") == "0x17"}) >= KERB_SLOW_RC4

    for acct, evs in by_acct.items():
        if not acct:
            continue
        wins = _windows(evs, KERB_WINDOW, ok)
        if acct not in svc_accts:
            used = {x["id"] for w in wins for x in w}
            wins += [w for w in _windows([e for e in evs if e["id"] not in used], KERB_SLOW_WINDOW, ok_slow)]
        for win in wins:
            svc = sorted({_x(x)["service"] for x in win})
            rc4 = sorted({_x(x)["service"] for x in win if _x(x).get("ticket_encryption") == "0x17"})
            n_rc4 = sum(1 for x in win if _x(x).get("ticket_encryption") == "0x17")
            remote, priv = _context(events, acct, win[0]["ts"] - KERB_CONTEXT, win[-1]["ts"])
            hosts = sorted({x.get("device") for x in win if x.get("device")})
            rips = sorted({x.get("ip") for x in remote if x.get("ip") and not _internal_ip(x["ip"])})
            dur = max((win[-1]["ts"] - win[0]["ts"]).total_seconds(), 1)
            out.append(Signal(
                rule="R-KERBEROAST", entity_type="ad_account", entity=acct, first_ts=win[0]["ts"], last_ts=win[-1]["ts"],
                evidence_ids=[x["id"] for x in win][:150] + [x["id"] for x in remote][-5:] + [x["id"] for x in priv][-3:],
                features={"distinct_services": len(svc), "rc4_services": len(rc4), "aes_services": len(set(svc) - set(rc4)),
                          "rc4_ratio": round(n_rc4 / len(win), 2), "tickets": len(win), "services": svc[:10],
                          "source_hosts": hosts[:5], "duration_s": round(dur, 1), "privileged_logon": bool(priv),
                          "remote_logon_public_ips": rips[:5]},
                entities=_host_ents(win, accounts=[acct], hosts=hosts, ips=rips, services=svc),
                hint="Một tài khoản xin vé dịch vụ cho nhiều tài khoản dịch vụ trong thời gian ngắn" + (" (vé RC4)" if rc4 else ""),
            ))
    return out


# ------------------------------------------------------------------ R-DCSYNC
def rule_dcsync(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Quyền sao chép thư mục (DS-Replication-Get-Changes / -All, event 4662 AccessMask 0x100) bị dùng bởi tài khoản không phải
    tài khoản máy của một DC (T1003.006). DC được suy ra từ log (máy cấp vé Kerberos / nhận yêu cầu sao chép).
    Máy nguồn lấy bằng cách nối SubjectLogonId của 4662 với 4624 LogonType 3 trên cùng DC."""
    reps = [e for e in events if e.get("event_type") == "ad_replication" and str(_x(e).get("access_mask", "")).lower() == "0x100"
            and any(g in str(_x(e).get("properties", "")).lower() for g in REPLICATION_GUIDS)]
    if not reps:
        return []
    dcs = _dc_hosts(events)
    logons = {(_short(_x(e).get("computer", "")), _x(e).get("target_logon_id")): e for e in events
              if e.get("event_type") == "ad_logon" and _x(e).get("event_id") == 4624 and _x(e).get("target_logon_id")}
    by_acct: dict[str, list[dict]] = defaultdict(list)
    for e in reps:
        by_acct[(e.get("user") or _x(e).get("subject_user") or "").lower()].append(e)
    out = []
    for acct, evs in by_acct.items():
        if not acct or (acct.endswith("$") and acct[:-1].upper() in dcs):
            continue  # DC sao chép với DC: hợp lệ
        cls = _clusters(evs, DCSYNC_GAP)
        for n, cl in enumerate(cls):
            joined = [logons[k] for k in dict.fromkeys((_short(_x(x).get("computer", "")), _x(x).get("subject_logon_id")) for x in cl) if k in logons]
            src_hosts = sorted({x.get("device") for x in joined if x.get("device")})
            src_ips = sorted({x.get("ip") for x in joined if x.get("ip")})
            prior = [c for c in cls[:n] if cl[0]["ts"] - c[-1]["ts"] <= DCSYNC_HISTORY
                     and {x.get("device") for x in [logons.get((_short(_x(y).get("computer", "")), _x(y).get("subject_logon_id"))) for y in c] if x} & set(src_hosts)]
            rights = sorted({name for x in cl for g, name in REPLICATION_GUIDS.items() if g in str(_x(x).get("properties", "")).lower()})
            failed = sum(1 for x in cl if x.get("result") == "fail")
            out.append(Signal(
                rule="R-DCSYNC", entity_type="ad_account", entity=acct, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[x["id"] for x in joined][:10] + [x["id"] for x in cl][:150],
                features={"account": acct, "machine_account": acct.endswith("$"), "requester_is_dc": False,
                          "source_hosts": src_hosts[:5], "source_host_is_dc": bool(set(h.upper() for h in src_hosts) & dcs),
                          "source_known": bool(joined), "rights": rights, "get_changes_all": "DS-Replication-Get-Changes-All" in rights,
                          "events": len(cl), "denied": failed, "target_dcs": sorted({_short(_x(x).get("computer", "")) for x in cl}),
                          "prior_bursts_24h": len(prior)},
                entities=_host_ents(cl, accounts=[acct], hosts=[h for h in src_hosts if h.upper() not in dcs], ips=src_ips),
                hint="Tài khoản không phải DC dùng quyền sao chép thư mục (DCSync)",
            ))
    return out


# ------------------------------------------------------------------ R-TICKET
def rule_ticket(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Vé TGT được trình ra khi xin vé dịch vụ có thời hạn vượt chính sách của miền (mặc định 10 giờ, gia hạn tối đa 7 ngày):
    dấu hiệu vé tự tạo bằng khóa krbtgt (Golden Ticket, T1558.001).

    Dựa vào trường thời hạn TGT của cảm biến Kerberos trên DC (event 4769 gốc không có). Thêm một dấu hiệu không phụ thuộc thời hạn:
    vé dịch vụ được xin từ một máy mà DC chưa từng cấp TGT cho tài khoản đó (không có 4768 trong 10 giờ trước), rồi tài khoản đó
    đăng nhập đặc quyền (4672) vào máy chủ đích. Giới hạn: vé thật bị đánh cắp dùng lại trên chính máy đã xin TGT thì lọt."""
    max_h = float((th or {}).get("TICKET_MAX_HOURS", TICKET_MAX_HOURS)) + TICKET_SKEW_HOURS
    bad = [e for e in events if e.get("event_type") == "ad_tgs" and _x(e).get("tgt_lifetime_h") is not None
           and (float(_x(e)["tgt_lifetime_h"]) > max_h or float(_x(e).get("tgt_age_h") or 0) > TICKET_RENEW_MAX_HOURS + TICKET_SKEW_HOURS)]
    by_key: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in bad:
        by_key[((e.get("user") or "").lower(), e.get("device") or e.get("ip") or "")].append(e)
    # vé không có TGT do DC cấp từ máy đó trong 10 giờ trước, rồi đăng nhập đặc quyền vào máy đích
    issued: dict[tuple[str, str], list] = defaultdict(list)
    for e in events:
        if e.get("event_type") == "ad_tgt" and _x(e).get("event_id") == 4768 and e.get("result") != "fail":
            issued[((e.get("user") or "").lower(), e.get("ip") or "")].append(e["ts"])
    priv = [e for e in events if e.get("event_type") == "ad_logon" and _x(e).get("event_id") == 4672]
    bad_set = {e["id"] for e in bad}
    for e in events:
        if e.get("event_type") != "ad_tgs" or e["id"] in bad_set or e.get("result") == "fail":
            continue
        svc = str(_x(e).get("service", ""))
        acct = (e.get("user") or "").lower()
        if not svc.endswith("$") or not acct:
            continue
        if any(e["ts"] - timedelta(hours=TICKET_MAX_HOURS) <= t <= e["ts"] for t in issued.get((acct, e.get("ip") or ""), [])):
            continue
        host = _short(svc.rstrip("$"))
        if any((x.get("user") or "").lower() == acct and _short(_x(x).get("computer", "")) == host
               and e["ts"] <= x["ts"] <= e["ts"] + timedelta(minutes=5) for x in priv):
            bad.append(e)
            by_key[(acct, e.get("device") or e.get("ip") or "")].append(e)
    bad_ids = {e["id"] for e in bad}
    normal_rc4_tgt = sum(1 for e in events if e.get("event_type") == "ad_tgs" and e["id"] not in bad_ids and _x(e).get("tgt_encryption") == "0x17")
    out = []
    for (acct, src), evs in by_key.items():
        for cl in _clusters(evs, TICKET_GAP):
            targets = sorted({h for h in (_short(str(_x(x).get("service", "")).rstrip("$")) if str(_x(x).get("service", "")).endswith("$")
                                          else "" for x in cl) if h})
            after = [e for e in events if e.get("event_type") == "ad_logon" and (e.get("user") or "").lower() == acct
                     and _short(_x(e).get("computer", "")) in targets and cl[0]["ts"] <= e["ts"] <= cl[-1]["ts"] + timedelta(minutes=5)]
            lt = max(float(_x(x)["tgt_lifetime_h"]) for x in cl)
            out.append(Signal(
                rule="R-TICKET", entity_type="ad_account", entity=acct, first_ts=cl[0]["ts"], last_ts=cl[-1]["ts"],
                evidence_ids=[x["id"] for x in cl][:150] + [x["id"] for x in after][:20],
                features={"max_tgt_lifetime_h": round(lt, 1), "max_tgt_age_h": round(max(float(_x(x).get("tgt_age_h") or 0) for x in cl), 1),
                          "policy_max_h": round(max_h, 2), "tgt_rc4": any(_x(x).get("tgt_encryption") == "0x17" for x in cl),
                          "other_tgt_rc4": normal_rc4_tgt, "requests": len(cl), "rejected": sum(1 for x in cl if x.get("result") == "fail"),
                          "services": sorted({_x(x).get("service", "") for x in cl})[:10], "target_hosts": targets[:5],
                          "privileged_logon_on_target": any(_x(e).get("event_id") == 4672 for e in after), "source_host": src,
                          "no_tgt_issued": not any(float(_x(x)["tgt_lifetime_h"]) > max_h for x in cl if _x(x).get("tgt_lifetime_h") is not None)},
                entities=_host_ents(cl, accounts=[acct], hosts=[src] + targets if src and not src[0].isdigit() else targets),
                hint="Vé TGT có thời hạn vượt chính sách của miền (dấu hiệu vé tự tạo)" if lt > max_h
                else "Vé dịch vụ xin bằng TGT mà DC chưa cấp cho tài khoản này từ máy này, rồi đăng nhập đặc quyền vào máy chủ (dấu hiệu vé tự tạo)",
            ))
    return out


# ------------------------------------------------------------------ R-RANSOM
def _ext(path: str) -> str:
    tail = (path or "").rsplit("\\", 1)[-1]
    return tail.rsplit(".", 1)[-1].lower() if "." in tail else ""


def rule_ransom(events: list[dict], th: dict | None = None) -> list[Signal]:
    """Trên một máy: một tiến trình ghi / đổi tên / xóa >= 100 tệp trong 5 phút (T1486), hoặc có lệnh xóa bản sao bóng / tắt khôi phục
    (T1490), hoặc diệt virus báo mã độc tống tiền. Sao lưu và triển khai hợp lệ cũng ghi nhiều tệp nên vẫn bị bắt (để tác tử xét).

    Mỗi tiến trình vượt ngưỡng là một tín hiệu riêng, để một tiến trình hợp lệ ồn ào (triển khai, sao lưu) chạy cùng lúc không che mất
    tiến trình mã hóa; lệnh xóa bản sao bóng, thư đòi tiền, cảnh báo diệt virus gắn vào tiến trình đáng ngờ nhất của cụm."""
    min_ops = int((th or {}).get("RANSOM_FILE_OPS", RANSOM_FILE_OPS))
    by_host: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if str(e.get("event_type") or "").startswith("edr_"):
            by_host[_x(e).get("host") or e.get("device") or ""].append(e)
    out = []
    for host, evs in by_host.items():
        if not host:
            continue
        # chỉ gom các sự kiện đáng ngờ (cửa sổ ghi tệp vượt ngưỡng của một tiến trình, lệnh xóa bản sao bóng, cảnh báo diệt virus),
        # để thao tác tệp bình thường của người dùng trên máy chủ tệp không nối các vụ cách nhau nhiều giờ thành một cụm
        by_proc_all: dict[str, list[dict]] = defaultdict(list)
        for e in evs:
            if e.get("event_type") == "edr_file" and _x(e).get("op") in ("write", "rename", "delete"):
                by_proc_all[_x(e).get("process", "")].append(e)
        hot: dict[int, dict] = {}
        for pe in by_proc_all.values():
            pe.sort(key=lambda e: (e["ts"], e["id"]))
            j = 0
            for i, e in enumerate(pe):
                while e["ts"] - pe[j]["ts"] > RANSOM_WINDOW:
                    j += 1
                if i - j + 1 >= min_ops:
                    hot.update((x["id"], x) for x in pe[j:i + 1])
        for e in evs:
            if (e.get("event_type") == "edr_process" and SHADOW_RE.search(str(_x(e).get("cmdline", "")))) or \
                    (e.get("event_type") == "edr_av" and _x(e).get("category") == "ransomware"):
                hot[e["id"]] = e
        if not hot:
            continue
        creates_all = [e for e in evs if e.get("event_type") == "edr_file" and _x(e).get("op") == "create"]
        for cl in _clusters(list(hot.values()), RANSOM_GAP):
            by_proc: dict[str, list[dict]] = defaultdict(list)
            for e in cl:
                if e.get("event_type") == "edr_file":
                    by_proc[_x(e).get("process", "")].append(e)
            cands = []
            for proc, pe in by_proc.items():
                pe.sort(key=lambda e: (e["ts"], e["id"]))
                j, best = 0, []
                for i, e in enumerate(pe):
                    while e["ts"] - pe[j]["ts"] > RANSOM_WINDOW:
                        j += 1
                    if i - j + 1 > len(best):
                        best = pe[j:i + 1]
                if len(best) >= min_ops:
                    cands.append((proc, best))
            shadow = [e for e in cl if e.get("event_type") == "edr_process"]
            av = [e for e in cl if e.get("event_type") == "edr_av"]
            if not cands and not shadow and not av:
                continue  # mảnh rời của một cửa sổ nóng (vài lần ghi ngay trước đợt lớn), không tự đủ ngưỡng
            lo, hi = cl[0]["ts"] - RANSOM_GAP, cl[-1]["ts"] + RANSOM_GAP
            creates = [e for e in creates_all if lo <= e["ts"] <= hi]

            def unknown_appended(w):
                return sum(1 for e in w if _x(e).get("op") == "rename" and str(_x(e).get("new_path", "")).startswith(str(_x(e).get("path", "")) + ".")
                           and _ext(_x(e).get("new_path", "")) not in KNOWN_EXT)

            cands.sort(key=lambda c: (-unknown_appended(c[1]), -len(c[1])))
            for k, (proc, best) in enumerate(cands or [("", [])]):
                sh, avk = (shadow, av) if k == 0 else ([], [])
                procs = {proc} if proc else set()
                procs |= {str(_x(e).get("parent_image", "")) for e in sh} | {str(_x(e).get("path", "")) for e in avk}
                mine = [e for e in creates if _x(e).get("process") in procs or not proc]
                out.append(_ransom_signal(host, proc, best, sh, avk, mine))
    return out


def _ransom_signal(host: str, proc: str, best: list[dict], shadow: list[dict], av: list[dict], creates: list[dict]) -> Signal:
    renames = [e for e in best if _x(e).get("op") == "rename"]
    appended = [e for e in renames if str(_x(e).get("new_path", "")).startswith(str(_x(e).get("path", "")) + ".")]
    new_ext = Counter(_ext(_x(e).get("new_path", "")) for e in renames)
    top_ext = new_ext.most_common(1)[0][0] if new_ext else ""
    note_names = Counter(str(_x(e).get("path", "")).rsplit("\\", 1)[-1].lower() for e in creates)
    note_name, note_n = note_names.most_common(1)[0] if note_names else ("", 0)
    notes = [e for e in creates if str(_x(e).get("path", "")).rsplit("\\", 1)[-1].lower() == note_name] if note_n >= RANSOM_NOTE_DIRS else []
    ev = sorted(shadow + av + notes + best[:120], key=lambda e: (e["ts"], e["id"]))
    accts = sorted({(x.get("user") or "").lower() for x in ev if x.get("user") and x.get("user") != "SYSTEM"})
    cmd = str(_x(shadow[0]).get("cmdline", ""))[:120] if shadow else ""
    return Signal(
        rule="R-RANSOM", entity_type="host", entity=host, first_ts=ev[0]["ts"], last_ts=ev[-1]["ts"],
        evidence_ids=[x["id"] for x in ev][:200],
        features={"file_ops_5min": len(best), "top_process": proc[-80:], "renames": len(renames),
                  "appended_ext_ratio": round(len(appended) / len(renames), 2) if renames else 0.0, "top_new_ext": top_ext,
                  "unknown_ext": bool(top_ext) and top_ext not in KNOWN_EXT,
                  "distinct_dirs": len({str(_x(e).get("path", "")).rsplit("\\", 1)[0] for e in best}),
                  "ransom_notes": len(notes), "shadow_delete": len(shadow), "shadow_cmd": cmd,
                  "shadow_scope_all": any(re.search(r"(/all|shadowcopy\s+delete|recoveryenabled|delete\s+catalog)", str(_x(x).get("cmdline", "")), re.I)
                                          for x in shadow),
                  "av_ransomware": len(av), "accounts": accts[:5]},
        entities=_host_ents(ev, accounts=accts, hosts=[host]),
        hint="Ghi hoặc đổi tên tệp hàng loạt, xóa bản sao bóng trên một máy" if shadow else "Ghi hoặc đổi tên tệp hàng loạt trên một máy",
    )


ALL_RULES = [rule_brute, rule_ipn, rule_enum, rule_ato, rule_exploit, rule_mule, rule_hijack, rule_otp, rule_rate, rule_admin]
HOST_RULES = [rule_kerberoast, rule_dcsync, rule_ticket, rule_ransom]


# Ngưỡng chỉnh được (qua quyết định "chỉnh ngưỡng rule" đã duyệt): rule -> (tham số, mặc định, mô tả)
TUNABLE = {
    "R-BRUTE": ("BRUTE_FAILS", BRUTE_FAILS, "số lần đăng nhập thất bại tối thiểu từ một IP"),
    "R-IPN": ("IPN_DUP", IPN_DUP, "số IPN gửi lặp tối thiểu"),
    "R-ENUM": ("ENUM_DISTINCT", ENUM_DISTINCT, "số mã giao dịch khác nhau tối thiểu"),
}


def run_rules(events: list[dict], th: dict | None = None) -> list[Signal]:
    web = [e for e in events if not is_host_event(e)]
    host = [e for e in events if is_host_event(e)] if len(web) != len(events) else []
    out: list[Signal] = []
    for r in ALL_RULES:
        out.extend(r(web, th))
    if host:
        for r in HOST_RULES:
            out.extend(r(host, th))
    # đối chiếu IOC (Threat Intel / SIEM): import muộn vì ioc_rule dùng Signal của module này; lỗi thì bỏ qua, không làm hỏng rule khác
    try:
        from .ioc_rule import rule_ioc

        out.extend(rule_ioc(events, th))
    except Exception as e:  # pragma: no cover
        import logging

        logging.getLogger(__name__).warning("R-IOC lỗi, bỏ qua: %s", e)
    return out
