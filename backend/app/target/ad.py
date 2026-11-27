"""AD mẫu: miền Active Directory giả `vimau.local` ghi Windows Security event thành LogRow.

Dữ liệu giả hoàn toàn (tên miền, máy, tài khoản do nhóm đặt), không phải hạ tầng của MoMo.

Cách ghi một event Windows vào bảng log chung (không đổi models.py):
- event_type: ad_tgt (4768/4771), ad_tgs (4769), ad_logon (4624/4625/4672), ad_replication (4662), ad_account (4724/4725)
- endpoint:   "winlog:<máy ghi log>:Security:<event id>" (không có dấu "/" để rule web không hiểu nhầm là đường dẫn API)
- user = tài khoản, ip = địa chỉ máy nguồn (IPv4), device = tên máy nguồn; các trường Windows nằm trong `extra`.

Ngữ nghĩa event dùng ở đây (đã chắc chắn):
- 4624 đăng nhập thành công (LogonType 2 tại máy, 3 qua mạng, 10 từ xa RDP), 4625 đăng nhập thất bại,
  4672 gán đặc quyền cho phiên mới (tài khoản quản trị).
- 4768 yêu cầu vé TGT; 4769 yêu cầu vé dịch vụ (TGS); 4771 tiền xác thực Kerberos thất bại (mã 0x18 = sai mật khẩu).
- Mã kiểu mã hóa vé: 0x11 AES128, 0x12 AES256, 0x17 RC4-HMAC.
- Mã lỗi Kerberos: 0x12 tài khoản bị vô hiệu/khóa (KDC_ERR_CLIENT_REVOKED), 0x18 sai mật khẩu (KDC_ERR_PREAUTH_FAILED),
  0x1F kiểm tra toàn vẹn thất bại (KRB_AP_ERR_BAD_INTEGRITY, dùng khi vé TGT giả không giải mã được sau khi đổi khóa krbtgt).
- 4662 thao tác trên đối tượng thư mục; DCSync để lại 4662 với AccessMask 0x100 (Control Access) và Properties chứa GUID quyền mở rộng
  DS-Replication-Get-Changes {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2} hoặc DS-Replication-Get-Changes-All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}.
- 4724 đặt lại mật khẩu tài khoản, 4725 vô hiệu tài khoản.

Phần KHÔNG có trong event Windows gốc, ghi rõ để không hiểu nhầm:
- `tgt_lifetime_h`, `tgt_age_h`, `tgt_encryption` trong 4769 là trường của một "cảm biến Kerberos trên DC" mô phỏng (kiểu cảm biến danh tính
  đọc lưu lượng Kerberos tới DC). Event 4769 gốc không có thời hạn của vé TGT được trình ra.
- `object_type` ghi bằng chữ "domainDNS" (không ghi GUID lớp đối tượng vì nhóm không chắc giá trị).
- `right` là tên quyền đọc từ GUID để người đọc dễ hiểu, event gốc chỉ có GUID.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

DOMAIN = "vimau.local"
NETBIOS = "VIMAU"
DCS = {"DC01": "10.10.0.11", "DC02": "10.10.0.12"}
SERVERS = {
    "SRV-WEB01": ("10.10.10.21", "Máy chủ API ví mẫu (vùng biên)"),
    "SRV-DB01": ("10.10.10.31", "Máy chủ cơ sở dữ liệu"),
    "SRV-FILE01": ("10.10.10.41", "Máy chủ tệp phòng Kinh doanh (Business)"),
    "SRV-FILE02": ("10.10.10.42", "Máy chủ tệp phòng Kế toán"),
    "SRV-BAK01": ("10.10.10.51", "Máy chủ sao lưu"),
    "SRV-SYNC01": ("10.10.10.61", "Máy chủ đồng bộ danh tính lên dịch vụ đám mây"),
    "SRV-APP01": ("10.10.10.71", "Máy chủ ứng dụng nội bộ"),
}
N_WORKSTATIONS = 60
WORKSTATIONS = {f"WS-{i:02d}": f"10.10.20.{50 + i}" for i in range(1, N_WORKSTATIONS + 1)} | {"PAW-01": "10.10.30.10"}  # PAW: máy dành riêng cho quản trị
# 12 nhân viên có tên (dùng trong kịch bản) và 48 nhân viên khác; mỗi người một máy trạm
USERS = {"chau.le": "WS-01", "dung.pham": "WS-02", "binh.tran": "WS-03", "giang.hoang": "WS-04", "ha.vo": "WS-05", "hai.dang": "WS-06",
         "an.nguyen": "WS-07", "lan.bui": "WS-08", "long.do": "WS-09", "mai.ngo": "WS-10", "nam.duong": "WS-11", "phuc.ly": "WS-12"} |     {f"nv{i:03d}": f"WS-{i:02d}" for i in range(13, N_WORKSTATIONS + 1)}
ADMINS = {"adm.quantri": "Domain Admins", "adm.tuan": "Quản trị máy chủ"}
# tài khoản dịch vụ có SPN (là tài khoản người dùng nên vé dịch vụ mã hóa bằng mật khẩu do người đặt: đích của Kerberoasting)
SERVICES = {
    "svc_sql": {"spn": "MSSQLSvc/srv-db01.vimau.local:1433", "host": "SRV-DB01", "enc": "0x12"},
    "svc_web": {"spn": "HTTP/srv-web01.vimau.local", "host": "SRV-WEB01", "enc": "0x12"},
    "svc_backup": {"spn": "BackupAgent/srv-bak01.vimau.local", "host": "SRV-BAK01", "enc": "0x12"},
    "svc_report": {"spn": "HTTP/srv-app01.vimau.local", "host": "SRV-APP01", "enc": "0x12"},
    "svc_crm": {"spn": "HTTP/crm.vimau.local", "host": "SRV-APP01", "enc": "0x12"},
    "svc_legacy": {"spn": "MSSQLSvc/srv-db01.vimau.local:1434", "host": "SRV-DB01", "enc": "0x17"},  # ứng dụng cũ chỉ hỗ trợ RC4
}
# quyền sao chép thư mục: DC có sẵn; svc_aadsync được cấp hợp lệ (đồng bộ danh tính); svc_backup bị cấp nhầm (lỗi cấu hình của kịch bản)
REPLICATION_RIGHTS = {"svc_aadsync": "hợp lệ (đồng bộ danh tính)", "svc_backup": "cấu hình sai: được cấp nhầm khi cài phần mềm sao lưu"}
OTHER_ACCOUNTS = {"svc_aadsync"}
GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
RIGHT_NAMES = {GET_CHANGES: "DS-Replication-Get-Changes", GET_CHANGES_ALL: "DS-Replication-Get-Changes-All"}
AES256, AES128, RC4 = "0x12", "0x11", "0x17"
TICKET_OPTIONS = "0x40810000"  # forwardable, renewable, canonicalize: giá trị thường gặp ở 4769
TGT_HOURS = 10.0               # thời hạn vé TGT mặc định của miền (chính sách Kerberos mặc định 10 giờ)


def host_ip(host: str) -> str:
    h = host.upper()
    return DCS.get(h) or (SERVERS[h][0] if h in SERVERS else WORKSTATIONS.get(h, ""))


def all_hosts() -> set[str]:
    return set(DCS) | set(SERVERS) | set(WORKSTATIONS)


def all_accounts() -> set[str]:
    return set(USERS) | set(ADMINS) | set(SERVICES) | OTHER_ACCOUNTS


def service_host(service: str) -> str:
    """Máy chạy dịch vụ: tài khoản máy "SRV-FILE01$" -> SRV-FILE01; tài khoản dịch vụ -> máy trong danh bạ."""
    if service.endswith("$"):
        return service[:-1].upper()
    return SERVICES.get(service, {}).get("host", "")


def _logon_id(rnd: random.Random) -> str:
    return f"0x{rnd.randrange(0x100000, 0xFFFFFFF):x}"


def _row(ts: datetime, event_id: int, computer: str, event_type: str, *, account: str = "", ip: str = "", src_host: str = "",
         result: str = "success", extra: dict | None = None) -> dict:
    return {"ts": ts, "source": "vimau-ad", "user": account, "ip": ip, "device": src_host, "method": "",
            "endpoint": f"winlog:{computer}:Security:{event_id}", "status": 0, "result": result, "event_type": event_type,
            "extra": {"event_id": event_id, "channel": "Security", "computer": f"{computer}.{DOMAIN}", **(extra or {})}}


# ------------------------------------------------------------------ từng loại event
def tgt(ts, account: str, src_host: str, *, dc: str = "DC01", enc: str = AES256, status: str = "0x0", ip: str = "") -> dict:
    """4768 (cấp TGT) hoặc 4771 (tiền xác thực thất bại, status 0x18)."""
    ip = ip or host_ip(src_host)
    if status == "0x18":
        return _row(ts, 4771, dc, "ad_tgt", account=account, ip=ip, src_host=src_host, result="fail",
                    extra={"target_user": account, "service": "krbtgt", "status_code": status, "ip_address": f"::ffff:{ip}",
                           "pre_auth_type": 2})
    return _row(ts, 4768, dc, "ad_tgt", account=account, ip=ip, src_host=src_host, result="success" if status == "0x0" else "fail",
                extra={"target_user": account, "target_domain": NETBIOS, "service": "krbtgt", "ticket_encryption": enc if status == "0x0" else "0xffffffff",
                       "ticket_options": TICKET_OPTIONS, "status_code": status, "ip_address": f"::ffff:{ip}", "pre_auth_type": 2})


def tgs(ts, account: str, service: str, src_host: str, *, dc: str = "DC01", enc: str = AES256, status: str = "0x0", ip: str = "",
        tgt_lifetime_h: float = TGT_HOURS, tgt_age_h: float | None = None, tgt_enc: str = AES256) -> dict:
    """4769 yêu cầu vé dịch vụ. tgt_* là trường của cảm biến Kerberos mô phỏng (xem docstring module)."""
    ip = ip or host_ip(src_host)
    return _row(ts, 4769, dc, "ad_tgs", account=account, ip=ip, src_host=src_host, result="success" if status == "0x0" else "fail",
                extra={"target_user": f"{account}@{DOMAIN.upper()}", "service": service, "ticket_encryption": enc if status == "0x0" else "0xffffffff",
                       "ticket_options": TICKET_OPTIONS, "status_code": status, "ip_address": f"::ffff:{ip}",
                       "tgt_lifetime_h": round(tgt_lifetime_h, 2), "tgt_age_h": round(tgt_age_h if tgt_age_h is not None else tgt_lifetime_h / 2, 2),
                       "tgt_encryption": tgt_enc})


def logon(ts, account: str, computer: str, logon_type: int, src_host: str, *, ip: str = "", ok: bool = True, auth: str = "Kerberos",
          logon_id: str = "") -> dict:
    """4624 / 4625."""
    ip = ip or host_ip(src_host)
    if not ok:
        return _row(ts, 4625, computer, "ad_logon", account=account, ip=ip, src_host=src_host, result="fail",
                    extra={"target_user": account, "target_domain": NETBIOS, "logon_type": logon_type, "status_code": "0xC000006D",
                           "sub_status": "0xC000006A", "workstation": src_host, "ip_address": ip, "auth_package": "NTLM"})
    return _row(ts, 4624, computer, "ad_logon", account=account, ip=ip, src_host=src_host,
                extra={"target_user": account, "target_domain": NETBIOS, "logon_type": logon_type, "target_logon_id": logon_id,
                       "logon_process": "Kerberos" if auth == "Kerberos" else ("User32" if logon_type in (2, 10) else "NtLmSsp"),
                       "auth_package": auth, "workstation": src_host, "ip_address": ip})


def special_privileges(ts, account: str, computer: str, logon_id: str) -> dict:
    """4672: phiên mới được gán đặc quyền (SeDebugPrivilege, SeBackupPrivilege...)."""
    return _row(ts, 4672, computer, "ad_logon", account=account,
                extra={"subject_user": account, "subject_logon_id": logon_id, "privileges": "SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege"})


def replication(ts, subject: str, dc: str, right_guid: str, logon_id: str) -> dict:
    """4662 trên DC: thao tác quyền mở rộng sao chép thư mục."""
    return _row(ts, 4662, dc, "ad_replication", account=subject,
                extra={"subject_user": subject, "subject_domain": NETBIOS, "subject_logon_id": logon_id, "object_server": "DS",
                       "object_type": "domainDNS", "object_name": "DC=vimau,DC=local", "operation_type": "Object Access",
                       "access_mask": "0x100", "properties": "{" + right_guid + "}", "right": RIGHT_NAMES.get(right_guid, "")})


def account_change(ts, event_id: int, target: str, actor: str, dc: str = "DC01") -> dict:
    """4724 đặt lại mật khẩu / 4725 vô hiệu tài khoản (ghi khi hành động đã duyệt chạy trên AD mẫu)."""
    return _row(ts, event_id, dc, "ad_account", account=actor,
                extra={"subject_user": actor, "target_account": target, "target_domain": NETBIOS})


# ------------------------------------------------------------------ chuỗi event của một thao tác
def network_logon_to_dc(rnd: random.Random, ts, account: str, src_host: str, dc: str) -> tuple[list[dict], str]:
    lid = _logon_id(rnd)
    return [logon(ts, account, dc, 3, src_host, logon_id=lid)], lid


def dc_replication(rnd: random.Random, ts, subject: str, src_host: str, dc: str, rounds: int = 1) -> list[dict]:
    """Một lượt sao chép: phiên mạng vào DC (4624 type 3) rồi 4662 cho Get-Changes và Get-Changes-All."""
    rows, lid = network_logon_to_dc(rnd, ts, subject, src_host, dc)
    t = ts
    for _ in range(rounds):
        for g in (GET_CHANGES, GET_CHANGES_ALL):
            t = t + timedelta(milliseconds=rnd.randint(40, 400))
            rows.append(replication(t, subject, dc, g, lid))
    return rows


def user_session(rnd: random.Random, ts, account: str, src_host: str, *, services: list[str] | None = None, dc: str | None = None) -> list[dict]:
    """Người dùng mở máy: TGT AES, rồi vài vé dịch vụ AES và đăng nhập mạng vào máy chủ tương ứng."""
    dc = dc or rnd.choice(list(DCS))
    rows = [tgt(ts, account, src_host, dc=dc)]
    pool = ["SRV-FILE01$", "SRV-FILE02$", "svc_web", "svc_sql", "svc_crm", "SRV-APP01$", "svc_report"]
    t = ts
    for svc in services if services is not None else rnd.sample(pool, rnd.randint(1, 3)):
        t = t + timedelta(seconds=rnd.uniform(0.5, 20))
        enc = SERVICES.get(svc, {}).get("enc", AES256)
        rows.append(tgs(t, account, svc, src_host, dc=dc, enc=enc, tgt_age_h=rnd.uniform(0, 0.2)))
        host = service_host(svc)
        if host:
            rows.append(logon(t + timedelta(milliseconds=rnd.randint(20, 300)), account, host, 3, src_host, logon_id=_logon_id(rnd)))
    return rows


def admin_session(rnd: random.Random, ts, account: str, target: str, *, services: list[str] | None = None) -> list[dict]:
    """Quản trị viên từ máy quản trị PAW-01: TGT, RDP vào máy chủ (4624 type 10 + 4672), vài vé dịch vụ."""
    dc = rnd.choice(list(DCS))
    lid = _logon_id(rnd)
    rows = [tgt(ts, account, "PAW-01", dc=dc), logon(ts + timedelta(seconds=1), account, target, 10, "PAW-01", logon_id=lid),
            special_privileges(ts + timedelta(seconds=1), account, target, lid)]
    t = ts + timedelta(seconds=2)
    for svc in services or [f"{target}$"]:
        t = t + timedelta(seconds=rnd.uniform(1, 30))
        rows.append(tgs(t, account, svc, "PAW-01", dc=dc, enc=SERVICES.get(svc, {}).get("enc", AES256), tgt_age_h=rnd.uniform(0, 0.5)))
    return rows


# ------------------------------------------------------------------ traffic nền
def background(rnd: random.Random, now: datetime, intensity: float = 1.0, *, disabled: set[str] | None = None,
               isolated: set[str] | None = None) -> list[dict]:
    """Traffic AD bình thường trong ~10 giây trước `now`: đăng nhập, vé AES, sao chép giữa hai DC, quản trị viên làm việc.

    Tài khoản đã bị vô hiệu (sau hành động đã duyệt) thì DC từ chối cấp vé (4768 mã 0x12); máy đã bị cô lập không gửi được gì.
    """
    disabled, isolated = disabled or set(), isolated or set()
    out: list[dict] = []

    def ts():
        return now - timedelta(seconds=rnd.uniform(0, 9.5))

    # trung bình ~0,45 phiên mỗi 10 giây (khoảng 3 phiên mỗi giờ mỗi nhân viên với 60 nhân viên); vé dịch vụ thật được giữ trong bộ nhớ đệm
    # nhiều giờ nên một người không xin lại vé cho cùng dịch vụ liên tục
    for _ in range(sum(1 for _ in range(3) if rnd.random() < 0.15 * intensity)):
        user, ws = rnd.choice(list(USERS.items()))
        if ws in isolated:
            continue
        if user in disabled:
            out.append(tgt(ts(), user, ws, dc=rnd.choice(list(DCS)), status="0x12"))
            continue
        if rnd.random() < 0.06:  # gõ sai mật khẩu một lần rồi đúng
            t = ts()
            out.append(tgt(t, user, ws, status="0x18"))
            out += user_session(rnd, t + timedelta(seconds=rnd.uniform(3, 8)), user, ws)
        else:
            out += user_session(rnd, ts(), user, ws, services=(["svc_legacy"] if rnd.random() < 0.08 else None))
    if rnd.random() < 0.4:  # sao chép giữa hai DC: tài khoản máy của DC kia, hợp lệ
        a, b = rnd.sample(list(DCS), 2)
        out += dc_replication(rnd, ts(), f"{a}$", a, b)
    if rnd.random() < 0.3:  # tài khoản máy xin TGT định kỳ
        h = rnd.choice(list(WORKSTATIONS))
        if h not in isolated:
            out.append(tgt(ts(), f"{h}$", h, dc=rnd.choice(list(DCS))))
    if rnd.random() < 0.03:  # quản trị viên làm việc trong ngày (khoảng 5 phút một phiên)
        adm = rnd.choice(list(ADMINS))
        if adm not in disabled:
            out += admin_session(rnd, ts(), adm, rnd.choice([s for s in SERVERS if s not in isolated] or ["SRV-APP01"]))
    return out
