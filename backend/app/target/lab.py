"""Cổng vào hạ tầng mẫu cho bảng điều khiển tấn công: /momo/{ws}/lab/...

Mô phỏng thao tác của kẻ tấn công BÊN TRONG mạng (trên máy đã chiếm được) mà không mở kết nối nào tới hệ thống thật:
mỗi request chỉ làm DC mẫu hoặc EDR mẫu ghi Windows event / telemetry tương ứng vào log của workspace.
Middleware KHÔNG ghi các request này thành log web (chúng không phải request tới API ví); SecOps chỉ thấy event do DC/EDR mẫu ghi.

Giới hạn an toàn:
- Chỉ máy và tài khoản có trong danh bạ của miền mẫu (ad.py) được dùng; lệnh trên máy chỉ chọn từ danh sách cố định
  (không nhận dòng lệnh tự do, tránh đưa chuỗi tùy ý vào log mà tác tử LLM sẽ đọc).
- Mỗi lần mã hóa tối đa 400 tệp giả.
- Trạng thái sau hành động đã duyệt (lab_state) được tôn trọng: tài khoản bị vô hiệu thì DC từ chối cấp vé, mật khẩu đã đổi thì
  thông tin đăng nhập kẻ tấn công lấy được không còn dùng được, máy bị cô lập không nhận lệnh, khóa krbtgt đã đổi thì vé giả bị từ chối.
"""
from __future__ import annotations

import os
import random
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import LogRow, Workspace, utcnow
from ..security import client_ip
from . import ad, endpoint, lab_state
from .middleware import SIM_HOST

router = APIRouter(prefix="/lab", tags=["hạ tầng mẫu"])
_rnd = random.Random()

COMMANDS = {
    "whoami": (r"C:\Windows\System32\whoami.exe", "whoami.exe /all"),
    "net_group_admins": (r"C:\Windows\System32\net.exe", 'net.exe group "Domain Admins" /domain'),
    "shadow_delete_all": (r"C:\Windows\System32\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet"),
    "wmic_shadow_delete": (r"C:\Windows\System32\wbem\WMIC.exe", "wmic.exe shadowcopy delete"),
    "bcdedit_no_recovery": (r"C:\Windows\System32\bcdedit.exe", "bcdedit.exe /set {default} recoveryenabled no"),
    "wbadmin_delete_catalog": (r"C:\Windows\System32\wbadmin.exe", "wbadmin.exe delete catalog -quiet"),
    "ransom_binary": (r"C:\Users\Public\svchost32.exe", r"C:\Users\Public\svchost32.exe --encrypt D:\ --ext .vmlock"),
}
MAX_FILES = 400


def _enabled() -> bool:
    return os.getenv("LAB_ENABLED", "true").lower() != "false"


def _ws(db: Session, ws: str) -> None:
    if not _enabled() or db.get(Workspace, ws) is None:
        raise HTTPException(404, "Không có hạ tầng mẫu")


def _aid(request: Request) -> str | None:
    if request.client and request.client.host == SIM_HOST:
        return request.headers.get("x-sim-attack") or None
    return None


def _write(db: Session, ws: str, rows: list[dict], aid: str | None) -> int:
    for r in rows:
        db.add(LogRow(workspace_id=ws, attack_id=aid, **r))
    db.commit()
    return len(rows)


def _host(name: str, st: lab_state.LabState) -> str:
    h = (name or "").upper()
    if h not in ad.all_hosts():
        raise HTTPException(404, f"Máy {name} không có trong miền mẫu")
    if h in st.isolated:
        raise HTTPException(409, f"Máy {h} đã bị cô lập bằng EDR, không nhận lệnh")
    return h


def _account(name: str) -> str:
    a = (name or "").lower()
    if a not in ad.all_accounts():
        raise HTTPException(404, f"Tài khoản {name} không có trong miền mẫu")
    return a


def _creds_ok(db: Session, ws: str, st: lab_state.LabState, account: str, host: str, aid, *, ip: str = "") -> None:
    """DC mẫu kiểm tài khoản: bị vô hiệu -> 4768 mã 0x12; mật khẩu đã đặt lại -> 4771 mã 0x18 (mật khẩu kẻ gian biết đã cũ)."""
    now = utcnow()
    if account in st.disabled:
        _write(db, ws, [ad.tgt(now, account, host, status="0x12", ip=ip)], aid)
        raise HTTPException(403, f"DC từ chối: tài khoản {account} đã bị vô hiệu")
    if account in st.password_reset:
        _write(db, ws, [ad.tgt(now, account, host, status="0x18", ip=ip)], aid)
        raise HTTPException(403, f"DC từ chối: mật khẩu của {account} đã được đặt lại")


class RemoteLogonIn(BaseModel):
    account: str = Field(max_length=60)
    host: str = Field(max_length=40)


@router.post("/remote-logon")
def remote_logon(ws: str, body: RemoteLogonIn, request: Request, db: Session = Depends(get_db)):
    """Đăng nhập từ xa (RDP qua cổng truy cập từ xa) bằng tài khoản hợp lệ: 4768 trên DC, 4624 LogonType 10 trên máy đích."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, account, aid, ip = _host(body.host, st), _account(body.account), _aid(request), client_ip(request)
    _creds_ok(db, ws, st, account, host, aid, ip=ip)
    now = utcnow()
    lid = f"0x{_rnd.randrange(0x100000, 0xFFFFFFF):x}"
    rows = [ad.tgt(now, account, host, dc="DC01", ip=ip), ad.logon(now + timedelta(milliseconds=300), account, host, 10, "", ip=ip, logon_id=lid)]
    rows[1]["device"] = ""  # máy của kẻ tấn công không có trong miền: không biết tên máy nguồn
    return {"ok": True, "events": _write(db, ws, rows, aid), "host": host, "account": account}


class TgsIn(BaseModel):
    account: str = Field(max_length=60)
    host: str = Field(max_length=40)
    services: list[str] = Field(default_factory=lambda: list(ad.SERVICES), max_length=20)
    encryption: Literal["rc4", "aes"] = "rc4"
    spacing_ms: int = Field(default=300, ge=0, le=60_000)


@router.post("/kerberos/tgs")
def request_service_tickets(ws: str, body: TgsIn, request: Request, db: Session = Depends(get_db)):
    """Xin vé dịch vụ cho nhiều SPN (Kerberoasting): mỗi vé là một 4769; xin RC4 thì DC cấp RC4 nếu tài khoản dịch vụ còn hỗ trợ."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, account, aid = _host(body.host, st), _account(body.account), _aid(request)
    _creds_ok(db, ws, st, account, host, aid)
    now = utcnow()
    svcs = [s for s in dict.fromkeys(x.lower() for x in body.services) if s in ad.SERVICES]
    rows, got = [], []
    t0 = now  # các vé nối tiếp nhau theo nhịp spacing_ms tính từ lúc nhận lệnh
    for i, s in enumerate(svcs):
        enc = ad.RC4 if body.encryption == "rc4" else ad.AES256
        rows.append(ad.tgs(t0 + timedelta(milliseconds=body.spacing_ms * i), account, s, host, enc=enc, tgt_age_h=0.3))
        got.append({"service": s, "spn": ad.SERVICES[s]["spn"], "encryption": enc})
    return {"ok": True, "events": _write(db, ws, rows, aid), "tickets": got,
            "note": "Mô phỏng: không có vé hay mã băm thật nào được tạo ra."}


class DrsIn(BaseModel):
    account: str = Field(max_length=60)
    host: str = Field(max_length=40)
    dc: Literal["DC01", "DC02"] = "DC01"


@router.post("/drsuapi/getncchanges")
def dcsync(ws: str, body: DrsIn, request: Request, db: Session = Depends(get_db)):
    """Yêu cầu sao chép thư mục từ máy không phải DC (DCSync): phiên mạng vào DC rồi các 4662 quyền sao chép."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, account, aid = _host(body.host, st), _account(body.account), _aid(request)
    _creds_ok(db, ws, st, account, host, aid)
    now = utcnow()
    if account not in ad.REPLICATION_RIGHTS:
        lid = f"0x{_rnd.randrange(0x100000, 0xFFFFFFF):x}"
        rows = [ad.logon(now, account, body.dc, 3, host, logon_id=lid), ad.replication(now, account, body.dc, ad.GET_CHANGES_ALL, lid)]
        rows[1]["result"] = "fail"
        _write(db, ws, rows, aid)
        raise HTTPException(403, f"DC từ chối: {account} không có quyền sao chép thư mục")
    rows = ad.dc_replication(_rnd, now, account, host, body.dc, rounds=2)
    return {"ok": True, "events": _write(db, ws, rows, aid), "secrets": ["krbtgt", "adm.quantri", "adm.tuan"],
            "note": "Mô phỏng: chỉ trả tên tài khoản, không có mã băm thật."}


class GoldenIn(BaseModel):
    account: str = Field(max_length=60)
    host: str = Field(max_length=40)
    target_host: str = Field(max_length=40)
    lifetime_h: float = Field(default=87600.0, gt=0, le=200_000)  # mặc định 10 năm: thời hạn mặc định khi công cụ phổ biến tạo vé giả


@router.post("/kerberos/forged-tgt")
def forged_ticket(ws: str, body: GoldenIn, request: Request, db: Session = Depends(get_db)):
    """Trình vé TGT tự tạo (Golden Ticket) để xin vé dịch vụ CIFS vào máy đích, rồi đăng nhập mạng vào máy đó."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, target, account, aid = _host(body.host, st), _host(body.target_host, st), _account(body.account), _aid(request)
    now = utcnow()
    svc = f"{target}$"
    if st.krbtgt_reset_at is not None:
        _write(db, ws, [ad.tgs(now, account, svc, host, status="0x1F", tgt_lifetime_h=body.lifetime_h, tgt_age_h=0.1, tgt_enc=ad.RC4)], aid)
        raise HTTPException(403, "DC từ chối: vé TGT không giải mã được bằng khóa krbtgt hiện tại")
    lid = f"0x{_rnd.randrange(0x100000, 0xFFFFFFF):x}"
    rows = [ad.tgs(now, account, svc, host, tgt_lifetime_h=body.lifetime_h, tgt_age_h=0.1, tgt_enc=ad.RC4),
            ad.logon(now + timedelta(milliseconds=200), account, target, 3, host, logon_id=lid),
            ad.special_privileges(now + timedelta(milliseconds=200), account, target, lid)]
    return {"ok": True, "events": _write(db, ws, rows, aid), "target": target}


class ExecIn(BaseModel):
    host: str = Field(max_length=40)
    account: str = Field(max_length=60)
    command: Literal[tuple(COMMANDS)]  # type: ignore[valid-type]


@router.post("/endpoint/exec")
def run_command(ws: str, body: ExecIn, request: Request, db: Session = Depends(get_db)):
    """Chạy một lệnh trong danh sách cố định trên máy mẫu; EDR mẫu ghi event tạo tiến trình."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, account, aid = _host(body.host, st), _account(body.account), _aid(request)
    image, cmd = COMMANDS[body.command]
    row = endpoint.process(utcnow(), host, account, image, cmd, r"C:\Windows\System32\cmd.exe", integrity="High")
    return {"ok": True, "events": _write(db, ws, [row], aid)}


class EncryptIn(BaseModel):
    host: str = Field(max_length=40)
    account: str = Field(max_length=60)
    count: int = Field(default=250, ge=1, le=MAX_FILES)
    extension: str = Field(default="vmlock", pattern=r"^[a-z0-9]{2,10}$")
    note: bool = True


@router.post("/endpoint/encrypt")
def encrypt_files(ws: str, body: EncryptIn, request: Request, db: Session = Depends(get_db)):
    """Mã hóa tệp giả: đổi tên hàng loạt sang phần mở rộng lạ, thả thư đòi tiền ở nhiều thư mục; diệt virus phát hiện nhưng không chặn kịp."""
    _ws(db, ws)
    st = lab_state.current(db, ws)
    host, account, aid = _host(body.host, st), _account(body.account), _aid(request)
    image = COMMANDS["ransom_binary"][0]
    now = utcnow()
    t0 = now  # mỗi tệp cách nhau 15 ms tính từ lúc nhận lệnh
    rows = []
    paths = endpoint.doc_paths(_rnd, host, body.count)
    for i, p in enumerate(paths):
        rows.append(endpoint.file_op(t0 + timedelta(milliseconds=15 * i), host, account, "rename", p, image, f"{p}.{body.extension}"))
    if body.note:
        dirs = sorted({p.rsplit("\\", 1)[0] for p in paths})[:6]
        for k, d in enumerate(dirs):
            rows.append(endpoint.file_op(t0 + timedelta(milliseconds=15 * body.count + 5 * k), host, account, "create", rf"{d}\DOC-KY-KHOI-PHUC.txt", image))
    rows.append(endpoint.av_detection(t0 + timedelta(milliseconds=15 * body.count + 100), host, account, image, action="quarantine_failed"))
    return {"ok": True, "events": _write(db, ws, rows, aid), "files": body.count}
