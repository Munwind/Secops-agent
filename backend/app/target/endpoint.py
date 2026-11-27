"""Endpoint mẫu: telemetry kiểu EDR của các máy trong miền AD mẫu, ghi thành LogRow.

event_type: edr_process (tạo tiến trình, có dòng lệnh), edr_file (ghi / đổi tên / tạo / xóa tệp), edr_av (phần mềm diệt virus phát hiện),
edr_isolation (máy bị cô lập theo hành động đã duyệt).
endpoint: "edr:<máy>:<loại>"; user = tài khoản chạy tiến trình; ip = địa chỉ máy; device = tên máy.

Tên tệp, thư mục, phần mở rộng và tên mã độc là giả, do nhóm đặt ("Ransom.Sim" không phải tên họ mã độc thật).
Các lệnh xóa bản sao bóng (vssadmin delete shadows, wmic shadowcopy delete, bcdedit recoveryenabled no, wbadmin delete catalog)
là các lệnh công khai được MITRE ATT&CK nêu ở kỹ thuật T1490.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from .ad import SERVERS, host_ip

BACKUP_AGENT = r"C:\Program Files\ViMauBackup\bkagent.exe"
DEPLOY_AGENT = r"C:\Program Files\ViMauDeploy\deployd.exe"
OFFICE = r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"
SHARES = {"SRV-FILE01": r"D:\Business", "SRV-FILE02": r"D:\KeToan", "SRV-APP01": r"C:\inetpub\noibo", "SRV-DB01": r"E:\SQLBackup",
          "SRV-BAK01": r"E:\Backup", "SRV-WEB01": r"C:\inetpub\vimau-api"}
SUBDIRS = ["HopDong", "BaoCao", "KhachHang", "DuAn", "NhanSu", "Q3-2026", "Q4-2026", "TaiLieuChung", "BanGiao", "MauBieu"]
DOC_EXT = ["xlsx", "docx", "pdf", "pptx", "csv", "txt", "jpg"]


def _row(ts: datetime, host: str, kind: str, *, account: str = "", result: str = "success", extra: dict | None = None) -> dict:
    return {"ts": ts, "source": "vimau-edr", "user": account, "ip": host_ip(host), "device": host, "method": "",
            "endpoint": f"edr:{host}:{kind}", "status": 0, "result": result, "event_type": f"edr_{kind}",
            "extra": {"host": host, "sensor": "edr-mau", **(extra or {})}}


def process(ts, host: str, account: str, image: str, cmdline: str, parent: str = r"C:\Windows\explorer.exe", *, integrity: str = "Medium") -> dict:
    return _row(ts, host, "process", account=account,
                extra={"image": image, "cmdline": cmdline[:400], "parent_image": parent, "integrity": integrity})


def file_op(ts, host: str, account: str, op: str, path: str, process_image: str, new_path: str = "") -> dict:
    ex = {"op": op, "path": path[:260], "process": process_image}
    if new_path:
        ex["new_path"] = new_path[:260]
    return _row(ts, host, "file", account=account, extra=ex)


def av_detection(ts, host: str, account: str, path: str, threat: str = "Ransom.Sim (mô phỏng)", category: str = "ransomware",
                 action: str = "detected") -> dict:
    return _row(ts, host, "av", account=account, extra={"threat": threat, "category": category, "path": path[:260], "action": action})


def isolation(ts, host: str, actor: str) -> dict:
    return _row(ts, host, "isolation", account=actor, extra={"action": "isolate", "note": "EDR mẫu chặn mọi kết nối mạng trừ kênh quản lý EDR"})


def doc_paths(rnd: random.Random, host: str, n: int) -> list[str]:
    root = SHARES.get(host, r"D:\Data")
    return [rf"{root}\{rnd.choice(SUBDIRS)}\tai-lieu-{i:04d}.{rnd.choice(DOC_EXT)}" for i in range(n)]


# ------------------------------------------------------------------ hành vi bình thường
def backup_job(rnd: random.Random, ts, n_files: int, *, host: str = "SRV-FILE01", target: str = "SRV-BAK01", account: str = "svc_backup",
               retention_delete: bool = False, spread_s: float = 240.0) -> list[dict]:
    """Sao lưu: tác tử sao lưu đọc tệp ở máy chủ tệp và ghi bản sao sang máy sao lưu (nhiều tệp, cùng phần mở rộng gốc).
    retention_delete: xóa bản sao bóng cũ nhất theo chính sách lưu giữ (ca khó với rule xóa bản sao bóng)."""
    rows = [process(ts, target, account, BACKUP_AGENT, f'"{BACKUP_AGENT}" --job daily-{host.lower()} --incremental',
                    r"C:\Windows\System32\services.exe", integrity="System")]
    for i, p in enumerate(doc_paths(rnd, host, n_files)):
        t = ts + timedelta(seconds=spread_s * i / max(n_files, 1))
        rows.append(file_op(t, target, account, "write", rf"E:\Backup\{host}\{p.split(chr(92), 2)[-1]}", BACKUP_AGENT))
    if retention_delete:
        rows.append(process(ts + timedelta(seconds=spread_s + 5), target, account, r"C:\Windows\System32\vssadmin.exe",
                            "vssadmin.exe delete shadows /for=E: /oldest /quiet", BACKUP_AGENT, integrity="System"))
    return rows


def deployment(rnd: random.Random, ts, n_files: int, *, host: str = "SRV-APP01", account: str = "adm.tuan", spread_s: float = 90.0) -> list[dict]:
    """Triển khai bản mới: ghi đè nhiều tệp .dll/.js/.config trong thư mục ứng dụng (ca khó với rule ghi tệp hàng loạt)."""
    root = SHARES.get(host, r"C:\inetpub\app")
    rows = [process(ts, host, account, DEPLOY_AGENT, f'"{DEPLOY_AGENT}" apply release-2026.11.{rnd.randint(10, 28)}', integrity="High")]
    for i in range(n_files):
        ext = rnd.choice(["dll", "js", "config", "css", "map"])
        rows.append(file_op(ts + timedelta(seconds=spread_s * i / max(n_files, 1)), host, account, "write",
                            rf"{root}\bin\module-{i:04d}.{ext}", DEPLOY_AGENT))
    return rows


def log_rotation(rnd: random.Random, ts, host: str, n: int = 8) -> list[dict]:
    rows = []
    for i in range(n):
        p = rf"C:\Logs\app-{i}.log"
        rows.append(file_op(ts + timedelta(milliseconds=50 * i), host, "SYSTEM", "rename", p, r"C:\Windows\System32\svchost.exe", p + ".1"))
    return rows


def background(rnd: random.Random, now: datetime, *, isolated: set[str] | None = None) -> list[dict]:
    """Telemetry nền ~10 giây: mở ứng dụng văn phòng, người dùng lưu vài tệp, đôi khi sao lưu nhỏ hoặc xoay vòng log."""
    isolated = isolated or set()
    out: list[dict] = []
    from .ad import USERS

    def ts():
        return now - timedelta(seconds=rnd.uniform(0, 9.5))

    for _ in range(rnd.randint(1, 3)):
        user, ws = rnd.choice(list(USERS.items()))
        if ws in isolated:
            continue
        t = ts()
        out.append(process(t, ws, user, OFFICE, f'"{OFFICE}" /e', r"C:\Windows\explorer.exe"))
        if rnd.random() < 0.5:
            host = rnd.choice(["SRV-FILE01", "SRV-FILE02"])
            if host not in isolated:
                for p in doc_paths(rnd, host, rnd.randint(1, 3)):
                    out.append(file_op(t + timedelta(seconds=rnd.uniform(1, 8)), host, user, "write", p, OFFICE))
    if rnd.random() < 0.015 and "SRV-BAK01" not in isolated:  # sao lưu gia tăng nhỏ, khoảng 11 phút một lần (dưới ngưỡng rule)
        out += backup_job(rnd, ts(), rnd.randint(10, 30), host=rnd.choice(["SRV-FILE01", "SRV-FILE02"]), spread_s=8)
    if rnd.random() < 0.03:
        h = rnd.choice([s for s in SERVERS if s not in isolated] or ["SRV-APP01"])
        out += log_rotation(rnd, ts(), h, rnd.randint(3, 8))
    return out
