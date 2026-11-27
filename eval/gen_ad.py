"""Sinh bộ đánh giá riêng cho hạ tầng mẫu (AD mẫu + EDR mẫu): eval/ad/ad.jsonl.

Chạy: cd backend && python ../eval/gen_ad.py [đường_dẫn_ra] [--seed N]
Rồi:  cd backend && LLM_MODE=off python ../eval/run_eval.py ../eval/ad/ad.jsonl

- Dùng đúng hàm sinh event của app/target/ad.py và app/target/endpoint.py (cùng định dạng với log live).
- 8 giờ traffic nền (đăng nhập, vé AES, vé RC4 lẻ của ứng dụng cũ, sao chép giữa hai DC, quản trị viên, mở ứng dụng, sao lưu nhỏ).
- Nhãn: "atk-<loại>-<số>" cho tấn công (loại trùng attack_type của rule), "hard-<kiểu>-<số>" cho ca khó hợp lệ, null cho nền.
- Tấn công có cả biến thể cố ý lách rule (xin vé chậm, vé giả thời hạn giống vé thật) để số đo không đẹp hơn thực tế.
- Bộ này không dùng để chỉnh ngưỡng: ngưỡng được đặt trước khi sinh bộ (xem detect.py), số đo ghi ở eval/results/.
Không đụng eval/dataset.jsonl, eval/holdout.jsonl, eval/blind-v2/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))

from app.target import ad, endpoint  # noqa: E402

START = datetime(2026, 11, 24, 0, 0, 0)
HOURS = 8
BG_SCALE = 0.6  # giảm mật độ nền để file vừa phải (~20 MB); tỷ lệ các loại event nền giữ nguyên
EXTRA_SERVICES = ["svc_erp", "svc_hr", "svc_mail", "svc_print", "svc_bi", "svc_ftp"]  # tài khoản dịch vụ thêm của bộ đánh giá
USERS = list(ad.USERS.items())


def _lid(rnd):
    return f"0x{rnd.randrange(0x100000, 0xFFFFFFF):x}"


class Gen:
    def __init__(self, seed: int):
        self.rnd = random.Random(seed)
        self.rows: list[tuple[dict, str | None]] = []
        self.n = Counter()
        self.busy: dict[str, list[tuple[datetime, datetime]]] = {}

    def reserve(self, keys: list[str], t: datetime, minutes: float, fixed: bool = False) -> datetime:
        """Tránh để hai vụ (tấn công hoặc ca khó) trên cùng tài khoản / máy chồng nhau trong ±15 phút: khi đó nhãn của tín hiệu
        không còn rõ thuộc vụ nào. Chỉ dời thời điểm, không đổi nội dung vụ. fixed=True (bước của chiến dịch) thì chỉ ghi lại."""
        pad = timedelta(minutes=15)
        for _ in range(500):
            lo, hi = t - pad, t + timedelta(minutes=minutes) + pad
            if fixed or not any(a < hi and lo < b for k in keys for a, b in self.busy.get(k, [])):
                break
            t = self.when()
        for k in keys:
            self.busy.setdefault(k, []).append((t, t + timedelta(minutes=minutes)))
        return t

    def add(self, rows: list[dict], label: str | None) -> None:
        self.rows += [(r, label) for r in rows]

    def label(self, kind: str, typ: str) -> str:
        self.n[(kind, typ)] += 1
        return f"{kind}-{typ}-{self.n[(kind, typ)]}"

    def when(self) -> datetime:
        return START + timedelta(seconds=self.rnd.uniform(1200, HOURS * 3600 - 1200))

    # ------------------------------------------------------------ nền
    def background(self) -> None:
        rnd = self.rnd
        for k in range(HOURS * 360):
            t = START + timedelta(seconds=10 * (k + 1))
            hour_vn = (t.hour + 7) % 24
            inten = BG_SCALE * (0.3 if hour_vn < 6 else (1.3 if 8 <= hour_vn < 18 else 0.8))
            self.add(ad.background(rnd, t, inten), None)
            self.add(endpoint.background(rnd, t), None)

    # ------------------------------------------------------------ tấn công
    def kerberoast(self, t, *, account=None, host=None, variant="rc4", label=None, remote_ip=None) -> None:
        rnd = self.rnd
        account, host = account or rnd.choice(USERS)[0], host or ad.USERS.get(account) or rnd.choice(USERS)[1]
        lab = label or self.label("atk", "kerberoasting")
        t = self.reserve([account, host], t, 30 if variant == "slow" else 5, fixed=bool(label))
        rows = []
        if remote_ip:
            rows.append(ad.logon(t - timedelta(minutes=rnd.uniform(2, 20)), account, host, 10, "", ip=remote_ip, logon_id=_lid(rnd)))
        pool = list(ad.SERVICES) + EXTRA_SERVICES
        if variant == "rc4":
            svcs, enc, gap = rnd.sample(pool, rnd.randint(4, 9)), ad.RC4, rnd.uniform(0.2, 20)
        elif variant == "aes":   # né rule RC4: xin vé AES cho nhiều dịch vụ
            svcs, enc, gap = rnd.sample(pool, rnd.randint(8, 12)), ad.AES256, rnd.uniform(0.2, 10)
        else:                    # "slow": mỗi vé cách nhau 3,5-5 phút
            svcs, enc, gap = rnd.sample(pool, rnd.randint(4, 6)), ad.RC4, rnd.uniform(210, 300)
        for i, s in enumerate(svcs):
            rows.append(ad.tgs(t + timedelta(seconds=gap * i), account, s, host, enc=enc, tgt_age_h=rnd.uniform(0, 2)))
        self.add(rows, lab)

    def dcsync(self, t, *, account=None, host=None, variant="ok", label=None) -> None:
        rnd = self.rnd
        account = account or rnd.choice(["svc_backup", "adm.tuan", "an.nguyen"])
        host = host or rnd.choice([h for h in ad.WORKSTATIONS if h != "PAW-01"])
        dc = rnd.choice(list(ad.DCS))
        lab = label or self.label("atk", "dcsync")
        t = self.reserve([account, host], t, 3, fixed=bool(label))
        if variant == "machine":  # kẻ tấn công có quyền SYSTEM trên máy trạm dùng tài khoản máy... của một máy không phải DC
            account = f"{host}$"
        rows = ad.dc_replication(rnd, t, account, host, dc, rounds=rnd.randint(1, 3))
        if variant == "denied":
            for r in rows:
                if r["event_type"] == "ad_replication":
                    r["result"] = "fail"
        self.add(rows, lab)

    def ticket(self, t, *, account=None, host=None, target=None, lifetime=87600.0, tgt_enc=ad.RC4, label=None) -> None:
        rnd = self.rnd
        account = account or rnd.choice(["adm.quantri", "adm.tuan", "administrator"])
        host = host or rnd.choice([h for h in ad.WORKSTATIONS if h != "PAW-01"])
        target = target or rnd.choice(list(ad.SERVERS))
        lab = label or self.label("atk", "ticket_forgery")
        t = self.reserve([account, host, target], t, 5, fixed=bool(label))
        rows, tt = [], t
        for svc in [f"{target}$"] + rnd.sample([f"{s}$" for s in ad.SERVERS if s != target], rnd.randint(0, 2)):
            rows.append(ad.tgs(tt, account, svc, host, tgt_lifetime_h=lifetime, tgt_age_h=rnd.uniform(0, 1), tgt_enc=tgt_enc))
            lid = _lid(rnd)
            rows += [ad.logon(tt + timedelta(seconds=1), account, ad.service_host(svc), 3, host, logon_id=lid),
                     ad.special_privileges(tt + timedelta(seconds=1), account, ad.service_host(svc), lid)]
            tt += timedelta(seconds=rnd.uniform(5, 90))
        self.add(rows, lab)

    def ransom(self, t, *, host=None, account=None, variant="full", label=None) -> None:
        rnd = self.rnd
        host = host or rnd.choice(["SRV-FILE01", "SRV-FILE02", "SRV-APP01", "SRV-DB01"])
        account = account or rnd.choice(["adm.quantri", "adm.tuan", "svc_backup"])
        lab = label or self.label("atk", "ransomware")
        t = self.reserve([host, account], t, 8, fixed=bool(label))
        img = rnd.choice([r"C:\Users\Public\svchost32.exe", r"C:\ProgramData\upd\winupd.exe", r"C:\Windows\Temp\x64.exe"])
        ext = rnd.choice(["vmlock", "crypt8", "kz0", "locked2", "enc77"])
        rows = []
        if variant in ("full", "shadow_only"):
            for cmd, image in rnd.sample([("vssadmin.exe delete shadows /all /quiet", r"C:\Windows\System32\vssadmin.exe"),
                                          ("wmic.exe shadowcopy delete", r"C:\Windows\System32\wbem\WMIC.exe"),
                                          ("bcdedit.exe /set {default} recoveryenabled no", r"C:\Windows\System32\bcdedit.exe"),
                                          ("wbadmin.exe delete catalog -quiet", r"C:\Windows\System32\wbadmin.exe")], rnd.randint(1, 3)):
                rows.append(endpoint.process(t, host, account, image, cmd, img, integrity="High"))
                t += timedelta(seconds=rnd.uniform(0.5, 4))
        if variant in ("full", "rename_only"):
            n = rnd.randint(120, 600)
            paths = endpoint.doc_paths(rnd, host, n)
            step = rnd.uniform(0.01, 0.5)
            rows += [endpoint.file_op(t + timedelta(seconds=step * i), host, account, "rename", p, img, f"{p}.{ext}") for i, p in enumerate(paths)]
            if variant == "full":
                for d in sorted({p.rsplit(chr(92), 1)[0] for p in paths})[:rnd.randint(3, 8)]:
                    rows.append(endpoint.file_op(t + timedelta(seconds=step * n + 1), host, account, "create", d + r"\HUONG-DAN-KHOI-PHUC.txt", img))
        if variant == "overwrite":  # mã hóa ghi đè tại chỗ, không đổi tên, không thư đòi tiền
            for i, p in enumerate(endpoint.doc_paths(rnd, host, rnd.randint(150, 400))):
                rows.append(endpoint.file_op(t + timedelta(seconds=0.2 * i), host, account, "write", p, img))
        self.add(rows, lab)

    def campaign(self, t, k: int) -> None:
        """Một chuỗi: đăng nhập từ xa -> Kerberoasting -> DCSync -> vé giả -> mã hóa máy chủ (mỗi bước một vụ, cùng mã chiến dịch)."""
        rnd = self.rnd
        user, ws = rnd.choice(USERS)
        ip = f"203.0.113.{rnd.randint(10, 250)}"
        self.kerberoast(t, account=user, host=ws, label=f"atk-kerberoasting-c{k}", remote_ip=ip)
        t += timedelta(minutes=rnd.uniform(3, 30))
        self.dcsync(t, account="svc_backup", host=ws, label=f"atk-dcsync-c{k}")
        t += timedelta(minutes=rnd.uniform(3, 30))
        target = rnd.choice(["SRV-FILE01", "SRV-FILE02"])
        self.ticket(t, account="adm.quantri", host=ws, target=target, label=f"atk-ticket_forgery-c{k}")
        t += timedelta(minutes=rnd.uniform(2, 20))
        self.ransom(t, host=target, account="adm.quantri", label=f"atk-ransomware-c{k}")

    # ------------------------------------------------------------ ca khó hợp lệ
    def hard_sync(self) -> None:
        """Tài khoản đồng bộ danh tính có quyền sao chép thư mục hợp lệ, chạy mỗi 30 phút trong 6 giờ từ SRV-SYNC01."""
        t0 = START + timedelta(hours=self.rnd.uniform(0.5, 1.5))
        for k in range(12):
            self.add(ad.dc_replication(self.rnd, t0 + timedelta(minutes=30 * k, seconds=self.rnd.uniform(0, 60)), "svc_aadsync", "SRV-SYNC01", "DC01"),
                     self.label("hard", "aadsync"))

    def hard_maintenance(self, t) -> None:
        """Quản trị viên bảo trì: RDP từ PAW-01 và xin vé (đa số AES) cho 8-10 tài khoản dịch vụ."""
        svcs = self.rnd.sample(list(ad.SERVICES) + EXTRA_SERVICES, self.rnd.randint(8, 10))
        adm, srv = self.rnd.choice(list(ad.ADMINS)), self.rnd.choice(list(ad.SERVERS))
        t = self.reserve([adm, "PAW-01"], t, 6)
        self.add(ad.admin_session(self.rnd, t, adm, srv, services=svcs),
                 self.label("hard", "maintenance"))

    def hard_legacy(self, t) -> None:
        """Ứng dụng báo cáo cũ (chạy bằng svc_report trên SRV-APP01) đọc 4-5 cơ sở dữ liệu cũ chỉ hỗ trợ RC4 trong vài phút."""
        t = self.reserve(["svc_report"], t, 3)
        rows = [ad.tgs(t + timedelta(seconds=20 * i), "svc_report", s, "SRV-APP01", enc=ad.RC4)
                for i, s in enumerate(self.rnd.sample(["svc_legacy", "svc_erp", "svc_hr", "svc_bi", "svc_ftp"], self.rnd.randint(4, 5)))]
        self.add(rows, self.label("hard", "legacyrc4"))

    def hard_policy(self, t) -> None:
        """Miền vừa đổi chính sách: vé người dùng tối đa 12 giờ (AES). Rule vẫn dùng 10 giờ."""
        user, ws = self.rnd.choice(USERS)
        t = self.reserve([user, ws], t, 3)
        rows = [ad.tgs(t + timedelta(seconds=30 * i), user, s, ws, tgt_lifetime_h=12.0, tgt_age_h=self.rnd.uniform(0, 3))
                for i, s in enumerate(self.rnd.sample(["svc_web", "svc_sql", "SRV-FILE01$", "svc_crm"], 2))]
        self.add(rows, self.label("hard", "ticketpolicy"))

    def hard_backup(self, t, retention: bool) -> None:
        t = self.reserve(["SRV-BAK01"], t, 12)
        self.add(endpoint.backup_job(self.rnd, t, self.rnd.randint(2000, 5000), host=self.rnd.choice(["SRV-FILE01", "SRV-FILE02"]),
                                     retention_delete=retention, spread_s=self.rnd.uniform(180, 600)), self.label("hard", "backup"))

    def hard_deploy(self, t) -> None:
        host = self.rnd.choice(["SRV-APP01", "SRV-WEB01"])
        t = self.reserve([host], t, 5)
        self.add(endpoint.deployment(self.rnd, t, self.rnd.randint(300, 800), host=host,
                                     spread_s=self.rnd.uniform(40, 200)), self.label("hard", "deploy"))

    def hard_logrotate(self, t) -> None:
        host = self.rnd.choice(["SRV-WEB01", "SRV-APP01"])
        t = self.reserve([host], t, 2)
        self.add(endpoint.log_rotation(self.rnd, t, host, self.rnd.randint(120, 200)),
                 self.label("hard", "logrotate"))


def build(seed: int) -> list[dict]:
    g = Gen(seed)
    g.background()
    for k in range(1, 4):  # chiến dịch trước: giữ đúng thứ tự các bước, các vụ ngẫu nhiên sau đó tránh trùng tài khoản / máy với chúng
        g.campaign(START + timedelta(hours=2 * k - 1, minutes=g.rnd.uniform(0, 30)), k)
    for v, n in (("rc4", 8), ("aes", 3), ("slow", 3)):
        for _ in range(n):
            g.kerberoast(g.when(), variant=v, remote_ip=f"198.51.100.{g.rnd.randint(10, 250)}" if g.rnd.random() < 0.3 else None)
    for v, n in (("ok", 6), ("machine", 2), ("denied", 2)):
        for _ in range(n):
            g.dcsync(g.when(), variant=v)
    for lifetime, enc, n in ((87600.0, ad.RC4, 5), (87600.0, ad.AES256, 2), (24.0, ad.AES256, 2), (10.0, ad.AES256, 1)):
        for _ in range(n):
            g.ticket(g.when(), lifetime=lifetime, tgt_enc=enc)
    for v, n in (("full", 5), ("rename_only", 2), ("shadow_only", 2), ("overwrite", 1)):
        for _ in range(n):
            g.ransom(g.when(), variant=v)
    g.hard_sync()
    for _ in range(5):
        g.hard_maintenance(g.when())
    for _ in range(3):
        g.hard_legacy(g.when())
    for _ in range(3):
        g.hard_policy(g.when())
    for i in range(4):
        g.hard_backup(g.when(), retention=i < 2)
    for _ in range(3):
        g.hard_deploy(g.when())
    for _ in range(2):
        g.hard_logrotate(g.when())
    out = []
    for i, (r, lab) in enumerate(sorted(g.rows, key=lambda x: x[0]["ts"])):
        e = {k: v for k, v in r.items() if k != "source"}
        e["ts"] = r["ts"].isoformat()
        out.append({**e, "label": lab, "id": i + 1})
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default=str(HERE / "ad" / "ad.jsonl"))
    ap.add_argument("--seed", type=int, default=20261126)
    a = ap.parse_args()
    rows = build(a.seed)
    p = Path(a.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    labs = Counter(r["label"] for r in rows if r["label"])
    inst = Counter("-".join(k.split("-")[:2]) for k in labs)
    print(f"{len(rows)} dòng -> {p}; sha256 {hashlib.sha256(p.read_bytes()).hexdigest()}")
    for k, v in sorted(inst.items()):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
