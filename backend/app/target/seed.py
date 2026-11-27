"""Sinh dữ liệu giả cho ví mẫu (US-1.3, 1.4): ~500 người dùng, 20 merchant, seed cố định."""
from __future__ import annotations

import json
import random
import secrets
from datetime import timedelta
from functools import lru_cache

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import DATA_DIR
from ..models import Asset, Merchant, Order, WalletUser, Workspace, utcnow
from ..security import hash_password

N_USERS = 500
N_MERCHANTS = 20
WALLET_PASSWORD = "momo123"  # mật khẩu chung của người dùng ví GIẢ, chỉ bộ mô phỏng và traffic nền dùng; đội ATTT không dùng
DEMO_VICTIM = "user0042"     # tài khoản ví bị chiếm trong kịch bản (d)

HO = ["Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Huỳnh", "Phan", "Vũ", "Võ", "Đặng", "Bùi", "Đỗ", "Hồ", "Ngô", "Dương", "Lý"]
DEM = ["Văn", "Thị", "Minh", "Thanh", "Ngọc", "Quốc", "Gia", "Hoài", "Đức", "Thu", "Anh", "Bảo"]
TEN = ["An", "Bình", "Châu", "Dũng", "Giang", "Hà", "Hải", "Hạnh", "Hiếu", "Hòa", "Hùng", "Khánh", "Lan", "Linh", "Long",
       "Mai", "Nam", "Nga", "Nhung", "Phong", "Phúc", "Quân", "Quỳnh", "Sơn", "Tâm", "Thảo", "Trang", "Trung", "Tú", "Vy", "Yến"]
SHOPS = ["Cà phê Phố Cổ", "Trà sữa Mây", "Siêu thị Xanh", "Nhà sách Tri Thức", "Điện máy Sao Việt", "Thời trang Lụa",
         "Bánh mì Bà Ba", "Vé xe Phương Nam", "Phở Hà Thành", "Mỹ phẩm Hoa Sen", "Giày dép An Phát", "Cơm tấm Sài Gòn",
         "Điện thoại Minh Tín", "Rạp phim Ngân Hà", "Nông sản Đà Lạt", "Đồ chơi Bé Yêu", "Nội thất Gỗ Việt",
         "Gym Năng Động", "Tiệm hoa Hồng", "Du lịch Biển Xanh"]
DEVICES = ["Samsung Galaxy A54 / Android 14", "iPhone 13 / iOS 17.5", "Xiaomi Redmi Note 12 / Android 13",
           "OPPO A78 / Android 13", "iPhone 15 Pro / iOS 18.1", "vivo Y36 / Android 14", "Samsung Galaxy S23 / Android 14"]


@lru_cache(maxsize=1)
def _shared_hash() -> str:
    # Dữ liệu giả: dùng chung một hash cho mọi người dùng ví để seed nhanh (<1 giây)
    return hash_password(WALLET_PASSWORD, iterations=20_000)


def user_ip(i: int) -> str:
    return f"113.{160 + i % 30}.{(i * 7) % 250}.{(i * 13) % 250 + 2}"


@lru_cache(maxsize=1)
def _profiles() -> dict[str, tuple[str, str]]:
    """Thiết bị và IP quen của từng người dùng giả, tính lại từ seed cố định (không cần đọc DB).
    Phải đi đúng thứ tự gọi random như seed_workspace."""
    rnd = random.Random(42)
    out = {}
    for i in range(1, N_USERS + 1):
        rnd.choice(HO), rnd.choice(DEM), rnd.choice(TEN), rnd.randint(10000000, 99999999)
        rnd.choice([500_000, 1_200_000, 3_500_000, 8_000_000, 15_000_000, 42_000_000])
        out[f"user{i:04d}"] = (rnd.choice(DEVICES), user_ip(i))
    return out


def victim_profile(username: str) -> tuple[str, str]:
    """(thiết bị quen, IP quen) của người dùng ví giả. Dùng cho phía nạn nhân trong kịch bản tấn công."""
    return _profiles().get(username, ("iPhone 13 / iOS 17.5", "113.160.1.2"))


def load_sample_sbom() -> list[dict]:
    return json.loads((DATA_DIR / "sample_sbom.json").read_text(encoding="utf-8"))["assets"]


def seed_workspace(db: Session, ws: Workspace) -> None:
    rnd = random.Random(42)
    h = _shared_hash()
    users = []
    for i in range(1, N_USERS + 1):
        name = f"{rnd.choice(HO)} {rnd.choice(DEM)} {rnd.choice(TEN)}"
        users.append(WalletUser(
            workspace_id=ws.id, username=f"user{i:04d}", display_name=name, phone=f"09{rnd.randint(10000000, 99999999)}",
            password_hash=h, balance=rnd.choice([500_000, 1_200_000, 3_500_000, 8_000_000, 15_000_000, 42_000_000]),
            usual_device=rnd.choice(DEVICES), usual_ip=user_ip(i),
        ))
    users.append(WalletUser(workspace_id=ws.id, username="admin", display_name="Quản trị ví mẫu", phone="0900000000",
                            password_hash=hash_password(secrets.token_urlsafe(12), iterations=20_000), balance=0, is_admin=True))
    db.add_all(users)
    merchants = []
    for i in range(N_MERCHANTS):
        merchants.append(Merchant(workspace_id=ws.id, code=f"MOMOSHOP{i + 1:02d}", name=SHOPS[i],
                                  access_key=f"AK{rnd.getrandbits(48):012x}", secret_key=secrets.token_hex(16)))
    db.add_all(merchants)
    db.flush()
    orders = []
    now = utcnow()
    for i in range(300):
        u = users[rnd.randrange(N_USERS)]
        m = merchants[rnd.randrange(N_MERCHANTS)]
        orders.append(Order(workspace_id=ws.id, order_code=f"ORD{100000 + i}", merchant_id=m.id, wallet_user_id=u.id,
                            amount=rnd.choice([25_000, 49_000, 120_000, 350_000, 990_000, 2_490_000]),
                            status="paid" if i < 240 else "pending", created_at=now - timedelta(hours=rnd.randint(1, 72))))
    db.add_all(orders)
    for a in load_sample_sbom():
        db.add(Asset(workspace_id=ws.id, name=a["name"], kind=a["kind"], internet_facing=a["internet_facing"],
                     payment_flow=a["payment_flow"], components=a["components"], source="sample"))
    ws.seeded = True
    db.flush()


def next_order_code(db: Session, ws_id: str) -> str:
    last = db.scalar(select(Order.order_code).where(Order.workspace_id == ws_id).order_by(Order.id.desc()).limit(1))
    n = int(last[3:]) + 1 if last else 100000
    return f"ORD{n}"


def wipe_workspace(db: Session, ws_id: str) -> None:
    from .. import models as M

    for t in (M.PreventionPolicy, M.RuleSetting, M.EventDaily, M.DraftRule, M.LogRow, M.Finding, M.Incident, M.ActionProposal, M.AuditEntry, M.Upload, M.Notification, M.BlockedIp,
              M.Asset, M.Order, M.Merchant, M.WalletTxn, M.Beneficiary, M.WalletUser, M.ApiKey, M.Account):
        db.execute(delete(t).where(t.workspace_id == ws_id))
    db.execute(delete(M.Workspace).where(M.Workspace.id == ws_id))
