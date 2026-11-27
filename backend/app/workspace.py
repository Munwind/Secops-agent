"""Tạo / dọn workspace (US-0.3, 0.4, 7.3)."""
from __future__ import annotations

import logging
import secrets
import threading
from datetime import timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from .agents.exposure import scan_assets
from .config import settings
from .db import session_scope
from .models import (Account, ActionProposal, Asset, AuditEntry, BlockedIp, Finding, Incident, LogRow, Notification, Upload,
                     WalletUser, Workspace, utcnow)
from .security import hash_password, verify_password
from .target.seed import seed_workspace, wipe_workspace

log = logging.getLogger("workspace")


def create_workspace(db: Session, name: str, *, fixed: bool = False, creator_ip: str = "") -> Workspace:
    ws = Workspace(name=name, is_fixed=fixed, creator_ip=creator_ip,
                   expires_at=None if fixed or settings.workspace_ttl_days <= 0 else utcnow() + timedelta(days=settings.workspace_ttl_days))
    db.add(ws)
    db.flush()
    seed_workspace(db, ws)
    assets = list(db.scalars(select(Asset).where(Asset.workspace_id == ws.id)))
    scan_assets(db, ws.id, assets, online=False, ai_top=0 if fixed else 3)
    db.commit()
    return ws


def create_trial(db: Session, ip: str) -> tuple[Workspace, Account]:
    ws = create_workspace(db, f"Workspace dùng thử {utcnow() + timedelta(hours=7):%d/%m %H:%M}", creator_ip=ip)
    acc = Account(workspace_id=ws.id, username=f"trial-{ws.id}", display_name="Trưởng nhóm ATTT (dùng thử)",
                  password_hash=hash_password(secrets.token_urlsafe(16)), role="lead")
    db.add(acc)
    db.commit()
    return ws, acc


def _ensure_account(db: Session, ws_id: str, username: str, password: str, display: str, role: str = "lead") -> None:
    acc = db.scalar(select(Account).where(Account.username == username))
    if acc is None:
        db.add(Account(workspace_id=ws_id, username=username, display_name=display, password_hash=hash_password(password), role=role))
        return
    if not verify_password(password, acc.password_hash):
        acc.password_hash, acc.failed_count, acc.locked_until = hash_password(password), 0, None
    acc.role = role  # vai của tài khoản cấp sẵn do cấu hình quyết định


def judge_usernames() -> list[str]:
    n = max(1, settings.judge_count)
    return [settings.demo_username] + [f"{settings.demo_username}{i}" for i in range(2, n + 1)]


def ensure_fixed_workspace() -> None:
    # mỗi giám khảo một workspace cố định riêng, để chấm độc lập không ảnh hưởng nhau
    for i, name in enumerate(judge_usernames(), 1):
        _ensure_fixed(name, "Trưởng nhóm ATTT" if i == 1 else f"Trưởng nhóm ATTT {i}")
    with session_scope() as db:
        acc = db.scalar(select(Account).where(Account.username == settings.demo_username))
        if acc and settings.ops_password:
            # hai tài khoản vận hành dùng chung workspace với giám khảo thứ nhất
            _ensure_account(db, acc.workspace_id, settings.lead_username, settings.lead_password or settings.ops_password, "Trưởng nhóm ATTT", role="lead")
            _ensure_account(db, acc.workspace_id, settings.investigator_username, settings.investigator_password or settings.ops_password,
                            "Chuyên viên điều tra", role="investigator")
            old = db.scalar(select(Account).where(Account.username == settings.ops_username))
            if old and old.display_name in ("DevOps", "Chuyên viên giám sát"):
                old.display_name = "Giám sát viên"
            _ensure_account(db, acc.workspace_id, settings.ops_username, settings.ops_password, "Giám sát viên", role="analyst")
        stale = db.scalar(select(Account).where(Account.username == "chuyenvien", Account.display_name == "Chuyên viên giám sát"))
        if stale:
            db.delete(stale)  # tài khoản thử nghiệm của bản trước, nay vai chuyên viên do OPS_USERNAME đảm nhận


def _ensure_fixed(username: str, display: str) -> None:
    """Workspace cố định cho tài khoản test trong PDF hướng dẫn, luôn có ít nhất 1 sự cố mẫu."""
    with session_scope() as db:
        acc = db.scalar(select(Account).where(Account.username == username))
        if acc and not verify_password(settings.demo_password, acc.password_hash):
            acc.password_hash = hash_password(settings.demo_password)  # đổi DEMO_PASSWORD trong .env thì có hiệu lực ngay
            acc.failed_count, acc.locked_until = 0, None
        if acc:
            if not db.scalar(select(Incident.id).where(Incident.workspace_id == acc.workspace_id).limit(1)):
                ws_id = acc.workspace_id
            else:
                return
        else:
            ws = create_workspace(db, f"Workspace {username}", fixed=True)
            db.add(Account(workspace_id=ws.id, username=username, display_name=display,
                           password_hash=hash_password(settings.demo_password), role="lead"))
            db.commit()
            ws_id = ws.id
    if settings.sample_incident:
        threading.Thread(target=_seed_sample_incident, args=(ws_id,), daemon=True).start()


def _seed_sample_incident(ws_id: str) -> None:
    from .target.simulator import run_scenario

    try:
        run_scenario(ws_id, "brute_force")
    except Exception as e:  # pragma: no cover
        log.warning("Không tạo được sự cố mẫu: %s", e)


def reset_demo(db: Session, ws_id: str, actor: str) -> dict:
    """Xóa sự cố, đề xuất, chặn IP, cảnh báo, log tấn công và dữ liệu tải lên; giữ dữ liệu nền và lỗ hổng."""
    counts = {}
    from .models import PreventionPolicy

    for name, t in (("incidents", Incident), ("proposals", ActionProposal), ("blocked_ips", BlockedIp), ("notifications", Notification),
                    ("prevention_policies", PreventionPolicy)):
        counts[name] = db.execute(delete(t).where(t.workspace_id == ws_id)).rowcount
    # xóa cả các dòng log từng làm bằng chứng cho sự cố: nếu để lại, rule sẽ phát hiện lại chúng sau khi đặt lại
    # (công cụ tấn công bên ngoài không gắn nhãn, nên không lọc được theo attack_id)
    ev_ids: set[int] = set()
    for ids in db.scalars(select(Finding.evidence_ids).where(Finding.workspace_id == ws_id, Finding.kind == "anomaly")):
        ev_ids.update(ids or [])
    ev = sorted(ev_ids)
    counts["evidence_logs"] = sum(db.execute(delete(LogRow).where(LogRow.workspace_id == ws_id, LogRow.id.in_(ev[i:i + 500]))).rowcount for i in range(0, len(ev), 500))
    counts["findings"] = db.execute(delete(Finding).where(Finding.workspace_id == ws_id, (Finding.kind == "anomaly") | Finding.upload_id.is_not(None))).rowcount
    counts["attack_logs"] = db.execute(delete(LogRow).where(LogRow.workspace_id == ws_id, (LogRow.attack_id.is_not(None)) | (LogRow.source != "momo-mini"))).rowcount
    db.execute(update(LogRow).where(LogRow.workspace_id == ws_id).values(processed=True))
    db.execute(delete(Asset).where(Asset.workspace_id == ws_id, Asset.source != "sample"))
    db.execute(delete(Upload).where(Upload.workspace_id == ws_id))
    db.execute(update(WalletUser).where(WalletUser.workspace_id == ws_id, WalletUser.locked.is_(True)).values(locked=False))
    # hoàn tiền các giao dịch chuyển cho tài khoản kẻ tấn công và tài khoản nhận tiền lừa đảo trong kịch bản
    from .models import WalletTxn
    from .target.simulator import ATTACKER_ACCOUNT, HIJACK_ACCOUNT, MULE_ACCOUNT

    for t in list(db.scalars(select(WalletTxn).where(WalletTxn.workspace_id == ws_id, WalletTxn.to_account.in_((ATTACKER_ACCOUNT, HIJACK_ACCOUNT, MULE_ACCOUNT))))):
        u = db.get(WalletUser, t.wallet_user_id)
        if u:
            u.balance += t.amount
        db.delete(t)
    db.execute(update(Finding).where(Finding.workspace_id == ws_id).values(incident_id=None))
    from .intel.ioc import purge_workspace

    counts["custom_iocs"] = purge_workspace(db, ws_id)  # IOC do người trực thêm từ sự cố của lượt demo trước
    db.add(AuditEntry(workspace_id=ws_id, actor=actor, action="reset_demo", detail=f"Đặt lại demo: {counts}"))
    db.commit()
    return counts


VN = timedelta(hours=7)


def rollup_daily(db, before) -> None:
    """Cộng dồn log thô (sắp bị xóa) vào bảng event_daily theo ngày giờ Việt Nam."""
    from .models import EventDaily

    from .agents.detect import BLOCK_REASONS

    acc: dict[tuple[str, str], list[int]] = {}
    for ws, ts, et, res, ex in db.execute(select(LogRow.workspace_id, LogRow.ts, LogRow.event_type, LogRow.result, LogRow.extra).where(
            LogRow.ts < before, LogRow.upload_id.is_(None))):
        a = acc.setdefault((ws, (ts + VN).strftime("%Y-%m-%d")), [0, 0, 0])
        a[0] += 1
        a[1] += 1 if et == "login" and res == "fail" else 0
        a[2] += 1 if (ex or {}).get("reason") in BLOCK_REASONS else 0
    for (ws, day), (t, f, b) in acc.items():
        row = db.scalar(select(EventDaily).where(EventDaily.workspace_id == ws, EventDaily.day == day))
        if row is None:
            db.add(EventDaily(workspace_id=ws, day=day, total=t, login_fail=f, blocked=b))
        else:
            row.total += t
            row.login_fail += f
            row.blocked = (row.blocked or 0) + b
    db.flush()


def cleanup_expired() -> int:
    """Xóa workspace hết hạn (kèm file tải lên) và log cũ hơn LOG_RETENTION_DAYS để DB dưới 1 GB."""
    n = 0
    with session_scope() as db:
        from .intel.ioc import purge_workspace

        for ws in list(db.scalars(select(Workspace).where(Workspace.is_fixed.is_(False), Workspace.expires_at < utcnow()))):
            purge_workspace(db, ws.id)
            wipe_workspace(db, ws.id)
            n += 1
        cut = utcnow() - timedelta(days=settings.log_retention_days)
        rollup_daily(db, cut)
        db.execute(delete(LogRow).where(LogRow.ts < cut))
    return n
