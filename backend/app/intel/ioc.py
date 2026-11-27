"""Kho IOC (Indicators of Compromise) cho Threat Intel / SIEM.

Hai phạm vi:
- IOC chung (workspace_id = ""): nạp từ nguồn công khai, dùng chung cho mọi workspace.
- IOC riêng của workspace: Đội điều tra trở lên thêm từ sự cố ("đưa vào danh sách IOC").

Nguồn công khai (đã kiểm điều khoản ngày 26/11/2026, https://abuse.ch/terms-of-use/ mục 3.4:
Feodo Tracker và SSL Blacklist dùng tự do theo CC0, cả mục đích thương mại):
- Feodo Tracker: IP máy chủ điều khiển botnet (C2).
- SSLBL: SHA1 vân tay chứng chỉ TLS của máy chủ C2.
ThreatFox và URLhaus KHÔNG dùng: từ 21/10/2026 cần Auth-Key và dùng thương mại có thể phải trả phí.

Chỉ tải xuống bằng GET, không gửi dữ liệu nào của hệ thống tới nguồn.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import re
import threading
from datetime import datetime, timedelta
from urllib.parse import urlsplit

import httpx
from sqlalchemy import JSON, DateTime, Index, Integer, String, Text, UniqueConstraint, delete, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from ..config import DATA_DIR
from ..db import Base
from ..models import utcnow

log = logging.getLogger("ioc")

SNAPSHOT = DATA_DIR / "ioc_snapshot.json"
GLOBAL = ""  # workspace_id của IOC chung
TYPES = ("ip", "cidr", "domain", "url", "sha256", "sha1", "md5", "user_agent")
TYPE_VI = {"ip": "Địa chỉ IP", "cidr": "Dải IP (CIDR)", "domain": "Tên miền", "url": "URL", "sha256": "SHA256",
           "sha1": "SHA1", "md5": "MD5", "user_agent": "User-Agent"}
FEEDS = {
    "feodo": {
        "name": "abuse.ch Feodo Tracker (IP C2 botnet)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json",
        "terms": "https://abuse.ch/terms-of-use/",
        "license": "CC0 (mục 3.4 điều khoản abuse.ch)",
    },
    "sslbl": {
        "name": "abuse.ch SSL Blacklist (SHA1 chứng chỉ TLS của C2)",
        "url": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv",
        "terms": "https://abuse.ch/terms-of-use/",
        "license": "CC0 (mục 3.4 điều khoản abuse.ch)",
    },
}
FEED_TTL = timedelta(days=7)        # IOC từ nguồn còn hiệu lực 7 ngày sau lần đồng bộ gần nhất thấy nó
SNAPSHOT_TTL = timedelta(days=30)   # bản chụp offline: 30 ngày kể từ lúc nạp
SSLBL_MAX_AGE = timedelta(days=365)
SSLBL_MAX = 5000
UA = {"User-Agent": "secops-agents/1.0"}

_HEX = {"md5": 32, "sha1": 40, "sha256": 64}
_HEX_RE = re.compile(r"^[0-9a-f]+$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


class Ioc(Base):
    __tablename__ = "ioc_indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    workspace_id: Mapped[str] = mapped_column(String(32), default=GLOBAL)  # "" = IOC chung từ nguồn công khai
    type: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(500))
    source: Mapped[str] = mapped_column(String(60), default="analyst")  # feodo | sslbl | analyst | incident
    confidence: Mapped[int] = mapped_column(Integer, default=70)        # 0-100
    tags: Mapped[list] = mapped_column(JSON, default=list)
    description: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # NULL = không hết hạn
    created_by: Mapped[str] = mapped_column(String(80), default="")
    incident_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    __table_args__ = (
        UniqueConstraint("workspace_id", "type", "value", name="uq_ioc_ws_type_value"),
        Index("ix_ioc_ws_type", "workspace_id", "type"),
    )


class IocFeedState(Base):
    __tablename__ = "ioc_feed_state"
    feed: Mapped[str] = mapped_column(String(30), primary_key=True)
    last_sync: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_ok: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    source: Mapped[str] = mapped_column(String(30), default="")  # online | snapshot
    count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")


# ------------------------------------------------------------------ chuẩn hóa
def detect_type(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    try:
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if "/" in v and "://" not in v:
        try:
            ipaddress.ip_network(v, strict=False)
            return "cidr"
        except ValueError:
            pass
    low = v.lower()
    if _HEX_RE.match(low):
        for t, n in _HEX.items():
            if len(low) == n:
                return t
    if "://" in v:
        return "url"
    if _DOMAIN_RE.match(low.rstrip(".")):
        return "domain"
    return "user_agent"


def normalize(typ: str, value: str) -> str:
    """Trả giá trị chuẩn hóa; ValueError nếu không hợp lệ với kiểu đã cho."""
    v = (value or "").strip()
    if not v:
        raise ValueError("Giá trị IOC rỗng")
    if typ == "ip":
        return str(ipaddress.ip_address(v))
    if typ == "cidr":
        net = ipaddress.ip_network(v, strict=False)
        if net.prefixlen < (8 if net.version == 4 else 16):
            raise ValueError("Dải IP quá rộng (tối thiểu /8 với IPv4, /16 với IPv6)")
        return str(net)
    if typ in _HEX:
        low = v.lower()
        if len(low) != _HEX[typ] or not _HEX_RE.match(low):
            raise ValueError(f"{TYPE_VI[typ]} phải là {_HEX[typ]} ký tự hex")
        return low
    if typ == "domain":
        d = v.lower().rstrip(".")
        try:
            d = d.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise ValueError("Tên miền không hợp lệ") from e
        if not _DOMAIN_RE.match(d):
            raise ValueError("Tên miền không hợp lệ")
        return d
    if typ == "url":
        return norm_url(v)
    if typ == "user_agent":
        if len(v) < 4:
            raise ValueError("User-Agent quá ngắn (dễ khớp nhầm)")
        return v[:500]
    raise ValueError(f"Kiểu IOC không hỗ trợ: {typ}")


def norm_url(v: str) -> str:
    p = urlsplit(v.strip())
    if not p.scheme or not p.hostname:
        raise ValueError("URL không hợp lệ (cần dạng http://host/...)")
    host = p.hostname.lower().rstrip(".")
    port = f":{p.port}" if p.port and not ((p.scheme == "http" and p.port == 80) or (p.scheme == "https" and p.port == 443)) else ""
    path = p.path or "/"
    q = f"?{p.query}" if p.query else ""
    return f"{p.scheme.lower()}://{host}{port}{path}{q}"[:500]


def ua_key(v: str) -> str:
    return " ".join((v or "").split()).casefold()


def is_active(i: Ioc, now: datetime | None = None) -> bool:
    return i.expires_at is None or i.expires_at > (now or utcnow())


# ------------------------------------------------------------------ chỉ mục so khớp (cache theo phiên bản)
_lock = threading.Lock()
_version = 0
_cache: dict[str, tuple[int, datetime, dict]] = {}
INDEX_TTL = timedelta(seconds=60)


def bump() -> None:
    """Gọi sau mỗi lần thêm/xóa/đồng bộ để rule_ioc dựng lại chỉ mục."""
    global _version
    with _lock:
        _version += 1
        _cache.clear()


def _empty_index() -> dict:
    return {"ip": {}, "cidr": {}, "domain": {}, "url": {}, "hash": {}, "user_agent": {}}


def _add_to_index(idx: dict, i: Ioc) -> None:
    rec = {"id": i.id, "type": i.type, "value": i.value, "source": i.source, "confidence": i.confidence,
           "tags": list(i.tags or []), "expires_at": i.expires_at, "scope": "global" if i.workspace_id == GLOBAL else "workspace",
           "description": i.description or ""}
    if i.type == "cidr":
        net = ipaddress.ip_network(i.value, strict=False)
        idx["cidr"].setdefault((net.version, net.prefixlen), {}).setdefault(int(net.network_address), []).append(rec)
    elif i.type in _HEX:
        idx["hash"].setdefault(i.value, []).append(rec)
    elif i.type == "user_agent":
        idx["user_agent"].setdefault(ua_key(i.value), []).append(rec)
    else:
        idx[i.type].setdefault(i.value, []).append(rec)


def build_index(db: Session, ws_id: str | None) -> dict:
    """Chỉ mục IOC còn hiệu lực của IOC chung + IOC riêng của workspace (nếu có)."""
    ensure_loaded(db)
    key = ws_id or GLOBAL
    now = utcnow()
    with _lock:
        c = _cache.get(key)
        if c and c[0] == _version and now - c[1] < INDEX_TTL:
            return c[2]
        ver = _version
    idx = _empty_index()
    scopes = [GLOBAL] + ([ws_id] if ws_id else [])
    q = select(Ioc).where(Ioc.workspace_id.in_(scopes), (Ioc.expires_at.is_(None)) | (Ioc.expires_at > now))
    for i in db.scalars(q):
        try:
            _add_to_index(idx, i)
        except ValueError:
            continue
    with _lock:
        if ver == _version:
            _cache[key] = (ver, now, idx)
    return idx


def _alive(recs: list[dict], now: datetime) -> list[dict]:
    return [r for r in recs if r["expires_at"] is None or r["expires_at"] > now]


def match_value(idx: dict, typ: str, value: str, now: datetime | None = None) -> list[dict]:
    """So một giá trị (đã biết kiểu quan sát: ip | domain | url | hash | user_agent) với chỉ mục."""
    now = now or utcnow()
    out: list[dict] = []
    v = (value or "").strip()
    if not v:
        return out
    if typ == "ip":
        try:
            a = ipaddress.ip_address(v.split("%")[0])
        except ValueError:
            return out
        out += idx["ip"].get(str(a), [])
        n = int(a)
        bits = 32 if a.version == 4 else 128
        for (ver, plen), nets in idx["cidr"].items():
            if ver != a.version:
                continue
            out += nets.get(n >> (bits - plen) << (bits - plen), [])
    elif typ == "domain":
        d = v.lower().rstrip(".")
        parts = d.split(".")
        # khớp chính tên miền và mọi tên miền cha (a.b.evil.com khớp IOC evil.com), không khớp "notevil.com"
        for k in range(len(parts) - 1):
            out += idx["domain"].get(".".join(parts[k:]), [])
        try:
            ipaddress.ip_address(d)
            out += match_value(idx, "ip", d, now)
        except ValueError:
            pass
    elif typ == "url":
        try:
            u = norm_url(v)
        except ValueError:
            return out
        out += idx["url"].get(u, [])
        host = urlsplit(u).hostname or ""
        if host:
            out += match_value(idx, "domain", host, now)
    elif typ == "hash":
        out += idx["hash"].get(v.lower(), [])
    elif typ == "user_agent":
        out += idx["user_agent"].get(ua_key(v), [])
    return _alive(out, now)


# ------------------------------------------------------------------ ghi IOC
def upsert(db: Session, ws_id: str, typ: str, value: str, *, source: str, confidence: int = 70, tags: list | None = None,
           description: str = "", expires_at: datetime | None = None, created_by: str = "", incident_id: int | None = None,
           last_seen: datetime | None = None, first_seen: datetime | None = None) -> tuple[Ioc, bool]:
    """Thêm hoặc cập nhật IOC. Trả (ioc, tạo_mới). Không commit."""
    if typ not in TYPES:
        raise ValueError(f"Kiểu IOC không hỗ trợ: {typ}")
    val = normalize(typ, value)
    now = utcnow()
    i = db.scalar(select(Ioc).where(Ioc.workspace_id == ws_id, Ioc.type == typ, Ioc.value == val))
    created = i is None
    if created:
        i = Ioc(workspace_id=ws_id, type=typ, value=val, source=source, first_seen=first_seen or now, tags=[])
        db.add(i)
    i.confidence = max(0, min(100, int(confidence)))
    i.tags = sorted(set(i.tags or []) | set(t.strip()[:40] for t in (tags or []) if t and t.strip()))[:20]
    if description:
        i.description = description[:1000]
    i.last_seen = last_seen or now
    i.expires_at = expires_at
    if created_by:
        i.created_by = created_by[:80]
    if incident_id is not None:
        i.incident_id = incident_id
    return i, created


def as_dict(i: Ioc, now: datetime | None = None) -> dict:
    iso = lambda d: d.isoformat() + "Z" if d else None  # noqa: E731
    return {"id": i.id, "type": i.type, "type_vi": TYPE_VI.get(i.type, i.type), "value": i.value, "source": i.source,
            "scope": "global" if i.workspace_id == GLOBAL else "workspace", "confidence": i.confidence, "tags": i.tags or [],
            "description": i.description or "", "first_seen": iso(i.first_seen), "last_seen": iso(i.last_seen),
            "expires_at": iso(i.expires_at), "active": is_active(i, now), "created_by": i.created_by or "",
            "incident_id": i.incident_id}


# ------------------------------------------------------------------ nguồn công khai
def _parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s.strip(), fmt)
        except ValueError:
            continue
    return None


def _feodo_rows(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        ip = (e.get("ip_address") or "").strip()
        if not ip:
            continue
        online = (e.get("status") or "").lower() == "online"
        tags = ["c2", "botnet"] + ([str(e["malware"]).lower()] if e.get("malware") else []) + (["online"] if online else ["offline"])
        out.append({"type": "ip", "value": ip, "confidence": 90 if online else 60, "tags": tags,
                    "description": f"Máy chủ C2 {e.get('malware') or ''} cổng {e.get('port') or '?'} (Feodo Tracker, {e.get('status') or '?'})",
                    "first_seen": _parse_ts(e.get("first_seen")), "last_seen": _parse_ts(e.get("last_online"))})
    return out


def _sslbl_rows(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        h = (e.get("sha1") or "").strip().lower()
        if len(h) != 40:
            continue
        reason = (e.get("reason") or "").strip()
        out.append({"type": "sha1", "value": h, "confidence": 80, "tags": ["c2", "tls-cert"],
                    "description": f"Chứng chỉ TLS của máy chủ C2: {reason} (SSLBL)",
                    "first_seen": _parse_ts(e.get("listed")), "last_seen": _parse_ts(e.get("listed"))})
    return out


def _parse_sslbl_csv(text: str) -> list[dict]:
    rows = [r for r in csv.reader(line for line in text.splitlines() if line and not line.startswith("#")) if len(r) >= 3]
    rows.sort(key=lambda r: r[0], reverse=True)
    cutoff = utcnow() - SSLBL_MAX_AGE
    out = []
    for r in rows[:SSLBL_MAX]:
        ts = _parse_ts(r[0])
        if ts and ts < cutoff:
            continue
        out.append({"listed": r[0], "sha1": r[1], "reason": r[2]})
    return out


def _fetch(feed: str) -> list[dict]:
    headers = dict(UA)
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()  # tùy chọn; hai nguồn này hiện tải được không cần key
    if key:
        headers["Auth-Key"] = key
    r = httpx.get(FEEDS[feed]["url"], headers=headers, timeout=30, follow_redirects=True)
    r.raise_for_status()
    if feed == "feodo":
        data = r.json()
        if not isinstance(data, list):
            raise ValueError("Feodo Tracker trả dữ liệu không đúng dạng danh sách")
        return data
    return _parse_sslbl_csv(r.text)


def _apply_feed(db: Session, feed: str, rows: list[dict], ttl: timedelta) -> int:
    now = utcnow()
    exp = now + ttl
    seen: set[tuple[str, str]] = set()
    existing = {(i.type, i.value): i for i in db.scalars(select(Ioc).where(Ioc.workspace_id == GLOBAL, Ioc.source == feed))}
    for r in rows:
        try:
            val = normalize(r["type"], r["value"])
        except ValueError:
            continue
        if (r["type"], val) in seen:
            continue
        seen.add((r["type"], val))
        i = existing.get((r["type"], val))
        if i is None:
            i = Ioc(workspace_id=GLOBAL, type=r["type"], value=val, source=feed, first_seen=r.get("first_seen") or now)
            db.add(i)
        i.confidence = r["confidence"]
        i.tags = r["tags"]
        i.description = r["description"]
        i.last_seen = r.get("last_seen") or now
        i.expires_at = exp
    # mục đã rời nguồn: cho hết hạn ngay, giữ lại để tra cứu lịch sử
    for k, i in existing.items():
        if k not in seen and is_active(i, now):
            i.expires_at = now
    db.flush()
    return len(seen)


def _state(db: Session, feed: str) -> IocFeedState:
    s = db.get(IocFeedState, feed)
    if s is None:
        s = IocFeedState(feed=feed)
        db.add(s)
    return s


def load_snapshot(db: Session) -> dict:
    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    out = {}
    for feed, rows in (("feodo", _feodo_rows(data.get("feodo", []))), ("sslbl", _sslbl_rows(data.get("sslbl", [])))):
        n = _apply_feed(db, feed, rows, SNAPSHOT_TTL)
        s = _state(db, feed)
        s.last_sync, s.source, s.count = utcnow(), "snapshot", n
        out[feed] = n
    return out


_sync_lock = threading.Lock()
_loaded = False


def ensure_loaded(db: Session) -> None:
    """Lần đầu dùng mà chưa có IOC chung nào thì nạp bản chụp offline."""
    global _loaded
    if _loaded:
        return
    with _sync_lock:
        if _loaded:
            return
        if db.scalar(select(Ioc.id).where(Ioc.workspace_id == GLOBAL).limit(1)) is None:
            try:
                load_snapshot(db)
                db.commit()
            except Exception as e:  # pragma: no cover
                db.rollback()
                log.warning("Nạp snapshot IOC lỗi: %s", e)
                return
        _loaded = True
    bump()


def sync_ioc(db: Session, online: bool = True) -> dict:
    """Đồng bộ IOC chung từ nguồn công khai; nguồn lỗi thì giữ dữ liệu cũ (hoặc nạp bản chụp nếu chưa có gì).

    Đăng ký lịch trong scheduler.py giống job_intel, ví dụ mỗi giờ.
    """
    global _loaded
    out: dict = {}
    with _sync_lock:
        for feed in FEEDS:
            s = _state(db, feed)
            s.last_sync = utcnow()
            try:
                if not online:
                    raise RuntimeError("offline")
                raw = _fetch(feed)
                rows = _feodo_rows(raw) if feed == "feodo" else _sslbl_rows(raw)
                n = _apply_feed(db, feed, rows, FEED_TTL)
                s.source, s.count, s.error, s.last_ok = "online", n, "", utcnow()
                out[feed] = {"source": "online", "count": n}
            except Exception as e:
                has = db.scalar(select(Ioc.id).where(Ioc.workspace_id == GLOBAL, Ioc.source == feed).limit(1)) is not None
                if not has or not online:
                    data = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
                    rows = _feodo_rows(data.get("feodo", [])) if feed == "feodo" else _sslbl_rows(data.get("sslbl", []))
                    s.count = _apply_feed(db, feed, rows, SNAPSHOT_TTL)
                    s.source = "snapshot"
                if online:
                    s.error = f"{type(e).__name__}: {str(e)[:300]}"
                    log.info("IOC feed %s lỗi: %s", feed, e)
                out[feed] = {"source": s.source, "count": s.count, "error": s.error}
        db.commit()
        _loaded = True
    bump()
    return out


def feed_status(db: Session, ws_id: str | None = None) -> dict:
    ensure_loaded(db)
    now = utcnow()
    feeds = []
    for k, meta in FEEDS.items():
        s = db.get(IocFeedState, k)
        rows = list(db.scalars(select(Ioc.expires_at).where(Ioc.workspace_id == GLOBAL, Ioc.source == k)))
        active = sum(1 for e in rows if e is None or e > now)
        feeds.append({"feed": k, **meta, "last_sync": s.last_sync.isoformat() + "Z" if s and s.last_sync else None,
                      "last_ok": s.last_ok.isoformat() + "Z" if s and s.last_ok else None,
                      "source": s.source if s else "", "error": s.error if s else "", "total": len(rows), "active": active})
    custom = 0
    if ws_id:
        custom = sum(1 for e in db.scalars(select(Ioc.expires_at).where(Ioc.workspace_id == ws_id)) if e is None or e > now)
    return {"feeds": feeds, "custom_active": custom,
            "not_used": [{"name": "abuse.ch ThreatFox, URLhaus",
                          "reason": "Từ 21/10/2026 cần Auth-Key; dùng thương mại có thể phải trả phí (điều khoản abuse.ch mục 4)."}]}


def purge_workspace(db: Session, ws_id: str) -> int:
    """Xóa IOC riêng khi workspace bị dọn. Không đụng IOC chung."""
    if not ws_id:
        return 0
    n = db.execute(delete(Ioc).where(Ioc.workspace_id == ws_id)).rowcount or 0
    bump()
    return n
