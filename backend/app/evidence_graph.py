"""Đồ thị bằng chứng bảo mật (Security Evidence Graph) của một workspace.

Dựng đồ thị đối tượng từ dữ liệu có thật: dòng log (ip, user, device, extra.sid/to/account_no/merchant/order/cve/integrity),
phát hiện, sự cố, đề xuất hành động và lỗ hổng trên tài sản. Mỗi cạnh có loại, số lần, lần đầu/lần cuối thấy và id dòng log làm bằng chứng.

Chỉ đọc, luôn lọc theo workspace, giới hạn cửa sổ thời gian và số dòng. Không ghi gì vào cơ sở dữ liệu.
Hàm `neighbors()` được tác tử khác gọi như một công cụ: giữ chữ ký ổn định và chỉ trả dict thuần (JSON được).
"""
from __future__ import annotations

import re
from collections import deque
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ActionProposal, Asset, BlockedIp, Finding, Incident, LogRow, WalletUser, utcnow

# ---------------------------------------------------------------- giới hạn
WINDOW_DAYS = 7          # chỉ xét log trong 7 ngày gần nhất (log thô còn bị xóa theo LOG_RETENTION_DAYS)
LOG_LIMIT = 20000        # tối đa số dòng log đọc cho một lần dựng đồ thị (lấy mới nhất)
FINDING_LIMIT = 2000
INCIDENT_LIMIT = 300
EXPOSURE_LIMIT = 500
EVIDENCE_PER_EDGE = 10   # số id dòng log giữ lại trên mỗi cạnh
HUB_DEGREE = 30          # đối tượng nối với hơn 30 đối tượng khác (ví dụ dòng máy phổ biến) không được mở rộng tiếp
FANOUT = 40              # mỗi nút chỉ mở rộng tối đa 40 cạnh nặng nhất (trừ nút gốc)
MAX_NODES_CAP = 300

NODE_TYPES = ("ip", "account", "session", "device", "recipient", "transaction", "merchant", "cve", "asset", "finding", "incident")
TYPE_VI = {"ip": "Địa chỉ IP", "account": "Tài khoản ví", "session": "Phiên đăng nhập", "device": "Thiết bị / user agent",
           "recipient": "Tài khoản nhận tiền", "transaction": "Mã giao dịch / đơn hàng", "merchant": "Merchant",
           "cve": "Lỗ hổng (CVE)", "asset": "Tài sản", "finding": "Phát hiện", "incident": "Sự cố"}
EDGE_VI = {"uses_ip": "dùng IP", "uses_device": "dùng thiết bị", "has_session": "có phiên", "session_ip": "phiên đi từ IP",
           "transfers_to": "chuyển tiền / thêm người nhận", "ip_device": "IP dùng thiết bị", "ipn_for": "gửi IPN cho merchant",
           "views_txn": "truy cập mã giao dịch", "txn_of": "đơn hàng của merchant", "ipn_order": "IPN cho đơn hàng",
           "probes_cve": "gửi payload khai thác", "involves": "liên quan", "part_of": "thuộc sự cố", "has_vuln": "có lỗ hổng",
           "related_vuln": "lỗ hổng trên tài sản liên quan"}
# loại đối tượng dùng để nối sự cố với nhau (không đi qua phát hiện, sự cố, CVE, tài sản: các nút đó gom quá nhiều thứ)
PIVOT_TYPES = {"ip", "account", "session", "device", "recipient", "transaction", "merchant"}
# nối chỉ qua các loại này là bằng chứng yếu: chuỗi user agent và dòng máy phổ biến, mã đơn hàng đánh số tuần tự
WEAK_PIVOTS = {"device", "transaction"}
ENTITY_KEY = {"ips": "ip", "users": "account", "merchants": "merchant", "accounts": "recipient"}
TXN_RE = re.compile(r"/payments/(ORD[0-9A-Za-z_-]{1,30})")
CVE_RE = re.compile(r"^(CVE-\d{4}-\d{3,7}|GHSA-[\w-]{4,40})$", re.I)
_TAMPER_RE = re.compile(r"(rooted|magisk|supersu|jailbr(eak|oken)|cydia|frida|xposed|lsposed|substrate|repackaged)", re.I)
_EMULATOR_RE = re.compile(r"(emulator|sdk_gphone|generic_x86|android sdk built|genymotion|bluestacks|nox|ldplayer|memu)", re.I)


def nid(t: str, v) -> str:
    return f"{t}:{v}"


def _iso(d: datetime | None) -> str | None:
    return d.isoformat() + "Z" if d else None


class Graph:
    """Đồ thị vô hướng trong bộ nhớ, chỉ sống trong một request."""

    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.edges: dict[tuple, dict] = {}
        self.adj: dict[str, dict[str, tuple]] = {}  # nút -> {nút kề: khóa cạnh nặng nhất}
        self.meta: dict = {}

    def node(self, t: str, v, label: str = "", **attrs) -> str:
        i = nid(t, v)
        n = self.nodes.get(i)
        if n is None:
            n = self.nodes[i] = {"id": i, "type": t, "value": str(v), "label": (label or str(v))[:80], "attrs": {}}
            self.adj[i] = {}
        for k, x in attrs.items():
            if x not in (None, "", [], {}):
                n["attrs"][k] = x
        return i

    def edge(self, a: str, b: str, et: str, ts: datetime | None = None, ev: int | list | None = None, n: int = 1) -> None:
        if a == b or a not in self.nodes or b not in self.nodes:
            return
        s, d = (a, b) if a < b else (b, a)
        k = (s, d, et)
        e = self.edges.get(k)
        if e is None:
            e = self.edges[k] = {"source": a, "target": b, "type": et, "count": 0, "first": None, "last": None, "ev": []}
        e["count"] += n
        if ts:
            e["first"] = ts if e["first"] is None or ts < e["first"] else e["first"]
            e["last"] = ts if e["last"] is None or ts > e["last"] else e["last"]
        for x in ([ev] if isinstance(ev, int) else (ev or [])):
            if len(e["ev"]) < EVIDENCE_PER_EDGE and x not in e["ev"]:
                e["ev"].append(x)
        for p, q in ((a, b), (b, a)):
            cur = self.adj[p].get(q)
            if cur is None or self.edges[cur]["count"] < e["count"]:
                self.adj[p][q] = k

    def degree(self, i: str) -> int:
        return len(self.adj.get(i, {}))

    def is_hub(self, i: str) -> bool:
        n = self.nodes.get(i)
        return bool(n) and n["type"] in PIVOT_TYPES and self.degree(i) > HUB_DEGREE


# ---------------------------------------------------------------- dựng đồ thị
def _device_label(d: str) -> tuple[str, dict]:
    flags = {}
    if _EMULATOR_RE.search(d):
        flags["emulator"] = True
    if _TAMPER_RE.search(d):
        flags["tampered"] = True
    return d[:80], flags


def build(db: Session, ws_id: str, *, upload_id: int | None = None, days: int = WINDOW_DAYS,
          extra_log_ids: list[int] | None = None, since: datetime | None = None) -> Graph:
    """Dựng đồ thị cho workspace. upload_id=None: dữ liệu trực tiếp của ví mẫu; có upload_id: dữ liệu của file log đã tải lên đó."""
    g = Graph()
    since = since or (utcnow() - timedelta(days=days))
    cols = (LogRow.id, LogRow.ts, LogRow.user, LogRow.ip, LogRow.device, LogRow.endpoint, LogRow.event_type, LogRow.result, LogRow.extra)
    q = select(*cols).where(LogRow.workspace_id == ws_id, LogRow.ts >= since)
    q = q.where(LogRow.upload_id == upload_id) if upload_id else q.where(LogRow.upload_id.is_(None))
    rows = list(db.execute(q.order_by(LogRow.ts.desc()).limit(LOG_LIMIT)))
    hit_limit = len(rows) >= LOG_LIMIT
    seen = {r[0] for r in rows}
    missing = [i for i in (extra_log_ids or []) if i not in seen][:2000]
    if missing:  # dòng log làm bằng chứng của sự cố luôn có mặt, kể cả khi nằm ngoài cửa sổ
        rows += list(db.execute(select(*cols).where(LogRow.workspace_id == ws_id, LogRow.id.in_(missing))))
    for rid, ts, user, ip, device, endpoint, et, result, extra in rows:
        ex = extra or {}
        a = g.node("account", user) if user else None
        i = g.node("ip", ip) if ip else None
        d = None
        if device:
            lbl, flags = _device_label(device)
            if ex.get("integrity") == "fail":
                flags["tampered"] = True
            d = g.node("device", lbl, **flags)
        if a and i:
            g.edge(a, i, "uses_ip", ts, rid)
        if a and d:
            g.edge(a, d, "uses_device", ts, rid)
        elif i and d:
            g.edge(i, d, "ip_device", ts, rid)
        sid = ex.get("sid")
        if sid:
            s = g.node("session", str(sid)[:40], label=str(sid)[:12])
            if a:
                g.edge(a, s, "has_session", ts, rid)
            if i:
                g.edge(s, i, "session_ip", ts, rid)
        to = ex.get("to") if et == "transfer" else ex.get("account_no") if et == "beneficiary_add" else None
        if to and a:
            r = g.node("recipient", str(to)[:40])
            g.edge(a, r, "transfers_to", ts, rid)
        m = ex.get("merchant")
        if m:
            mn = g.node("merchant", str(m)[:40])
            if i:
                g.edge(i, mn, "ipn_for", ts, rid)
            if ex.get("order"):
                t = g.node("transaction", str(ex["order"])[:40])
                g.edge(mn, t, "txn_of", ts, rid)
                if i:
                    g.edge(i, t, "ipn_order", ts, rid)
        mt = TXN_RE.search(endpoint or "")
        if mt and (a or i):
            g.edge(a or i, g.node("transaction", mt.group(1)), "views_txn", ts, rid)
        cve = ex.get("cve")
        if cve and i and CVE_RE.match(str(cve)):
            g.edge(i, g.node("cve", str(cve).upper()), "probes_cve", ts, rid)
    g.meta = {"window_days": days, "since": _iso(since), "log_rows": len(rows), "log_limit": LOG_LIMIT, "log_limit_hit": hit_limit}

    # phát hiện và sự cố
    fq = select(Finding).where(Finding.workspace_id == ws_id, Finding.kind == "anomaly")
    fq = fq.where(Finding.upload_id == upload_id) if upload_id else fq.where(Finding.upload_id.is_(None))
    for f in db.scalars(fq.order_by(Finding.id.desc()).limit(FINDING_LIMIT)):
        fn = g.node("finding", f.id, label=f"#{f.id} {f.title}"[:80], attack_type=f.attack_type, severity=f.severity,
                    rule_id=f.rule_id, status=f.status, incident_id=f.incident_id, first_seen=_iso(f.first_seen))
        ev = (f.evidence_ids or [])[:EVIDENCE_PER_EDGE]
        for key, t in ENTITY_KEY.items():
            for v in (f.entities or {}).get(key, [])[:30]:
                g.edge(fn, g.node(t, v), "involves", f.first_seen, ev, n=max(1, len(f.evidence_ids or [])))
        for c in (((f.data or {}).get("features") or {}).get("cves") or [])[:10]:
            if CVE_RE.match(str(c)):
                g.edge(fn, g.node("cve", str(c).upper()), "probes_cve", f.first_seen, ev)
    iq = select(Incident).where(Incident.workspace_id == ws_id)
    iq = iq.where(Incident.upload_id == upload_id) if upload_id else iq.where(Incident.upload_id.is_(None))
    incs = list(db.scalars(iq.order_by(Incident.id.desc()).limit(INCIDENT_LIMIT)))
    props: dict[int, list] = {}
    if incs:
        for p in db.scalars(select(ActionProposal).where(ActionProposal.workspace_id == ws_id,
                                                         ActionProposal.incident_id.in_([x.id for x in incs]))):
            props.setdefault(p.incident_id, []).append(p)
    for inc in incs:
        n = g.node("incident", inc.id, label=f"#{inc.id} {inc.title}"[:80], risk=inc.risk, status=inc.status,
                   attack_chain=inc.attack_chain, first_seen=_iso(inc.first_seen), last_seen=_iso(inc.last_seen))
        for key, t in ENTITY_KEY.items():
            for v in (inc.entities or {}).get(key, [])[:30]:
                g.edge(n, g.node(t, v), "involves", inc.first_seen)
        for c in (inc.related_vulns or [])[:5]:
            if CVE_RE.match(str(c)):
                g.edge(n, g.node("cve", str(c).upper()), "related_vuln", inc.first_seen)
        for p in props.get(inc.id, []):
            t = {"block_ip": "ip", "lock_account": "account", "revoke_sessions": "account", "notify_user": "account",
                 "notify_merchant": "merchant", "block_recipient": "recipient", "enable_virtual_patch": "cve"}.get(p.action)
            if t and nid(t, p.target) in g.nodes:
                lst = g.nodes[nid(t, p.target)]["attrs"].setdefault("proposals", [])
                if len(lst) < 6:
                    lst.append({"incident": inc.id, "action": p.action, "status": p.status})
    for f_id, inc_id in [(int(n["value"]), n["attrs"].get("incident_id")) for n in list(g.nodes.values()) if n["type"] == "finding"]:
        if inc_id and nid("incident", inc_id) in g.nodes:
            g.edge(nid("finding", f_id), nid("incident", inc_id), "part_of")

    # tài sản và lỗ hổng đang tồn tại
    eq = select(Finding).where(Finding.workspace_id == ws_id, Finding.kind == "exposure", Finding.status == "open")
    exps = list(db.scalars(eq.order_by(Finding.score.desc()).limit(EXPOSURE_LIMIT)))
    assets = {a.id: a for a in db.scalars(select(Asset).where(Asset.workspace_id == ws_id,
                                                               Asset.id.in_([e.asset_id for e in exps if e.asset_id] or [-1])))}
    for e in exps:
        a = assets.get(e.asset_id)
        if not a or not e.vuln_id:
            continue
        an = g.node("asset", a.id, label=a.name, internet_facing=a.internet_facing, payment_flow=a.payment_flow)
        cn = g.node("cve", e.vuln_id.upper(), kev=(e.data or {}).get("kev"), cvss=(e.data or {}).get("cvss"),
                    exploit_seen=(e.data or {}).get("exploit_seen"))
        g.edge(an, cn, "has_vuln", e.created_at, n=1)

    # trạng thái biện pháp đang áp dụng
    for ip in db.scalars(select(BlockedIp.ip).where(BlockedIp.workspace_id == ws_id)):
        if nid("ip", ip) in g.nodes:
            g.nodes[nid("ip", ip)]["attrs"]["blocked"] = True
    users = [n["value"] for n in g.nodes.values() if n["type"] == "account"]
    for i in range(0, len(users), 500):
        for u in db.scalars(select(WalletUser.username).where(WalletUser.workspace_id == ws_id, WalletUser.locked.is_(True),
                                                             WalletUser.username.in_(users[i:i + 500]))):
            g.nodes[nid("account", u)]["attrs"]["locked"] = True
    return g


# ---------------------------------------------------------------- duyệt đồ thị
def _edge_out(e: dict) -> dict:
    return {"id": f"{e['source']}|{e['target']}|{e['type']}", "source": e["source"], "target": e["target"], "type": e["type"],
            "label": EDGE_VI.get(e["type"], e["type"]), "count": e["count"], "first_seen": _iso(e["first"]),
            "last_seen": _iso(e["last"]), "evidence_ids": list(e["ev"])}


def _bfs(g: Graph, seeds: list[str], depth: int, max_nodes: int) -> tuple[dict[str, int], bool]:
    """Duyệt theo chiều rộng từ các nút gốc. Ưu tiên cạnh có nhiều bằng chứng; nút hub không được mở rộng tiếp."""
    dist: dict[str, int] = {}
    dq: deque = deque()
    for s in seeds:
        if s in g.nodes and s not in dist:
            dist[s] = 0
            dq.append(s)
    truncated = False
    while dq:
        cur = dq.popleft()
        dc = dist[cur]
        if dc >= depth or (dc > 0 and g.is_hub(cur)):
            continue
        nbrs = sorted(g.adj[cur].items(), key=lambda kv: (-g.edges[kv[1]]["count"], kv[0]))
        if dc > 0 and len(nbrs) > FANOUT:
            nbrs = nbrs[:FANOUT]
            truncated = True
        for nb, _ in nbrs:
            if nb in dist:
                continue
            if len(dist) >= max_nodes:
                return dist, True
            dist[nb] = dc + 1
            dq.append(nb)
    return dist, truncated


def _subgraph(g: Graph, dist: dict[str, int], center: str | None, truncated: bool, depth: int, max_nodes: int) -> dict:
    nodes = []
    for i, d in sorted(dist.items(), key=lambda kv: (kv[1], kv[0])):
        n = dict(g.nodes[i])
        n["attrs"] = dict(n["attrs"], degree=g.degree(i), **({"hub": True} if g.is_hub(i) else {}))
        n["depth"] = d
        nodes.append(n)
    edges = [_edge_out(e) for k, e in g.edges.items() if k[0] in dist and k[1] in dist]
    edges.sort(key=lambda e: (-e["count"], e["id"]))
    return {"center": center, "nodes": nodes, "edges": edges, "truncated": truncated,
            "limits": {"depth": depth, "max_nodes": max_nodes, "hub_degree": HUB_DEGREE, "fanout": FANOUT, **g.meta},
            "legend": {t: TYPE_VI[t] for t in NODE_TYPES}, "edge_types": EDGE_VI}


def _clamp(depth: int, max_nodes: int) -> tuple[int, int]:
    return max(1, min(3, int(depth))), max(1, min(MAX_NODES_CAP, int(max_nodes)))


def incident_graph(db: Session, ws_id: str, incident_id: int, depth: int = 2, max_nodes: int = 150) -> dict | None:
    """Đồ thị quanh một sự cố. None nếu sự cố không thuộc workspace."""
    inc = db.get(Incident, incident_id)
    if not inc or inc.workspace_id != ws_id:
        return None
    depth, max_nodes = _clamp(depth, max_nodes)
    ev = [i for f in db.scalars(select(Finding).where(Finding.workspace_id == ws_id, Finding.incident_id == inc.id))
          for i in (f.evidence_ids or [])[:200]]
    since = min(utcnow() - timedelta(days=WINDOW_DAYS), (inc.first_seen or utcnow()) - timedelta(days=1))
    g = build(db, ws_id, upload_id=inc.upload_id, extra_log_ids=ev, since=since)
    center = nid("incident", inc.id)
    dist, tr = _bfs(g, [center], depth, max_nodes)
    out = _subgraph(g, dist, center, tr, depth, max_nodes)
    out["incident"] = {"id": inc.id, "title": inc.title, "risk": inc.risk, "status": inc.status}
    return out


def neighbors(db: Session, ws_id: str, entity_type: str, value: str, depth: int = 1, max_nodes: int = 100) -> dict:
    """Hàng xóm của một đối tượng trong đồ thị bằng chứng (dùng làm công cụ cho tác tử).

    entity_type thuộc NODE_TYPES; depth 1..3; trả dict thuần gồm center, found, nodes, edges, truncated, limits.
    Chỉ đọc dữ liệu trực tiếp của ví mẫu trong workspace ws_id.
    """
    if entity_type not in NODE_TYPES:
        raise ValueError(f"Loại đối tượng không hợp lệ: {entity_type}")
    depth, max_nodes = _clamp(depth, max_nodes)
    value = str(value).strip()[:200]
    if entity_type == "cve":
        value = value.upper()
    g = build(db, ws_id)
    center = nid(entity_type, value)
    dist, tr = _bfs(g, [center], depth, max_nodes)
    out = _subgraph(g, dist, center, tr, depth, max_nodes)
    out["found"] = center in g.nodes
    return out


# ---------------------------------------------------------------- chuỗi nhiều bước giữa các sự cố
def _seeds(inc: Incident) -> set[str]:
    return {nid(t, v) for k, t in ENTITY_KEY.items() for v in (inc.entities or {}).get(k, [])}


def _path_text(g: Graph, path: list[str]) -> str:
    parts = []
    for i, n in enumerate(path):
        node = g.nodes[n]
        parts.append(f"{TYPE_VI[node['type']].lower()} {node['label']}")
        if i + 1 < len(path):
            k = g.adj[n][path[i + 1]]
            parts.append(f"—[{EDGE_VI.get(k[2], k[2])}]→")
    return " ".join(parts)


def chains(db: Session, ws_id: str, max_hops: int = 4, limit: int = 20, incident_id: int | None = None,
           max_incidents: int = 60) -> dict:
    """Tìm các cặp sự cố KHÔNG có chung đối tượng nào nhưng nối với nhau qua chuỗi đối tượng trung gian trong log
    (ví dụ IP A → tài khoản X → thiết bị D → tài khoản Y của sự cố khác). Gộp sự cố theo từng cảnh báo bỏ sót các liên hệ này
    vì chỉ so khớp IP / tài khoản / merchant / tài khoản nhận trùng nhau trong 10 phút.

    Không đi qua nút hub (bậc > HUB_DEGREE), không đi qua phát hiện, sự cố, CVE, tài sản. Chỉ dữ liệu trực tiếp của ví mẫu.
    """
    max_hops = max(2, min(6, int(max_hops)))
    limit = max(1, min(50, int(limit)))
    g = build(db, ws_id)
    incs = list(db.scalars(select(Incident).where(Incident.workspace_id == ws_id, Incident.upload_id.is_(None))
                          .order_by(Incident.id.desc()).limit(max_incidents)))
    seeds = {i.id: {s for s in _seeds(i) if s in g.nodes} for i in incs}
    owner: dict[str, set[int]] = {}
    for iid, ss in seeds.items():
        for s in ss:
            owner.setdefault(s, set()).add(iid)
    by_id = {i.id: i for i in incs}
    found: dict[tuple[int, int], list[str]] = {}
    src_ids = [incident_id] if incident_id else list(seeds)
    for a in src_ids:
        if a not in seeds or not seeds[a]:
            continue
        direct = {b for s in seeds[a] for b in owner.get(s, ())}
        parent: dict[str, str | None] = {s: None for s in sorted(seeds[a])}
        frontier = list(parent)
        for _hop in range(max_hops):
            nxt = []
            for cur in frontier:
                if g.is_hub(cur) and parent[cur] is not None:
                    continue
                for nb in sorted(g.adj[cur]):
                    if nb in parent or g.nodes[nb]["type"] not in PIVOT_TYPES or g.is_hub(nb):
                        continue
                    parent[nb] = cur
                    nxt.append(nb)
                    for b in owner.get(nb, ()):
                        if b == a or b in direct:
                            continue
                        key = (min(a, b), max(a, b))
                        if key in found:
                            continue
                        path, x = [], nb
                        while x is not None:
                            path.append(x)
                            x = parent[x]
                        path.reverse()
                        found[key] = path if a == key[0] else list(reversed(path))
                if len(parent) > 5000:
                    break
            frontier = nxt
            if not frontier:
                break
    out = []
    for (a, b), path in sorted(found.items(), key=lambda kv: (len(kv[1]), -kv[0][1])):
        ia, ib = by_id[a], by_id[b]
        edges = [_edge_out(g.edges[g.adj[path[k]][path[k + 1]]]) for k in range(len(path) - 1)]
        via = [g.nodes[n] for n in path[1:-1]]
        weak = all(v["type"] in WEAK_PIVOTS for v in via)
        out.append({
            "incidents": [{"id": x.id, "title": x.title, "risk": x.risk, "first_seen": _iso(x.first_seen)} for x in (ia, ib)],
            "path": [{"id": n, "type": g.nodes[n]["type"], "value": g.nodes[n]["value"], "label": g.nodes[n]["label"]} for n in path],
            "edges": edges, "hops": len(path) - 1,
            "via_types": sorted({v["type"] for v in via}),
            "strength": "yếu" if weak else "trung bình" if len(path) - 1 >= 4 else "mạnh",
            "explanation_vi": (f"Sự cố #{ia.id} và #{ib.id} không có chung IP, tài khoản, merchant hay tài khoản nhận, "
                               f"nhưng nối với nhau qua {len(path) - 1} bước trong log: {_path_text(g, path)}."
                               + (" Chỉ nối qua thiết bị / user agent hoặc mã giao dịch trùng nhau (nhiều người có thể trùng) nên là bằng chứng yếu, cần xem thêm."
                                  if weak else "")),
            "evidence_ids": sorted({i for e in edges for i in e["evidence_ids"]})[:30],
        })
        if len(out) >= limit:
            break
    return {"chains": out, "incidents_scanned": len(incs), "max_hops": max_hops,
            "limits": {"hub_degree": HUB_DEGREE, "max_incidents": max_incidents, **g.meta},
            "note": "Chỉ liệt kê cặp sự cố không có đối tượng chung trực tiếp; cặp có chung đối tượng đã hiện ở mục sự cố liên quan."}
