"""R-IOC: sự kiện log chạm IOC còn hiệu lực (IP, dải IP, tên miền, URL, hash, User-Agent). Tất định, không dùng LLM.

Nguồn IOC: kho IOC chung (feed công khai) + IOC riêng của workspace (xem app/intel/ioc.py).

Kỹ thuật MITRE ATT&CK: chỉ gán T1071 (Application Layer Protocol) khi IOC mang nhãn "c2" VÀ trường khớp là
chiều đi ra (máy trong hệ thống kết nối tới IP/tên miền/chứng chỉ của máy chủ C2). Các trường hợp khác để trống:
- IP nguồn của request chạm IOC C2: biết IP xấu, nhưng không biết request đó thuộc kỹ thuật nào (dò, khai thác, đăng nhập...);
  các rule khác (R-BRUTE, R-EXPLOIT...) sẽ gán kỹ thuật theo hành vi.
- Hash file, User-Agent, IOC analyst tự thêm: không đủ thông tin để chọn kỹ thuật một cách trung thực.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from urllib.parse import parse_qsl, urlsplit

from ..models import utcnow
from .detect import Signal

RULE_ID = "R-IOC"
# Dùng khi đăng ký vào detect.RULE_DEFAULTS: (attack_type, technique, severity). Technique để trống vì phụ thuộc
# từng IOC; kỹ thuật cụ thể (nếu có) nằm ở features["mitre_technique"].
RULE_DEFAULT = ("ioc_match", "", "high")
GAP = timedelta(minutes=30)

IP_FIELDS = ("src_ip", "client_ip", "remote_ip", "remote_addr", "x_forwarded_for", "xff")
OUT_IP_FIELDS = ("dst_ip", "dest_ip", "server_ip")
DOMAIN_FIELDS = ("host", "domain", "origin", "x_forwarded_host")
OUT_DOMAIN_FIELDS = ("dst_host", "dns_query", "query_name", "sni", "server_name")
URL_FIELDS = ("url", "referer", "referrer", "request_url", "redirect", "callback")
HASH_FIELDS = ("sha256", "sha1", "md5", "file_hash", "hash", "file_sha256", "file_md5")
OUT_HASH_FIELDS = ("tls_sha1", "cert_sha1", "tls_cert_sha1", "ssl_sha1")
UA_FIELDS = ("ua", "user_agent", "useragent", "http_user_agent")
OUTBOUND = set(OUT_IP_FIELDS) | set(OUT_DOMAIN_FIELDS) | set(OUT_HASH_FIELDS)


def _split_ips(v: str) -> list[str]:
    return [x.strip() for x in str(v).replace(";", ",").split(",") if x.strip()]


def observables(e: dict) -> list[tuple[str, str, str]]:
    """Các giá trị quan sát được trong một sự kiện: (kiểu, giá trị, trường)."""
    out: list[tuple[str, str, str]] = []
    ex = e.get("extra") or {}
    if e.get("ip"):
        out.append(("ip", str(e["ip"]), "ip"))
    for f in IP_FIELDS + OUT_IP_FIELDS:
        if ex.get(f):
            out += [("ip", x, f) for x in _split_ips(ex[f])]
    for f in DOMAIN_FIELDS + OUT_DOMAIN_FIELDS:
        v = ex.get(f)
        if v and isinstance(v, str):
            host = urlsplit(v).hostname if "://" in v else v.split(":")[0]
            if host:
                out.append(("domain", host, f))
    for f in URL_FIELDS:
        v = ex.get(f)
        if v and isinstance(v, str) and "://" in v:
            out.append(("url", v, f))
    # header gộp (referer, x-forwarded-host) do middleware ví mẫu ghi
    for tok in str(ex.get("hdr") or "").split():
        if "://" in tok:
            out.append(("url", tok, "hdr"))
        elif "." in tok:
            out.append(("domain", tok.split(":")[0], "hdr"))
    # tham số query chứa URL (SSRF, open redirect)
    q = ex.get("query")
    if q and isinstance(q, str) and "://" in q:
        for _, v in parse_qsl(q, keep_blank_values=False):
            if "://" in v:
                out.append(("url", v, "query"))
    for f in HASH_FIELDS + OUT_HASH_FIELDS:
        v = ex.get(f)
        if v and isinstance(v, str):
            out.append(("hash", v, f))
    seen_ua = set()
    for f in UA_FIELDS:
        v = ex.get(f)
        if v and isinstance(v, str) and v not in seen_ua:
            seen_ua.add(v)
            out.append(("user_agent", v, f))
    if e.get("device") and e["device"] not in seen_ua:
        out.append(("user_agent", str(e["device"]), "device"))
    return out


def technique_for(rec: dict, field: str) -> str:
    return "T1071" if "c2" in (rec.get("tags") or []) and field in OUTBOUND else ""


def match_events(events: list[dict], idx: dict) -> list[Signal]:
    from ..intel.ioc import match_value

    now = utcnow()
    memo: dict[tuple[str, str], list[dict]] = {}
    hits: dict[tuple[str, str], list[tuple[dict, list[dict]]]] = defaultdict(list)
    for e in events:
        found: list[dict] = []
        for typ, val, field in observables(e):
            mk = (typ, val)
            if mk not in memo:  # cùng IP/UA lặp lại rất nhiều trong một lô log
                memo[mk] = match_value(idx, typ, val, now)
            for rec in memo[mk]:
                found.append({"ioc_id": rec["id"], "type": rec["type"], "value": rec["value"], "observed": str(val)[:300],
                              "field": field, "source": rec["source"], "scope": rec["scope"], "confidence": rec["confidence"],
                              "tags": rec["tags"], "technique": technique_for(rec, field)})
        if not found:
            continue
        if e.get("ip"):
            key = ("ip", str(e["ip"]))
        elif e.get("user"):
            key = ("user", str(e["user"]))
        else:
            key = ("ioc", found[0]["value"])
        hits[key].append((e, found))

    out: list[Signal] = []
    for (etype, ent), lst in hits.items():
        lst.sort(key=lambda x: (x[0]["ts"], x[0]["id"]))
        clusters: list[list[tuple[dict, list[dict]]]] = []
        for item in lst:
            if clusters and item[0]["ts"] - clusters[-1][-1][0]["ts"] <= GAP:
                clusters[-1].append(item)
            else:
                clusters.append([item])
        for cl in clusters:
            evs = [x[0] for x in cl]
            uniq: dict[tuple[int, str], dict] = {}
            for _, found in cl:
                for m in found:
                    uniq.setdefault((m["ioc_id"], m["field"]), m)
            matches = sorted(uniq.values(), key=lambda m: (-m["confidence"], m["type"], m["value"]))
            techs = sorted({m["technique"] for m in matches if m["technique"]})
            types = sorted({m["type"] for m in matches})
            ips = sorted({x["ip"] for x in evs if x.get("ip")})
            users = sorted({x["user"] for x in evs if x.get("user")})
            first = matches[0]
            out.append(Signal(
                rule=RULE_ID, entity_type=etype, entity=ent, first_ts=evs[0]["ts"], last_ts=evs[-1]["ts"],
                evidence_ids=[x["id"] for x in evs][:200],
                features={
                    "ioc_matches": matches[:20], "match_count": len(evs), "ioc_count": len({m["ioc_id"] for m in matches}),
                    "ioc_types": types, "max_confidence": max(m["confidence"] for m in matches),
                    "scopes": sorted({m["scope"] for m in matches}), "sources": sorted({m["source"] for m in matches}),
                    "mitre_technique": techs[0] if techs else "",
                    "technique_note": ("Kết nối ra tới hạ tầng C2 đã biết" if techs else
                                       "Không gán kỹ thuật: IOC cho biết đối tượng xấu, không cho biết hành vi"),
                },
                entities={"ips": ips[:20], "users": users[:20], "merchants": [],
                          "iocs": sorted({m["value"] for m in matches})[:20]},
                hint=f"Sự kiện chạm IOC {first['type']} {first['value']} (nguồn {first['source']})",
            ))
    return out


def _resolve_ws(events: list[dict], th: dict | None, ws_id: str | None) -> str | None:
    if ws_id:
        return ws_id
    if th and th.get("_ws_id"):
        return str(th["_ws_id"])
    ids = [e["id"] for e in events if isinstance(e.get("id"), int)]
    if not ids:
        return None
    from ..db import session_scope
    from ..models import LogRow

    with session_scope() as db:
        r = db.get(LogRow, ids[0])
        return r.workspace_id if r else None


def rule_ioc(events: list[dict], th: dict | None = None, ws_id: str | None = None) -> list[Signal]:
    """Rule R-IOC. Workspace lấy theo: tham số ws_id > th["_ws_id"] > workspace của dòng log đầu tiên trong DB."""
    if not events:
        return []
    from ..db import session_scope
    from ..intel.ioc import build_index

    from sqlalchemy import inspect

    ws = _resolve_ws(events, th, ws_id)
    with session_scope() as db:
        # chạy ngoài ứng dụng (script đo, CSDL chưa khởi tạo) thì chưa có bảng IOC: không có gì để khớp, bỏ qua im lặng
        if not inspect(db.get_bind()).has_table("ioc_indicators"):
            return []
        idx = build_index(db, ws)
    return match_events(events, idx)
