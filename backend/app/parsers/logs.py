"""Đọc file log tải lên (US-5.3): JSON lines, Nginx/Apache access log, CSV có tiêu đề.

Định dạng lạ: Log Anomaly Agent đề xuất ánh xạ trường (FieldMapping), người dùng xác nhận rồi mới phân tích.
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone

from ..llm.client import llm
from ..schemas import FieldMapping
from ..target.middleware import classify

MAX_BYTES = 5_000_000
MAX_LINES = 20_000

NGINX_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<endpoint>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?(?: (?P<rt>[\d.]+))?'
)
SYN = {
    "ts": ["ts", "timestamp", "time", "@timestamp", "datetime", "date", "event_time", "thoi_gian"],
    "ip": ["ip", "client_ip", "remote_addr", "src_ip", "source_ip", "clientip", "remote_ip", "ip_address"],
    "user": ["user", "username", "user_id", "userid", "account", "login", "remote_user", "nguoi_dung"],
    "endpoint": ["endpoint", "path", "url", "uri", "request_uri", "route", "request"],
    "method": ["method", "http_method", "verb"],
    "status": ["status", "status_code", "http_status", "code", "response_code"],
    "result": ["result", "outcome", "ket_qua", "action_result"],
    "device": ["device", "user_agent", "ua", "agent", "http_user_agent"],
    "event_type": ["event_type", "event", "action", "type"],
}
STD_FIELDS = list(SYN.keys())


class LogParseError(ValueError):
    pass


def parse_ts(v) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)) or (isinstance(v, str) and re.fullmatch(r"\d{10}(\.\d+)?|\d{13}", v.strip())):
        x = float(v)
        if x > 1e12:
            x /= 1000
        return datetime.fromtimestamp(x, tz=timezone.utc).replace(tzinfo=None)
    s = str(v).strip()
    if re.fullmatch(r"[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}", s):  # syslog BSD không có năm: lấy năm hiện tại, lùi 1 năm nếu rơi vào tương lai
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        try:
            d = datetime.strptime(f"{now.year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
        return d.replace(year=d.year - 1) if (d - now).days >= 1 else d
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d %H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
                "%d/%m/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%b %d %Y %H:%M:%S",
                "%Y-%m-%d %H:%M:%S,%f", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            d = datetime.strptime(s.replace("Z", "+0000") if "%z" in fmt else s, fmt)
            if d.tzinfo:
                d = d.astimezone(timezone.utc).replace(tzinfo=None)
            return d
        except Exception:
            continue
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except Exception:
        return None


def _norm(rec: dict) -> dict | None:
    ts = parse_ts(rec.get("ts"))
    if ts is None:
        return None
    endpoint = str(rec.get("endpoint") or "")
    method = str(rec.get("method") or "").upper()
    if endpoint and " " in endpoint and not method:  # "POST /login HTTP/1.1"
        parts = endpoint.split()
        if parts[0].isalpha():
            method, endpoint = parts[0].upper(), parts[1] if len(parts) > 1 else ""
    try:
        status = int(str(rec.get("status") or 0)[:3])
    except ValueError:
        status = 0
    result = str(rec.get("result") or "").lower()
    if result in ("ok", "success", "succeeded", "true", "allow", "accepted", "thanh_cong"):
        result = "success"
    elif result in ("fail", "failed", "failure", "denied", "false", "deny", "rejected", "invalid", "error", "that_bai"):
        result = "fail"
    else:
        result = "fail" if status >= 400 else ("success" if status else "")
    et = str(rec.get("event_type") or "")
    if et not in ("login", "logout", "balance", "transfer", "beneficiary_add", "ipn", "order_view", "admin", "other"):
        et = classify(endpoint, method) if endpoint else ("login" if "login" in et.lower() else "other")
    user = str(rec.get("user") or "")
    if user == "-":
        user = ""
    extra = rec.get("extra") if isinstance(rec.get("extra"), dict) else {}
    return {"ts": ts, "ip": str(rec.get("ip") or "")[:64], "user": user[:120], "endpoint": endpoint[:300], "method": method[:10],
            "status": status, "result": result, "device": str(rec.get("device") or "")[:200], "event_type": et, "extra": extra}


def _pick(keys: list[str]) -> dict[str, str]:
    low = {k.lower().strip(): k for k in keys}
    out = {}
    for std, cands in SYN.items():
        for c in cands:
            if c in low:
                out[std] = low[c]
                break
    return out


def detect_format(lines: list[str]) -> tuple[str, dict]:
    sample = [l for l in lines[:20] if l.strip()]
    if not sample:
        raise LogParseError("File log rỗng.")
    if all(l.lstrip().startswith("{") for l in sample[:5]):
        try:
            keys = list(json.loads(sample[0]).keys())
            m = _pick(keys)
            if "ts" in m and ("ip" in m or "user" in m):
                return "jsonl", {"fields": m}
            return "unknown-json", {"keys": keys}
        except Exception:
            pass
    if sum(1 for l in sample[:10] if NGINX_RE.match(l)) >= max(1, len(sample[:10]) // 2):
        return "nginx", {}
    first = sample[0]
    for d in (",", ";", "\t", "|"):
        if first.count(d) >= 2:
            header = [h.strip().strip('"') for h in next(csv.reader([first], delimiter=d))]
            m = _pick(header)
            if "ts" in m and ("ip" in m or "user" in m):
                return "csv", {"delimiter": d, "fields": m}
    return "unknown", {}


def parse_known(fmt: str, info: dict, lines: list[str]) -> list[dict]:
    out = []
    if fmt == "jsonl":
        m = info["fields"]
        for l in lines:
            l = l.strip()
            if not l:
                continue
            try:
                o = json.loads(l)
            except Exception:
                continue
            rec = {std: o.get(src) for std, src in m.items()}
            rec["extra"] = o.get("extra") if isinstance(o.get("extra"), dict) else {}
            n = _norm(rec)
            if n:
                out.append(n)
    elif fmt == "nginx":
        for l in lines:
            mm = NGINX_RE.match(l)
            if not mm:
                continue
            g = mm.groupdict()
            n = _norm({"ts": g["ts"], "ip": g["ip"], "user": g["user"], "method": g["method"], "endpoint": g["endpoint"],
                       "status": g["status"], "device": g.get("ua") or ""})
            if n:
                out.append(n)
    elif fmt == "csv":
        d = info["delimiter"]
        m = info["fields"]
        rd = csv.DictReader(io.StringIO("\n".join(lines)), delimiter=d)
        for row in rd:
            row = {(k or "").strip(): v for k, v in row.items()}
            n = _norm({std: row.get(src) for std, src in m.items()})
            if n:
                out.append(n)
    return out


FM_SYSTEM = """Bạn là Log Anomaly Agent. Người dùng tải lên file log định dạng lạ. Từ các dòng mẫu, hãy nhận diện cách tách trường.
Trả về: delimiter (ký tự phân tách nếu log dạng cột, ví dụ "|", ",", " ") HOẶC regex (Python, dùng named group trùng tên trường chuẩn),
fields: ánh xạ tên trường chuẩn -> chỉ số cột (bắt đầu từ 0) hoặc tên khóa JSON. Trường chuẩn: ts, ip, user, endpoint, method, status, result, device, event_type.
Bắt buộc có ts và ít nhất một trong ip/user. note_vi: giải thích ngắn tiếng Việt cách bạn hiểu định dạng."""


def propose_mapping(lines: list[str], fmt: str, info: dict) -> FieldMapping:
    sample = [l[:500] for l in lines[:12] if l.strip()]
    payload = {"sample_lines": sample, "format_hint": fmt, "json_keys": info.get("keys", [])}
    res = llm.complete_json("field_mapping", FM_SYSTEM, "Nhận diện trường.\n\nDỮ LIỆU:" + json.dumps(payload, ensure_ascii=False), FieldMapping,
                            max_tokens=600, max_wait=30)
    if res is None:  # mô hình tắt / mạch ngắt / trả rỗng: đoán trường bằng quy tắc, người dùng vẫn phải xác nhận trước khi phân tích
        return heuristic_mapping(lines, fmt, info)
    return res


# ------------------------------------------------------------------ ánh xạ trường theo quy tắc (dự phòng khi mô hình không sẵn sàng)
HEURISTIC_MARK = "Ánh xạ theo quy tắc (heuristic), chưa qua mô hình"
_NAME_HINTS = {  # tên cột đã chuẩn hóa (chữ thường, bỏ ký tự ngoài chữ/số) -> trường chuẩn
    "ts": ["ts", "time", "timestamp", "datetime", "date", "eventtime", "logtime", "created", "createdat", "when", "thoigian"],
    "ip": ["ip", "src", "srcip", "srcaddr", "source", "sourceip", "client", "clientip", "clientaddr", "remote", "remoteaddr",
           "remoteip", "addr", "ipaddress", "ipaddr", "xforwardedfor", "xff"],
    "user": ["user", "uid", "userid", "username", "usr", "account", "accountid", "acct", "login", "principal", "customer",
             "customerid", "msisdn", "phone", "actor", "nguoidung", "remoteuser"],
    "endpoint": ["endpoint", "path", "url", "uri", "requesturi", "route", "request", "resource", "api"],
    "method": ["method", "verb", "httpmethod", "requestmethod"],
    "status": ["status", "code", "statuscode", "httpstatus", "responsecode", "rc", "httpcode"],
    "device": ["ua", "useragent", "httpuseragent", "agent", "device", "deviceid", "browser"],
    "result": ["result", "outcome", "ketqua", "actionresult"],
    "event_type": ["event", "eventtype", "action", "type", "activity", "operation", "op", "eventname"],
}
_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
_RESULT_WORDS = {"ok", "success", "succeeded", "fail", "failed", "failure", "denied", "deny", "allow", "accepted", "rejected", "error",
                 "true", "false", "invalid", "thanh_cong", "that_bai"}
_IPV4 = re.compile(r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])")
_KV_RE = re.compile(r"(?:^|[\s,;{])([A-Za-z_@][\w.@-]*)\s*=\s*(\"[^\"]*\"|[^\s,;}]+)")
_SYSLOG_HEAD = (r"^(?:<\d{1,3}>\d?\s*)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
                r"\s+\S+\s+(?P<event_type>[\w./-]+?)(?:\[\d+\])?:\s")
_TS_JOINED = re.compile(r"\d{4}[-/]\d{2}[-/]\d{2}|\d{2}/\d{2}/\d{4}")  # cột ngày đi liền cột giờ khi tách theo khoảng trắng
_MIN_PARSE_RATIO = 0.5


def _norm_name(k: str) -> str:
    return re.sub(r"[^a-z0-9]", "", k.lower())


def _by_name(keys: list[str]) -> dict[str, str]:
    """Ghép tên cột với trường chuẩn: khớp đúng trước, sau đó khớp theo từng mảnh tên (client_address -> ip)."""
    out: dict[str, str] = {}
    taken: set[str] = set()
    for exact in (True, False):
        for std, hints in _NAME_HINTS.items():
            if std in out:
                continue
            for k in keys:
                if k in taken:
                    continue
                n = _norm_name(k)
                parts = [p for p in re.split(r"[^a-z0-9]+", k.lower()) if p]
                if (n in hints) if exact else (any(p in hints for p in parts) or any(n.startswith(h) and len(h) >= 4 for h in hints)):
                    out[std] = k
                    taken.add(k)
                    break
    return out


def _value_kind(vals: list[str]) -> str | None:
    vals = [str(v).strip().strip('"') for v in vals if v is not None and str(v).strip() not in ("", "-")]
    if not vals:
        return None

    def share(pred) -> float:
        return sum(1 for v in vals if pred(v)) / len(vals)

    def is_ip(v: str) -> bool:
        if _IPV4.fullmatch(v):
            return True
        try:
            import ipaddress

            return ":" in v and bool(ipaddress.ip_address(v))
        except ValueError:
            return False

    if share(lambda v: re.fullmatch(r"\d{1,3}", v) is None and parse_ts(v) is not None) >= 0.8:
        return "ts"
    if share(is_ip) >= 0.8:
        return "ip"
    if share(lambda v: re.fullmatch(r"[1-5]\d\d", v) is not None) >= 0.8:
        return "status"
    if share(lambda v: v.upper() in _HTTP_METHODS) >= 0.8:
        return "method"
    if share(lambda v: v.startswith("/") or re.match(r"https?://", v) is not None or re.match(r"[A-Z]+ /", v) is not None) >= 0.8:
        return "endpoint"
    if share(lambda v: v.lower() in _RESULT_WORDS) >= 0.8:
        return "result"
    if share(lambda v: re.match(r"[\w.-]+/\d[\w.]*", v) is not None) >= 0.8:
        return "device"
    if share(lambda v: re.fullmatch(r"[A-Za-z][\w.@+-]{1,}", v) is not None) >= 0.8:
        return "user"
    return None


def _assign(columns: dict, named: dict[str, object]) -> tuple[dict[str, object], int]:
    """columns: khóa cột -> danh sách giá trị mẫu; named: ánh xạ đã có theo tên. Bổ sung các trường còn thiếu theo dạng giá trị."""
    fields = dict(named)
    used = set(fields.values())
    for key, vals in columns.items():
        if key in used:
            continue
        kind = _value_kind(vals)
        if kind and kind not in fields:
            fields[kind] = key
            used.add(key)
    return fields, len(named)


def _check(lines: list[str], mp: FieldMapping, n_named: int, how: str) -> FieldMapping:
    f = mp.fields
    has_rx = set(re.compile(mp.regex).groupindex) if mp.regex else set()
    have = set(f) | (has_rx & set(STD_FIELDS))
    missing = []
    if "ts" not in have:
        missing.append("thời gian")
    if not ({"ip", "user"} & have):
        missing.append("IP hoặc người dùng")
    if not ({"endpoint", "event_type"} & have):
        missing.append("đường dẫn hoặc loại sự kiện")
    if missing:
        raise LogParseError("Không nhận diện được định dạng log (mô hình không sẵn sàng, đoán theo quy tắc thiếu trường: "
                            + ", ".join(missing) + "). Hãy dùng JSON lines, CSV có tiêu đề hoặc access log Nginx/Apache.")
    sample = [x for x in lines[:200] if x.strip()]
    ok = len(apply_mapping(sample, mp))
    ratio = ok / len(sample) if sample else 0.0
    if ratio < _MIN_PARSE_RATIO:
        raise LogParseError(f"Không nhận diện được định dạng log: cách đọc đoán theo quy tắc chỉ đọc được {ok}/{len(sample)} dòng mẫu. "
                            "Hãy dùng JSON lines, CSV có tiêu đề hoặc access log Nginx/Apache.")
    total = max(1, len(have & set(STD_FIELDS)))
    conf = round(ratio * (0.6 + 0.4 * min(1.0, n_named / total)), 2)
    mp.note_vi = (f"{HEURISTIC_MARK}: {how}. Đọc được {ok}/{len(sample)} dòng mẫu; độ tin cậy {conf:.2f}. "
                  "Kiểm tra từng cột trước khi xác nhận.")
    return mp


def _kv_lookahead(std: str, key: str) -> str:
    val = r'(?<=")[^"]*|[^\s",;}]+'
    if std == "ts":
        val = r'(?<=")[^"]*|\d{4}-\d\d-\d\d[ T][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?|[^\s",;}]+'
    return rf'(?=(?:.*?(?:^|[\s,;{{]){re.escape(key)}\s*=\s*"?(?P<{std}>{val}))?)'


def heuristic_mapping(lines: list[str], fmt: str = "unknown", info: dict | None = None) -> FieldMapping:
    """Đoán cách đọc log lạ không cần mô hình: JSON khóa lạ, key=value, syslog, cột phân tách bằng ký tự hoặc khoảng trắng.

    Ghép trường theo tên (ip/src/client, user/uid/account, ts/time/@timestamp, ...) rồi theo dạng giá trị (IPv4/IPv6, thời gian,
    mã HTTP 100-599, phương thức HTTP, đường dẫn). Thiếu trường tối thiểu hoặc đọc được dưới một nửa số dòng mẫu -> LogParseError.
    """
    sample = [x.rstrip("\r\n") for x in lines[:50] if x.strip()]
    if not sample:
        raise LogParseError("File log rỗng.")
    # 1) JSON lines với tên khóa lạ
    if all(x.lstrip().startswith("{") for x in sample[:5]):
        objs = []
        for x in sample:
            try:
                o = json.loads(x)
            except Exception:
                continue
            if isinstance(o, dict):
                objs.append(o)
        if objs:
            keys = list(dict.fromkeys(k for o in objs for k in o if not isinstance(o[k], (dict, list))))
            named = _by_name(keys)
            fields, n = _assign({k: [o.get(k) for o in objs] for k in keys}, named)
            return _check(lines, FieldMapping(fields=fields), n, "JSON, ghép khóa theo tên và dạng giá trị")
    # 2) syslog (BSD/RFC 5424): thời gian, máy, tiến trình[pid]: thông điệp
    sys_hits = sum(1 for x in sample[:20] if re.match(_SYSLOG_HEAD, x))
    kv_lines = [dict((k, v.strip('"')) for k, v in _KV_RE.findall(x)) for x in sample]
    kv_share = sum(1 for d in kv_lines if len(d) >= 3) / len(sample)
    if sys_hits >= max(1, len(sample[:20]) * 0.6):
        rx = _SYSLOG_HEAD
        named: dict = {}
        if kv_share >= 0.6:  # thông điệp dạng key=value
            keys = list(dict.fromkeys(k for d in kv_lines for k in d))
            named = {s: k for s, k in _by_name(keys).items() if s not in ("ts", "event_type")}
            rx += "".join(_kv_lookahead(s, k) for s, k in named.items())
        if "ip" not in named:
            rx += r"(?=(?:.*?(?<![\d.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?![\d.]))?)"
        if "user" not in named:
            rx += r"(?=(?:.*?\b(?:user[= ]|for (?:invalid user )?)(?P<user>[\w.@-]+))?)"
        if "result" not in named:
            rx += r"(?=(?:.*?\b(?P<result>failed|failure|accepted|denied|invalid|success|succeeded)\b)?)"
        return _check(lines, FieldMapping(regex=rx), len(named) + 2, "syslog, lấy IP/người dùng/kết quả từ thông điệp")
    # 3) key=value (logfmt)
    if kv_share >= 0.6:
        keys = list(dict.fromkeys(k for d in kv_lines for k in d))
        named = _by_name(keys)
        fields, n = _assign({k: [d.get(k) for d in kv_lines] for k in keys}, named)
        rx = "^" + "".join(_kv_lookahead(s, k) for s, k in fields.items())
        return _check(lines, FieldMapping(regex=rx), n, "key=value, ghép khóa theo tên và dạng giá trị")
    # 4) cột phân tách bằng ký tự: số cột phải ổn định trên các dòng mẫu
    for d in ("|", ";", "\t", ","):
        counts = [x.count(d) for x in sample[:20]]
        if counts[0] >= 2 and sum(1 for c in counts if c == counts[0]) >= len(counts) * 0.8:
            rows = [[p.strip().strip('"') for p in x.split(d)] for x in sample]
            header = rows[0]
            has_header = all(_value_kind([h]) in (None, "user", "result") and not re.search(r"\d", h) for h in header) and \
                any(_norm_name(h) in hs for h in header for hs in _NAME_HINTS.values())
            body = rows[1:] if has_header else rows
            named_cols = _by_name(header) if has_header else {}
            named = {s: header.index(k) for s, k in named_cols.items()}
            cols = {i: [r[i] for r in body if i < len(r)] for i in range(len(header))}
            fields, n = _assign(cols, named)
            label = {"|": "dấu |", ";": "dấu ;", "\t": "tab", ",": "dấu phẩy"}[d]
            return _check(lines, FieldMapping(delimiter=d, fields=fields), n, f"cột phân tách bằng {label}"
                          + (", có dòng tiêu đề" if has_header else ", đoán theo dạng giá trị"))
    # 5) cột phân tách bằng khoảng trắng: dựng regex để ngày và giờ đi liền nhau vẫn là một trường
    toks = sample[0].split()
    if len(toks) >= 3 and sum(1 for x in sample[:20] if len(x.split()) >= len(toks)) >= len(sample[:20]) * 0.8:
        parts, i = [], 0
        while i < len(toks):
            if _TS_JOINED.fullmatch(toks[i]) and i + 1 < len(toks) and re.match(r"\d{2}:\d{2}", toks[i + 1]):
                parts.append((r"\S+\s+\S+", [" ".join(t.split()[i:i + 2]) for t in sample if len(t.split()) > i + 1]))
                i += 2
            else:
                parts.append((r"\S+", [t.split()[i] for t in sample if len(t.split()) > i]))
                i += 1
        fields, _ = _assign({j: v for j, (_, v) in enumerate(parts)}, {})
        names = {col: std for std, col in fields.items()}
        rx = "^" + r"\s+".join(f"(?P<{names[j]}>{p})" if j in names else f"(?:{p})" for j, (p, _) in enumerate(parts))
        return _check(lines, FieldMapping(regex=rx), 0, "cột phân tách bằng khoảng trắng, đoán theo dạng giá trị")
    raise LogParseError("Không nhận diện được định dạng log và mô hình đang không sẵn sàng. "
                        "Hãy dùng JSON lines, CSV có tiêu đề hoặc access log Nginx/Apache.")


def apply_mapping(lines: list[str], mp: FieldMapping) -> list[dict]:
    out = []
    rx = re.compile(mp.regex) if mp.regex else None
    for l in lines:
        if not l.strip():
            continue
        rec: dict = {}
        if l.lstrip().startswith("{"):
            try:
                o = json.loads(l)
                rec = {std: o.get(src) if isinstance(src, str) else None for std, src in mp.fields.items()}
            except Exception:
                continue
        elif rx:
            m = rx.search(l)
            if not m:
                continue
            gd = m.groupdict()
            rec = {k: gd.get(k) for k in STD_FIELDS if k in gd}
            for std, src in mp.fields.items():
                if isinstance(src, int) and src <= len(m.groups()):
                    rec[std] = m.group(src)
        else:
            d = mp.delimiter or " "
            parts = [p.strip() for p in (l.split() if d == " " else l.split(d))]
            for std, src in mp.fields.items():
                try:
                    idx = int(src)
                except (TypeError, ValueError):
                    continue
                if 0 <= idx < len(parts):
                    rec[std] = parts[idx]
        n = _norm(rec)
        if n:
            out.append(n)
    return out


def read_lines(content: str) -> list[str]:
    if len(content.encode("utf-8", "ignore")) > MAX_BYTES:
        raise LogParseError("File quá lớn: tối đa 5 MB.")
    lines = content.splitlines()
    if len(lines) > MAX_LINES + 1:
        raise LogParseError(f"File quá nhiều dòng: tối đa {MAX_LINES:,} dòng.".replace(",", "."))
    return lines
