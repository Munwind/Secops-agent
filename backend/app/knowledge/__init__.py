"""Kho tri thức cục bộ cho Supervisor điều tra và Trợ lý điều tra.

- Dữ liệu là các mục do nhóm tóm tắt lại (không trích nguyên văn) từ MITRE ATT&CK, OWASP API Security Top 10 2023,
  NIST SP 800-61, CISA KEV, NVD và playbook của dự án. Mỗi mục có id, tiêu đề, tóm tắt, URL nguồn chính thức, thẻ.
- Không gọi mạng khi chạy. Tìm kiếm bằng BM25 tự cài (không thêm thư viện), có bỏ dấu tiếng Việt để
  "dò mật khẩu" và "do mat khau" khớp nhau.
"""
from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("entries.json")
K1, B = 1.4, 0.75
TAG_WEIGHT = 3  # thẻ được lặp lại khi đánh chỉ mục: khớp thẻ quan trọng hơn khớp một từ trong tóm tắt
TITLE_WEIGHT = 2
_STOP = {"va", "la", "cua", "cho", "voi", "cac", "nhung", "mot", "khi", "thi", "de", "trong", "tu", "duoc", "co", "khong", "nay",
         "the", "of", "and", "to", "a", "in", "for", "on", "is", "hay", "nao", "gi", "bao", "nhieu", "hoac", "ve", "theo", "da"}


@dataclass(frozen=True)
class Entry:
    id: str
    title: str
    summary: str
    url: str
    source: str
    tags: tuple[str, ...] = field(default_factory=tuple)

    def cite(self) -> dict:
        return {"id": self.id, "title": self.title, "url": self.url, "source": self.source}

    def as_dict(self) -> dict:
        return {**self.cite(), "summary": self.summary, "tags": list(self.tags)}


def fold(s: str) -> str:
    """Chữ thường, bỏ dấu tiếng Việt (đ -> d)."""
    s = unicodedata.normalize("NFD", s.lower().replace("đ", "d"))
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def tokens(s: str) -> list[str]:
    """Tách từ sau khi bỏ dấu. Giữ nguyên mã kỹ thuật (t1110.004), mã CVE, mã rule (r-brute)."""
    out = []
    for t in re.findall(r"[a-z0-9]+(?:[.\-:][a-z0-9]+)*", fold(s)):
        if t in _STOP or len(t) < 2:
            continue
        out.append(t)
        if re.search(r"[.\-:]", t):  # "t1110.004" cũng khớp với "t1110"; "api2:2023" khớp với "api2"
            out.extend(p for p in re.split(r"[.\-:]", t) if len(p) >= 2 and p not in _STOP)
    # thêm cặp từ liền nhau để cụm như "mat khau", "brute force" có trọng số riêng
    return out + [f"{a}_{b}" for a, b in zip(out, out[1:])]


class Index:
    def __init__(self, entries: list[Entry]) -> None:
        self.entries = entries
        self.docs = [Counter(self._doc_tokens(e)) for e in entries]
        self.lens = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lens) / max(1, len(self.lens))
        df: Counter = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(entries)
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    @staticmethod
    def _doc_tokens(e: Entry) -> list[str]:
        tag_toks = [t for tag in e.tags for t in tokens(tag)]
        return tokens(e.summary) + tokens(e.title) * TITLE_WEIGHT + tag_toks * TAG_WEIGHT + tokens(e.id) * TAG_WEIGHT

    def search(self, query: str, k: int = 5) -> list[tuple[Entry, float]]:
        q = Counter(tokens(query))
        scored = []
        for e, d, n in zip(self.entries, self.docs, self.lens):
            s = 0.0
            for t, qf in q.items():
                f = d.get(t)
                if not f:
                    continue
                s += self.idf.get(t, 0) * f * (K1 + 1) / (f + K1 * (1 - B + B * n / self.avg)) * (1 + 0.2 * (qf - 1))
            if s > 0:
                scored.append((e, s))
        scored.sort(key=lambda x: (-x[1], x[0].id))
        return scored[:k]


@lru_cache(maxsize=1)
def _index() -> Index:
    raw = json.loads(DATA.read_text(encoding="utf-8"))
    ids = [r["id"] for r in raw]
    if len(ids) != len(set(ids)):
        raise ValueError("Kho tri thức có id trùng")
    return Index([Entry(id=r["id"], title=r["title"], summary=r["summary"], url=r["url"], source=r.get("source", ""),
                        tags=tuple(r.get("tags", []))) for r in raw])


def all_entries() -> list[Entry]:
    return list(_index().entries)


def get(eid: str) -> Entry | None:
    eid = (eid or "").strip()
    return next((e for e in _index().entries if e.id.lower() == eid.lower()), None)


def search(query: str, k: int = 5) -> list[dict]:
    """Trả tối đa k mục, mỗi mục kèm điểm BM25 (làm tròn) để giao diện và trace thấy vì sao mục được chọn."""
    k = max(1, min(int(k), 10))
    return [{**e.as_dict(), "score": round(s, 2)} for e, s in _index().search(query[:500], k)]


def for_technique(tech: str) -> Entry | None:
    """Mục ATT&CK của đúng mã kỹ thuật; không có mã con thì lùi về mã cha (T1110.002 -> T1110)."""
    tech = (tech or "").strip().upper()
    return get(f"ATTACK-{tech}") or (get(f"ATTACK-{tech.split('.')[0]}") if tech else None)


PLAYBOOK_OF = {"brute_force": "PB-BRUTE", "account_takeover": "PB-ATO", "ipn_forgery": "PB-IPN", "idor_enumeration": "PB-ENUM",
               "exploit_attempt": "PB-EXPLOIT", "money_mule": "PB-MULE", "session_hijack": "PB-HIJACK", "otp_abuse": "PB-OTP",
               "api_abuse": "PB-RATE", "admin_abuse": "PB-ADMIN", "kerberoasting": "PB-KERBEROAST", "dcsync": "PB-DCSYNC",
               "ticket_forgery": "PB-TICKET", "ransomware": "PB-RANSOM"}
OWASP_OF = {"brute_force": "OWASP-API2-2023", "account_takeover": "OWASP-API6-2023", "ipn_forgery": "OWASP-API10-2023",
            "idor_enumeration": "OWASP-API1-2023", "exploit_attempt": "OWASP-API8-2023", "money_mule": "OWASP-API6-2023",
            "session_hijack": "OWASP-API2-2023", "otp_abuse": "OWASP-API4-2023", "api_abuse": "OWASP-API4-2023",
            "admin_abuse": "OWASP-API5-2023"}
