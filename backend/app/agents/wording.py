"""Chuẩn hóa câu chữ do LLM viết: thuật ngữ tiếng Việt, bỏ ký tự lạ, bỏ cách nói gây hiểu nhầm. Tất định."""
from __future__ import annotations

import re

_ODD = re.compile("[぀-ヿ㐀-鿿가-힯]")
_TERMS = [
    (r"\battackers?\b", "kẻ tấn công"),
    (r"\bhackers?\b", "kẻ tấn công"),
    (r"\bemulators?\b", "máy giả lập"),
    (r"\bbenefici\w*", "người thụ hưởng"),
    (r"\blogin\b", "đăng nhập"),
    (r"\baccount takeover\b", "chiếm tài khoản"),
    (r"\bbrute[- ]force\b", "dò mật khẩu"),
    (r"trong (?:thời gian )?0(?:[.,]0)? phút", "trong chưa đầy 1 phút"),
    (r"sau 0(?:[.,]0)? phút", "trong chưa đầy 1 phút"),
    (r"\bVNĐ\b", "đ"),
]


def vn_time(ts) -> str:
    """Giờ Việt Nam (UTC+7) cho LLM và người đọc; DB lưu UTC."""
    from datetime import datetime, timedelta

    if isinstance(ts, str):
        try:
            ts = datetime.fromisoformat(ts.replace("Z", ""))
        except ValueError:
            return ts
    return (ts + timedelta(hours=7)).strftime("%H:%M:%S %d/%m/%Y") if ts else ""


def clean(s: str) -> str:
    s = _ODD.sub("", s or "")
    for pat, rep in _TERMS:
        s = re.sub(pat, rep, s, flags=re.I)
    # câu mở đầu kiểu dịch máy ("Tin cậy là ...", "Tin cậy cao: ...")
    s = re.sub(r"^\s*(?:Với độ )?tin cậy (?:là|cao|cao là)\s*:?\s*", "", s, flags=re.I)
    s = re.sub(r"\s{2,}", " ", s).strip()
    return s[:1].upper() + s[1:] if s else s
