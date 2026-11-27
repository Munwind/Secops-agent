"""So khớp phiên bản tất định (không dùng LLM) cho npm, PyPI, Maven, Go.

So sánh theo token: số so như số, chữ pre-release (alpha/beta/rc/snapshot...) nhỏ hơn bản phát hành.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

_PRE = {"dev": -6, "snapshot": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3, "milestone": -2, "m": -2,
        "rc": -1, "cr": -1, "pre": -1, "preview": -1}
_POST = {"final": 0, "ga": 0, "release": 0, "sp": 1, "post": 1}


def _tokens(v: str) -> list:
    v = v.strip().lower()
    v = re.sub(r"^v", "", v)
    v = v.split("+")[0]  # bỏ build metadata
    out: list = []
    for num, word in re.findall(r"(\d+)|([a-z]+)", v):
        if num:
            out.append((1, int(num)))
        else:
            if word in _PRE:
                out.append((0, _PRE[word]))
            elif word in _POST:
                if _POST[word]:
                    out.append((2, _POST[word]))
            else:
                out.append((0, -7))  # chữ lạ coi như pre-release
    return out


def compare(a: str, b: str) -> int:
    ta, tb = _tokens(a), _tokens(b)
    pad = (1, 0)  # thiếu thành phần coi như ".0" để 1.0 == 1.0.0 và 2.0-beta9 < 2.0
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else pad
        y = tb[i] if i < len(tb) else pad
        if x != y:
            return -1 if x < y else 1
    return 0


sort_key = cmp_to_key(compare)


def clean_version(v: str) -> str:
    """Bỏ ký hiệu khoảng của npm/pip (^1.2.3, ~=1.2, >=1.0) để lấy phiên bản cụ thể."""
    v = (v or "").strip()
    v = re.sub(r"^(\^|~=|~|==|>=|<=|=|v(?=\d))", "", v).strip()
    m = re.match(r"[0-9][0-9A-Za-z.\-+_]*", v)
    return m.group(0) if m else ""


def in_range(version: str, introduced: str | None, fixed: str | None, last_affected: str | None) -> bool:
    if not version:
        return False
    if introduced and introduced != "0" and compare(version, introduced) < 0:
        return False
    if fixed and compare(version, fixed) >= 0:
        return False
    if last_affected and compare(version, last_affected) > 0:
        return False
    return True


def osv_ranges(affected_entry: dict) -> list[tuple[str | None, str | None, str | None]]:
    """Chuyển `ranges[].events` của OSV thành danh sách (introduced, fixed, last_affected)."""
    out = []
    for r in affected_entry.get("ranges", []) or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        cur_intro = None
        for ev in r.get("events", []):
            if "introduced" in ev:
                cur_intro = ev["introduced"]
            elif "fixed" in ev:
                out.append((cur_intro, ev["fixed"], None))
                cur_intro = None
            elif "last_affected" in ev:
                out.append((cur_intro, None, ev["last_affected"]))
                cur_intro = None
        if cur_intro is not None:
            out.append((cur_intro, None, None))
    return out


def is_affected(version: str, affected_entry: dict) -> bool:
    """`affected_entry` theo định dạng OSV hoặc dạng rút gọn {introduced, fixed, last_affected, versions}."""
    if version in (affected_entry.get("versions") or []):
        return True
    ranges = osv_ranges(affected_entry)
    if not ranges and any(k in affected_entry for k in ("introduced", "fixed", "last_affected")):
        ranges = [(affected_entry.get("introduced"), affected_entry.get("fixed"), affected_entry.get("last_affected"))]
    return any(in_range(version, i, f, l) for i, f, l in ranges)


def fixed_versions(affected_entry: dict) -> list[str]:
    fx = [f for _, f, _ in osv_ranges(affected_entry) if f]
    if affected_entry.get("fixed"):
        fx.append(affected_entry["fixed"])
    return sorted(set(fx), key=sort_key)


def best_fix(version: str, affected_entry: dict) -> str:
    """Bản vá nhỏ nhất lớn hơn phiên bản hiện tại."""
    cands = [f for f in fixed_versions(affected_entry) if compare(f, version) > 0]
    return cands[0] if cands else ""
