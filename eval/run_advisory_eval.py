"""Đánh giá Threat Intel Agent trích sản phẩm + khoảng phiên bản từ advisory văn bản (US-3.1: mục tiêu ≥ 13/15).

Chạy: make eval-advisory
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
os.environ.setdefault("SCHEDULER_ENABLED", "false")

from app.agents.threat_intel import extract_advisory  # noqa: E402
from app.intel.versions import compare  # noqa: E402
from app.llm.client import llm  # noqa: E402


def versions_of(x) -> set[str]:
    out = set(x.fixed_versions)
    for r in x.affected_ranges:
        out.update(v for v in (r.introduced, r.fixed, r.last_affected) if v)
        out.update(r.versions)
    return out


def main() -> None:
    cases = json.loads((HERE / "advisories.json").read_text(encoding="utf-8"))
    ok = 0
    lines = []
    for c in cases:
        x = extract_advisory(c["text"])
        if x is None:
            lines.append(f"| {c['id']} | LỖI (LLM không trả lời) | | ✗ |")
            continue
        prod = f"{x.vendor} {x.product} {x.package}".lower()
        p_ok = any(k in prod for k in c["product"])
        got = versions_of(x)
        v_ok = all(any(compare(m, g) == 0 for g in got) for m in c["must"])
        good = p_ok and v_ok
        ok += good
        lines.append(f"| {c['id']} | {x.product or x.package} · {', '.join(sorted(got))[:80]} | {', '.join(c['must'])} | {'✓' if good else '✗'} |")
    L = [f"# Đánh giá trích xuất advisory (LLM: {llm.mode})", ""]
    if llm.mode == "fake":
        L += ["> LLM GIẢ: chỉ để kiểm luồng, không dùng số này.", ""]
    L += ["| CVE | Trích được | Đáp án phải có | Đúng |", "|---|---|---|---|", *lines, "", f"**Đúng {ok}/{len(cases)}** (mục tiêu ≥ 13/15)"]
    (HERE / "results" / f"results-advisory-{llm.mode}.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
