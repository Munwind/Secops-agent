"""Liệt kê vụ tấn công mà tầng rule bỏ sót trên một bộ log (dùng cho bộ phát triển, KHÔNG dùng cho bộ giữ kín).

    python eval/analyze_misses.py eval/dev2/dev2.jsonl

Một vụ được tính là bắt được khi có ít nhất một tín hiệu mà nhãn chiếm đa số trong dòng bằng chứng là vụ đó
(giống cách bảng ba trạng thái của run_eval gán nhãn). In ra số dòng, khoảng thời gian, số IP, số tài khoản,
tỷ lệ thất bại của từng vụ sót để biết rule hở ở đâu.
"""
from __future__ import annotations

import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "eval"))
os.environ.setdefault("SCHEDULER_ENABLED", "false")
os.environ.setdefault("LLM_MODE", "off")

from app.agents.detect import run_rules  # noqa: E402
from run_eval import load  # noqa: E402


def main(path: Path) -> None:
    if "blind" in path.parts:
        sys.exit("Không phân tích bộ giữ kín: làm vậy là dùng nó để chỉnh rule.")
    events, labels = load(path)
    by_inst = defaultdict(list)
    for e in events:
        lab = labels.get(e["id"])
        if lab and lab.startswith("atk-"):
            by_inst[lab].append(e)
    sigs = run_rules(events)
    caught = set()
    for s in sigs:
        labs = [labels.get(i) for i in s.evidence_ids]
        top, _ = Counter(labs).most_common(1)[0]
        if top and top.startswith("atk-"):
            caught.add(top)
    miss = sorted(set(by_inst) - caught)
    per_type = Counter(k.split("-")[1] for k in by_inst)
    miss_type = Counter(k.split("-")[1] for k in miss)
    print(f"{len(by_inst)} vụ, rule bắt {len(caught)}, sót {len(miss)}")
    for t in sorted(per_type):
        print(f"  {t:20s} {per_type[t] - miss_type[t]}/{per_type[t]}")
    for k in miss:
        evs = sorted(by_inst[k], key=lambda e: e["ts"])
        span = (evs[-1]["ts"] - evs[0]["ts"]).total_seconds()
        ips, users = {e.get("ip") for e in evs}, {e.get("user") for e in evs if e.get("user")}
        fails = sum(1 for e in evs if e.get("result") == "fail")
        types = Counter(e.get("event_type") for e in evs)
        reasons = Counter((e.get("extra") or {}).get("reason") for e in evs if (e.get("extra") or {}).get("reason"))
        devs = Counter(e.get("device") for e in evs).most_common(2)
        print(f"\n- {k}: {len(evs)} dòng trong {span / 60:.1f} phút, {len(ips)} IP, {len(users)} tài khoản, {fails} thất bại")
        print(f"    loại: {dict(types)}  lý do: {dict(reasons)}")
        print(f"    thiết bị: {devs}")
        print(f"    endpoint: {Counter(e.get('endpoint') for e in evs).most_common(4)}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
