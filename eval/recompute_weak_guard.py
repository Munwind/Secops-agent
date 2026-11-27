"""Tính lại nhóm "xác nhận" khi áp chốt chặn bằng chứng mỏng (log_anomaly.weak_evidence) lên kết luận mô hình thật đã lưu.

Không gọi lại mô hình. Chốt chặn chỉ chuyển ca "xác nhận" có bằng chứng mỏng sang "cần xác minh"; ca vẫn là cảnh báo,
nên precision, recall của cả hệ thống không đổi; đổi là thành phần nhóm "xác nhận" (nhóm có đề xuất hành động và popup).

Chạy: cd backend && python ../eval/recompute_weak_guard.py   → eval/results/results-weak-guard.md
"""
from __future__ import annotations

import json
import logging
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
sys.path.insert(0, str(HERE))
logging.disable(logging.WARNING)

from run_eval import load  # noqa: E402
from app.agents.detect import run_rules  # noqa: E402
from app.agents.log_anomaly import weak_evidence  # noqa: E402

SETS = [("Bộ phát triển", "dataset.jsonl", "results/verdicts-nvidia-dataset.jsonl"),
        ("Bộ kiểm định", "holdout.jsonl", "results/verdicts-nvidia-holdout.jsonl"),
        ("Bộ kiểm tra", "blind-v2/blind-v2.jsonl", "results/benchmark-verdicts-nvidia-blind-v2.jsonl"),
        ("Bộ AD", "ad/ad.jsonl", "results/benchmark-verdicts-nvidia-ad.jsonl")]


def rows(path: Path, cfg: str | None) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        v = json.loads(line)
        if cfg and v.get("config") not in (None, cfg):
            continue
        out.append(v)
    return out


def main() -> None:
    L = ["# Chốt chặn bằng chứng mỏng: tính lại nhóm \"xác nhận\" từ kết luận đã lưu", "",
         "Tính bằng `python eval/recompute_weak_guard.py` từ kết luận mô hình thật đã lưu (không gọi lại mô hình). "
         "Ca bị hạ vẫn là cảnh báo nên precision, recall của hệ thống không đổi.", "",
         "| Bộ | Xác nhận: tấn công / bình thường (trước) | Xác nhận: tấn công / bình thường (sau) | Ca chuyển sang cần xác minh: tấn công / bình thường |",
         "|---|---|---|---|"]
    for name, data, vf in SETS:
        p, q = HERE / data, HERE / vf
        if not p.exists() or not q.exists():
            L.append(f"| {name} | thiếu file | | |")
            continue
        ev, lab = load(p)
        sig = {s.sid: s for s in run_rules(ev)}
        vs = rows(q, "multi_agent")
        before, after, moved = Counter(), Counter(), Counter()
        for v in vs:
            if "verdict" in v:   # file của run_benchmark ghi sẵn trạng thái
                confirmed = v["is_attack"] and v["verdict"] == "confirmed"
            else:                # file của run_eval: ca cần xác minh có lời giải thích bắt đầu bằng "Cần xác minh"
                confirmed = v["is_attack"] and not (v.get("why") or "").startswith("Cần xác minh")
            if not confirmed:
                continue
            s = sig.get(v["sid"])
            if s is None:
                continue
            labs = [lab.get(i) for i in s.evidence_ids]
            top, cnt = Counter(labs).most_common(1)[0]
            if "label" in v:   # run_eval đã ghi nhãn thật của tín hiệu: dùng đúng nhãn đó để khớp số đã công bố
                truth = "tấn công" if (v["label"] or "").startswith("atk-") else "bình thường"
            else:
                truth = "tấn công" if top and top.startswith("atk-") and cnt * 2 >= len(labs) else "bình thường"
            before[truth] += 1
            if weak_evidence(s):
                moved[truth] += 1
            else:
                after[truth] += 1
        L.append(f"| {name} | {before['tấn công']} / {before['bình thường']} | {after['tấn công']} / {after['bình thường']} | "
                 f"{moved['tấn công']} / {moved['bình thường']} |")
    out = HERE / "results" / "results-weak-guard.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
