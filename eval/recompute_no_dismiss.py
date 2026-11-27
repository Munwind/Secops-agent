"""Tính lại số đo khi tác tử KHÔNG được loại hẳn tín hiệu (PO chốt 25/11/2026), từ kết luận mô hình đã lưu của các lượt đo thật.

Thay đổi chỉ là bước xử lý sau khi mô hình trả lời: ca tác tử kết luận "bình thường" (không phải do playbook tất định quyết)
được giữ ở trạng thái "cần xác minh". Vì vậy không cần gọi lại mô hình: chạy lại rule (tất định, cùng mã tín hiệu), ghép với
kết luận đã lưu, đổi các ca đó, rồi chấm lại bằng đúng hàm evaluate của run_eval. Dòng "trước" phải khớp số đã công bố,
đó là phép kiểm cho cách tính lại này.

    python eval/recompute_no_dismiss.py
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
sys.path.insert(0, str(HERE))
os.environ.setdefault("SCHEDULER_ENABLED", "false")
os.environ.setdefault("LLM_MODE", "off")

from app.agents.detect import run_rules  # noqa: E402
from app.agents.log_anomaly import playbook_decision  # noqa: E402
from run_eval import evaluate, load  # noqa: E402

SETS = [
    ("Bộ phát triển", HERE / "dataset.jsonl", HERE / "results" / "verdicts-nvidia.jsonl", None),
    ("Bộ kiểm định", HERE / "holdout.jsonl", HERE / "results" / "verdicts-nvidia-holdout.jsonl", None),
    ("Bộ kiểm tra", HERE / "blind-v2" / "blind-v2.jsonl", HERE / "results" / "benchmark-verdicts-nvidia-blind-v2.jsonl", "multi_agent"),
]


def run(name: str, ds: Path, vf: Path, cfg: str | None) -> list[str]:
    events, labels = load(ds)
    ev = {e["id"]: e for e in events}
    instances = {}
    for e in events:
        lab = labels[e["id"]]
        if lab and lab.startswith("atk-") and lab not in instances:
            instances[lab] = {"start": e["ts"]}
    hard = {x for x in labels.values() if x and x.startswith("hard-")}
    hard_counts = Counter("hard-" + h.split("-")[1] for h in hard)
    signals = run_rules(events)
    stored = {}
    for line in vf.read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        if cfg is None or d.get("config") == cfg:
            stored[d["sid"]] = d
    missing = [s.sid for s in signals if s.sid not in stored]
    if missing:
        raise SystemExit(f"{name}: {len(missing)} tín hiệu không có trong file kết luận, rule đã đổi so với lượt đo")

    def verdicts(hold: bool):
        out, n = {}, 0
        for s in signals:
            d = stored[s.sid]
            why = d.get("why", "")
            # ca vùng xám (playbook không quyết) mà tác tử đã trả lời; ca playbook quyết là bình thường vẫn được loại
            by_agent = d.get("status") == "done" and playbook_decision(s) is None
            atk = bool(d["is_attack"])
            state = d.get("verdict", "confirmed" if atk else "rejected")
            if hold and not atk and by_agent:
                atk, state, n = True, "needs_validation", n + 1
                why = "Cần xác minh: " + why
            out[s.sid] = (SimpleNamespace(is_attack=atk, explanation_vi=why, verdict=state, attack_type=d.get("type") or ""), d.get("status", "done"))
        return out, n

    lines = []
    for label, hold in (("trước (tác tử được loại)", False), ("sau (tác tử không được loại)", True)):
        vs, n = verdicts(hold)
        _, tot, fp_src, _ = evaluate(signals, vs, labels, ev, instances, hard_counts)
        nv = sum(1 for s in signals if vs[s.sid][0].is_attack and vs[s.sid][0].verdict == "needs_validation")
        lines.append(f"| {name} | {label} | {tot['tp']} / {tot['fp']} | {tot['precision']:.2f} | {tot['recall']:.2f} | {tot['f1']:.2f} | "
                     f"{tot['fpr']:.2f} | {nv} | {n} |")
    return lines


def main() -> None:
    rows = ["| Bộ | Cách xử lý | TP / FP | Precision | Recall | F1 | FPR | Cần xác minh | Ca đổi từ loại sang cần xác minh |",
            "|---|---|---|---|---|---|---|---|---|"]
    for args in SETS:
        rows += run(*args)
    text = "\n".join(["# Tác tử không được loại hẳn tín hiệu: tính lại từ kết luận đã lưu", "",
                      "Tính bằng `python eval/recompute_no_dismiss.py` từ kết luận mô hình thật của các lượt đo đã ghi "
                      "(không gọi lại mô hình). Dòng \"trước\" là phép kiểm: phải khớp số đã công bố.", ""] + rows) + "\n"
    (HERE / "results" / "results-no-dismiss.md").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
