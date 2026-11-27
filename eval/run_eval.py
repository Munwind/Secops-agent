"""Đánh giá Log Anomaly Agent (US-5.2): so sánh "chỉ rule thống kê" với "rule + agent" trên cùng bộ dữ liệu.

Chạy: make eval        (hoặc: cd backend && python ../eval/run_eval.py)
LLM_MODE=fake cho kết quả của LLM GIẢ: chỉ để kiểm luồng, KHÔNG đưa số này vào slide.
Đặt NVIDIA_API_KEY (và bỏ LLM_MODE) để chạy với NVIDIA thật (tầng T2).
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "results"  # bảng kết quả và từng kết luận của mô hình
OUT.mkdir(exist_ok=True)
sys.path.insert(0, str(HERE.parent / "backend"))
os.environ.setdefault("SCHEDULER_ENABLED", "false")

from app.agents.detect import RULE_DEFAULTS, run_rules  # noqa: E402
from app.agents.log_anomaly import apply_playbook, rule_only_verdict, triage  # noqa: E402
from app.llm.client import llm  # noqa: E402

THRESH_INDEX = {"R-BRUTE": 4, "R-IPN": 1, "R-ENUM": 9, "R-ATO": -1, "R-EXPLOIT": 0, "R-MULE": 1, "R-HIJACK": 1, "R-OTP": 1, "R-RATE": 99, "R-ADMIN": 0,
                # hạ tầng mẫu (bộ eval/ad): vé thứ 4 (ngưỡng RC4), event đầu, event đầu, event cuối của cụm (ước lượng thận trọng)
                "R-KERBEROAST": 3, "R-DCSYNC": 0, "R-TICKET": 0, "R-RANSOM": -1}


def load(path: Path) -> tuple[list[dict], dict[int, str | None]]:
    events, labels = [], {}
    for line in path.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        labels[e["id"]] = e.pop("label")
        e["ts"] = datetime.fromisoformat(e["ts"])
        events.append(e)
    return events, labels


def atype_of(label: str) -> str:
    return label.split("-")[1]


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Khoảng tin cậy 95% Wilson cho tỷ lệ k/n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(xs: list[float], q: float) -> float | None:
    if not xs:
        return None
    xs = sorted(xs)
    i = min(len(xs) - 1, max(0, int(round(q * (len(xs) - 1)))))
    return xs[i]


def evaluate(signals, verdicts, labels, events_by_id, instances, hard_counts):
    tp_by, fp_by = Counter(), Counter()
    detected: dict[str, float] = {}
    fp_sources = Counter()
    benign_signals = 0
    alerts = 0
    decided = Counter()
    for s in signals:
        v, st = verdicts[s.sid]
        labs = [labels.get(i) for i in s.evidence_ids]
        top, cnt = Counter(labs).most_common(1)[0]
        is_true = bool(top and top.startswith("atk-") and cnt * 2 >= len(labs))
        if not is_true:
            benign_signals += 1
        decided["playbook" if v.explanation_vi.startswith("Theo playbook") else ("llm" if st == "done" else ("rule" if st in ("pending", "rule_only") else st))] += 1
        if not v.is_attack:
            continue
        alerts += 1
        pred_type = v.attack_type or RULE_DEFAULTS[s.rule][0]
        if is_true:
            tp_by[pred_type] += 1
            idx = THRESH_INDEX[s.rule]
            ids = s.evidence_ids
            fire = events_by_id[ids[idx if -len(ids) <= idx < len(ids) else -1]]["ts"]
            lat = (fire - instances[top]["start"]).total_seconds()
            detected[top] = min(lat, detected.get(top, lat))
        else:
            fp_by[pred_type] += 1
            src = (top or "nền").split("-")[0] + ("-" + top.split("-")[1] if top and top.startswith("hard") else "")
            fp_sources[src] += 1
    rows = {}
    for t in sorted({atype_of(k) for k in instances}):
        inst = [k for k in instances if atype_of(k) == t]
        hit = [k for k in inst if k in detected]
        tp, fp = tp_by[t], fp_by[t]
        rows[t] = {"precision": tp / (tp + fp) if tp + fp else 0.0, "recall": len(hit) / len(inst), "tp": tp, "fp": fp,
                   "instances": len(inst), "detected": len(hit),
                   "latency_s": sum(detected[k] for k in hit) / len(hit) if hit else None}
    TP, FP = sum(tp_by.values()), sum(fp_by.values())
    prec = TP / (TP + FP) if TP + FP else 0.0
    rec = len(detected) / len(instances)
    lats = list(detected.values())
    total = {"precision": prec, "recall": rec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
             "p_ci": wilson(TP, TP + FP), "r_ci": wilson(len(detected), len(instances)),
             "fpr": FP / benign_signals if benign_signals else 0.0, "benign_signals": benign_signals,
             "tp": TP, "fp": FP, "alerts": alerts, "reduction": 1 - alerts / len(signals) if signals else 0.0,
             "latency_s": sum(lats) / len(lats) if lats else None, "lat_p50": pct(lats, 0.5), "lat_p95": pct(lats, 0.95),
             "decided": dict(decided)}
    hard_rate = {k: fp_sources.get(k, 0) / n for k, n in hard_counts.items()}
    return rows, total, fp_sources, hard_rate


def main() -> None:
    ds = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "dataset.jsonl"
    tag = "" if len(sys.argv) <= 1 else "-" + ds.stem
    if not ds.exists():
        import subprocess

        subprocess.run([sys.executable, str(HERE / "gen_dataset.py"), str(ds)], check=True)
    events, labels = load(ds)
    events_by_id = {e["id"]: e for e in events}
    instances: dict[str, dict] = {}
    for e in events:
        lab = labels[e["id"]]
        if lab and lab.startswith("atk-") and lab not in instances:
            instances[lab] = {"start": e["ts"]}
    hard = {l for l in labels.values() if l and l.startswith("hard-")}
    hard_counts = Counter("hard-" + h.split("-")[1] for h in hard)
    t0 = time.time()
    signals = run_rules(events)
    t_rule = time.time() - t0
    print(f"{len(events)} dòng log, {len(instances)} vụ tấn công, {len(hard)} ca khó; rule lọc ra {len(signals)} tín hiệu trong {t_rule:.2f}s")

    v_rule = triage(signals, events_by_id, use_llm=False)
    # đối chứng: playbook tất định, không gọi LLM (để tách phần đóng góp của LLM)
    v_pb = {sg.sid: (apply_playbook(sg, rule_only_verdict(sg)), "playbook") for sg in signals}
    pb_undecided = sum(1 for sg in signals if apply_playbook(sg, rule_only_verdict(sg)).explanation_vi.startswith("Rule "))
    calls0 = llm.stats.calls
    t1 = time.time()
    v_agent = triage(signals, events_by_id, use_llm=True)
    # LLM bị giới hạn tần suất (429): chờ hết thời gian khóa rồi gửi lại phần chưa trả lời, tối đa 6 lượt
    for _ in range(14):
        left = [sg for sg in signals if v_agent[sg.sid][1] == "pending"]
        if not left or llm.mode != "nvidia":
            break
        print(f"  còn {len(left)} tín hiệu LLM chưa trả lời, chờ 65s rồi gửi lại…", flush=True)
        time.sleep(65)
        v_agent.update(triage(left, events_by_id, use_llm=True))
    t_llm = time.time() - t1
    n_calls = max(llm.stats.calls - calls0, 1)
    pending = sum(1 for _, st in v_agent.values() if st == "pending")

    res = {}
    for name, v in (("Chỉ rule thống kê", v_rule), ("Rule + playbook (không LLM)", v_pb), ("Rule + agent", v_agent)):
        res[name] = evaluate(signals, v, labels, events_by_id, instances, hard_counts)

    mode = llm.mode
    L = ["# Kết quả đánh giá Log Anomaly Agent", "",
         f"- Thời điểm: {datetime.now():%d/%m/%Y %H:%M} · LLM: **{mode}** ({os.getenv('LLM_MODEL', 'mặc định')})",
         f"- Dữ liệu: {len(events):,} dòng, {len(instances)} vụ tấn công, {len(hard)} ca khó hợp lệ".replace(",", ".", 1),
         f"- Rule lọc ra {len(signals)} tín hiệu ({t_rule:.2f}s); agent gọi LLM {n_calls} lần, trung bình {t_llm / n_calls:.2f}s/lần; {pending} tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)",
         f"- Playbook tất định tự quyết được {len(signals) - pb_undecided}/{len(signals)} tín hiệu; {pb_undecided} tín hiệu thuộc vùng xám cần LLM",
         "- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.", ""]
    if mode == "fake":
        L += ["> **CẢNH BÁO: đây là LLM GIẢ (tầng T1).** Số liệu chỉ dùng kiểm luồng code, KHÔNG đưa vào slide. "
              "Chạy lại với NVIDIA_API_KEY để có số thật.", ""]
    L += ["| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |",
          "|---|---|---|---|---|---|---|---|"]
    for name, (rows, t, _, _) in res.items():
        L.append(f"| {name} | {t['precision']:.2f} ({t['p_ci'][0]:.2f}–{t['p_ci'][1]:.2f}) | {t['recall']:.2f} ({t['r_ci'][0]:.2f}–{t['r_ci'][1]:.2f}) | "
                 f"{t['f1']:.2f} | {t['fpr']:.2f} ({t['fp']}/{t['benign_signals']}) | {t['tp']} | {t['fp']} | {t['alerts']}/{len(signals)} (giảm {t['reduction'] * 100:.0f}%) |")
    a_tot = res["Rule + agent"][1]
    L += ["", f"- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB {a_tot['latency_s']:.1f}s · P50 {a_tot['lat_p50']:.1f}s · P95 {a_tot['lat_p95']:.1f}s. Chưa gồm thời gian gọi LLM (TB {t_llm / n_calls:.1f}s/lần).",
          f"- Ai quyết định ở cấu hình Rule + agent: {', '.join(f'{k}: {v}' for k, v in sorted(a_tot['decided'].items()))} (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)"]
    L += ["", "## Theo loại tấn công", "", "| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |", "|---|---|---|---|---|"]
    for t in sorted(res["Rule + agent"][0]):
        for name, (rows, _, _, _) in res.items():
            r = rows[t]
            L.append(f"| {t} | {name} | {r['precision']:.2f} | {r['recall']:.2f} | {r['detected']}/{r['instances']} |")
    L += ["", "## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)", "", "| Ca khó | Số ca | " + " | ".join(res) + " |", "|---|---|" + "---|" * len(res)]
    for k, n in sorted(hard_counts.items()):
        L.append(f"| {k} | {n} | " + " | ".join(f"{res[name][2].get(k, 0)} ({res[name][3].get(k, 0) * 100:.0f}%)" for name in res) + " |")
    tot = res["Rule + agent"][1]
    # nguyên tắc của đội: báo thừa còn hơn bỏ sót -> recall là mục tiêu chính
    ok = tot["recall"] >= 0.95 and tot["precision"] >= 0.80
    ok_strict = tot["r_ci"][0] >= 0.90 and tot["p_ci"][0] >= 0.70
    L += ["", f"Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **{'ĐẠT' if ok else 'CHƯA ĐẠT, báo PO trước khi chỉnh'}**.",
          f"Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **{'ĐẠT' if ok_strict else 'CHƯA ĐẠT'}**."]
    from app.agents.log_anomaly import review_stats

    kinds = Counter()
    for sg in signals:
        v, _ = v_agent[sg.sid]
        lab = Counter(labels.get(i) for i in sg.evidence_ids).most_common(1)[0][0] or ""
        truth = "tấn công" if lab.startswith("atk-") else "bình thường"
        kinds[(getattr(v, "verdict", "confirmed") if v.is_attack or getattr(v, "verdict", "") == "rejected" else "rejected", truth)] += 1
    L += ["", "## Tác tử phản biện (ba trạng thái)", "",
          f"- Phản biện được hỏi {review_stats['asked']} lượt, trả lời {review_stats['answered']} lượt.",
          "", "| Kết luận | Thực tế là tấn công | Thực tế là bình thường |", "|---|---|---|"]
    for k, name in (("confirmed", "Xác nhận (có mức độ, có đề xuất)"), ("needs_validation", "Cần xác minh (giữ cảnh báo, không đề xuất)"), ("rejected", "Loại")):
        L.append(f"| {name} | {kinds[(k, 'tấn công')]} | {kinds[(k, 'bình thường')]} |")
    ca, cb = kinds[("confirmed", "tấn công")], kinds[("confirmed", "bình thường")]
    L.append("")
    L.append(f"Precision trên cảnh báo đã xác nhận: **{ca / (ca + cb):.2f}** ({ca}/{ca + cb})." if ca + cb else "Không có cảnh báo xác nhận.")
    # ghi từng kết luận để soát lỗi (không đưa vào slide)
    import json as _json

    with open(OUT / f"verdicts-{mode}{tag}.jsonl", "w", encoding="utf-8") as fv:
        for sg in signals:
            v, st = v_agent[sg.sid]
            labs = Counter(labels.get(i) for i in sg.evidence_ids).most_common(1)[0][0]
            fv.write(_json.dumps({"sid": sg.sid, "rule": sg.rule, "label": labs, "status": st, "is_attack": v.is_attack,
                                  "type": v.attack_type, "sev": v.severity, "conf": v.confidence, "why": v.explanation_vi[:200]},
                                 ensure_ascii=False) + chr(10))
    out = OUT / f"results-{mode}{tag}.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))
    print(f"\nĐã ghi {out}")


if __name__ == "__main__":
    main()
