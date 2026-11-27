"""So sánh cấu hình tác tử trên cùng một bộ log (mục 12): rule-only, rule+playbook, single-agent, multi-agent, multi-model, adaptive.

Chạy:  cd backend && LLM_MODE=fake   python ../eval/run_benchmark.py                 (kiểm luồng, KHÔNG dùng số)
       cd backend && LLM_MODE=nvidia python ../eval/run_benchmark.py --configs rule_only,single_agent,multi_agent
Tham số: [đường_dẫn_bộ_log] (mặc định eval/blind/blind.jsonl), --configs a,b,c, --limit N (chỉ N tín hiệu đầu, để thử nhanh).

Định nghĩa cấu hình (không sửa code tác tử; khác biệt được tạo trong bộ đánh giá):
- rule_only:    mọi tín hiệu rule bắt được đều là cảnh báo (log_anomaly.triage(use_llm=False)).
- rule_playbook: playbook tất định, không LLM; ca vùng xám giữ kết quả rule.
- single_agent: tác tử phân loại (LLM) + playbook + lớp chặn tiêm lệnh, KHÔNG có tác tử phản biện. Ca vùng xám mà LLM nghiêng
                về bình thường nhưng chưa chắc (< 0,8) được giữ thành cảnh báo mức thấp; bộ đánh giá tính các ca này là "cần xác minh".
- multi_agent:  luồng hiện tại: phân loại + phản biện + gộp ba trạng thái (log_anomaly.triage).
- multi_model:  như multi_agent nhưng tác tử phản biện chạy trên mô hình lớn (settings.llm_model_large). Bỏ qua nếu mô hình lớn
                chưa cấu hình (trùng mô hình thường).
- adaptive:     multi_agent, sau đó mỗi tín hiệu còn "cần xác minh" được đưa thành một sự cố và gọi
                app.agents.investigator.investigate(db, incident). Kết luận attack -> xác nhận, benign -> loại, còn lại giữ "cần xác minh".
                Bỏ qua nếu module chưa có.

Số đo: precision, recall (theo vụ tấn công), F1, FPR (trên tín hiệu bình thường), KTC 95% Wilson; thời gian ra kết luận mỗi tín hiệu
P50/P95 (đồng hồ thật, gồm thời gian chờ LLM); số lần gọi LLM và token đọc từ bảng agent_runs (telemetry); tỷ lệ cần chuyên viên
(tín hiệu kết thúc ở "cần xác minh"). Cache LLM bị tắt để mỗi cấu hình tự gọi mô hình.
Bộ đánh giá dùng một DB SQLite tạm riêng, không đụng DB của ứng dụng.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "results"
OUT.mkdir(exist_ok=True)
sys.path.insert(0, str(HERE.parent / "backend"))
sys.path.insert(0, str(HERE))
_tmp = tempfile.mkdtemp(prefix="secops-bench-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp, 'bench.db').as_posix()}"  # luôn dùng DB tạm
os.environ["SCHEDULER_ENABLED"] = "false"

from app import telemetry  # noqa: E402
from app.agents import log_anomaly  # noqa: E402
from app.agents.detect import run_rules  # noqa: E402
from app.agents.log_anomaly import apply_playbook, rule_only_verdict, triage  # noqa: E402
from app.config import settings  # noqa: E402
from app.llm.client import llm  # noqa: E402
from run_eval import evaluate, load, pct, wilson  # noqa: E402

HAS_INVESTIGATOR = importlib.util.find_spec("app.agents.investigator") is not None
ALL = ["rule_only", "rule_playbook", "single_agent", "multi_agent", "multi_model", "adaptive"]
NAMES = {"rule_only": "Chỉ rule", "rule_playbook": "Rule + playbook (không LLM)", "single_agent": "Một tác tử (không phản biện)",
         "multi_agent": "Đa tác tử (phân loại + phản biện)", "multi_model": "Đa tác tử, phản biện trên mô hình lớn",
         "adaptive": "Đa tác tử + Supervisor điều tra cho ca cần xác minh"}
BATCH = 5


class Skip(Exception):
    pass


# ------------------------------------------------------------------ vá hành vi trong phạm vi bộ đánh giá
@contextmanager
def patched(obj, name, value):
    old = getattr(obj, name)
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


@contextmanager
def llm_overrides(large_tasks: tuple[str, ...] = ()):
    """Tắt cache (mỗi cấu hình tự gọi mô hình) và, nếu cần, ép một số tác vụ chạy trên mô hình lớn."""
    orig = type(llm).complete_json

    def cj(task, system, user, schema, **kw):
        kw["use_cache"] = False
        if task in large_tasks:
            kw["large"] = True
        return orig(llm, task, system, user, schema, **kw)

    with patched(llm, "complete_json", cj):
        yield


def _single_combine(s, v, r):
    out = apply_playbook(s, v)
    nv = out.is_attack and out.explanation_vi.startswith("Giữ cảnh báo mức thấp")
    return out.model_copy(update={"verdict": "needs_validation" if nv else ("confirmed" if out.is_attack else "rejected")})


# ------------------------------------------------------------------ chạy một cấu hình
def run_batched(signals, events_by_id, fn) -> tuple[dict, dict]:
    """Gọi fn theo lô 5 tín hiệu, đo thời gian ra kết luận của từng tín hiệu; gửi lại phần LLM chưa trả lời (chỉ khi LLM thật)."""
    out, lat = {}, {}
    for i in range(0, len(signals), BATCH):
        chunk = signals[i:i + BATCH]
        t0 = time.time()
        res = fn(chunk)
        dt = time.time() - t0
        for s in chunk:
            out[s.sid], lat[s.sid] = res[s.sid], dt
    for _ in range(12):
        left = [s for s in signals if out[s.sid][1] == "pending"]
        if not left or llm.mode != "nvidia":
            break
        print(f"    còn {len(left)} tín hiệu LLM chưa trả lời, chờ 65s rồi gửi lại", flush=True)
        time.sleep(65)
        for i in range(0, len(left), BATCH):
            chunk = left[i:i + BATCH]
            t0 = time.time()
            res = fn(chunk)
            dt = time.time() - t0
            for s in chunk:
                out[s.sid] = res[s.sid]
                lat[s.sid] += dt
    return out, lat


def cfg_rule_only(signals, ev, ctx):
    return run_batched(signals, ev, lambda ch: triage(ch, ev, use_llm=False))


def cfg_rule_playbook(signals, ev, ctx):
    return run_batched(signals, ev, lambda ch: {s.sid: (apply_playbook(s, rule_only_verdict(s)), "playbook") for s in ch})


def cfg_single_agent(signals, ev, ctx):
    if llm.mode == "off":
        raise Skip("LLM_MODE=off")
    with llm_overrides(), patched(log_anomaly, "review", lambda pairs, events_by_id, batch=5: {}), \
            patched(log_anomaly, "combine", _single_combine):
        return run_batched(signals, ev, lambda ch: triage(ch, ev))


def cfg_multi_agent(signals, ev, ctx):
    if llm.mode == "off":
        raise Skip("LLM_MODE=off")
    with llm_overrides():
        res = run_batched(signals, ev, lambda ch: triage(ch, ev))
    ctx["multi_agent"] = res
    return res


def cfg_multi_model(signals, ev, ctx):
    if llm.mode == "off":
        raise Skip("LLM_MODE=off")
    if not settings.llm_model_large or settings.llm_model_large == settings.llm_model:
        raise Skip(f"LLM_MODEL_LARGE chưa cấu hình (đang trùng mô hình thường {settings.llm_model})")
    with llm_overrides(large_tasks=("review",)):
        return run_batched(signals, ev, lambda ch: triage(ch, ev))


def cfg_adaptive(signals, ev, ctx):
    if not HAS_INVESTIGATOR:
        raise Skip("chưa có module app.agents.investigator")
    if llm.mode == "off":
        raise Skip("LLM_MODE=off")
    from app.agents import investigator
    from app.db import init_db, session_scope
    from app.models import Finding, Incident, LogRow, Workspace

    base = ctx.get("multi_agent")
    if base is None:
        base = cfg_multi_agent(signals, ev, ctx)
    out, lat = dict(base[0]), dict(base[1])
    nv = [s for s in signals if out[s.sid][0].is_attack and getattr(out[s.sid][0], "verdict", "") == "needs_validation"]
    init_db()
    ws = ctx["ws"]
    with session_scope() as db:
        if db.get(Workspace, ws) is None:
            db.add(Workspace(id=ws, name="Đánh giá adaptive"))
            db.flush()
            rows = [{"id": e["id"], "workspace_id": ws, "ts": e["ts"], "user": e["user"] or "", "ip": e["ip"] or "", "device": (e["device"] or "")[:200],
                     "method": e["method"] or "", "endpoint": (e["endpoint"] or "")[:300], "status": int(e["status"] or 0), "result": e["result"] or "",
                     "event_type": e["event_type"] or "other", "extra": e.get("extra") or {}, "processed": True} for e in ev.values()]
            for i in range(0, len(rows), 2000):
                db.bulk_insert_mappings(LogRow, rows[i:i + 2000])
    stats = Counter()
    with llm_overrides():
        for s in nv:
            v, st = out[s.sid]
            t0 = time.time()
            with session_scope() as db:
                inc = Incident(workspace_id=ws, title=f"Cần xác minh: {s.rule} {s.entity}", status="open", entities=s.entities,
                               techniques=[v.technique] if v.technique else [], first_seen=s.first_ts, last_seen=s.last_ts, source="live")
                db.add(inc)
                db.flush()
                db.add(Finding(workspace_id=ws, kind="anomaly", status="open", title=inc.title, severity="low", attack_type=v.attack_type,
                               technique=v.technique, signal_key=s.key, rule_id=s.rule, evidence_ids=s.evidence_ids, entities=s.entities,
                               explanation=v.explanation_vi, ai_status=st, confidence=v.confidence, first_seen=s.first_ts, last_seen=s.last_ts,
                               incident_id=inc.id, data={"features": s.features, "verdict": "needs_validation", "open_question": v.open_question_vi}))
                db.flush()
                try:
                    res = investigator.investigate(db, inc, store=False)
                except TypeError:
                    res = investigator.investigate(db, inc)
            lat[s.sid] += time.time() - t0
            score = float((res.get("confidence") or {}).get("score") or 0)
            # chỉ kết luận đã chốt và độ tin cậy từ 0,6 mới đổi kết quả; còn lại vẫn để chuyên viên xác minh
            concl = res.get("conclusion", "undetermined") if res.get("status") == "concluded" and score >= 0.6 else "undetermined"
            stats[concl] += 1
            labs = [ctx["labels"].get(i) for i in s.evidence_ids]
            top, cnt = Counter(labs).most_common(1)[0]
            truth = bool(top and top.startswith("atk-") and cnt * 2 >= len(labs))
            ctx.setdefault("adaptive_detail", []).append({
                "sid": s.sid, "rule": s.rule, "truth": truth, "raw": res.get("conclusion"), "status": res.get("status"),
                "conclusion": concl, "confidence": round(score, 2), "dropped": len(res.get("dropped_citations") or []),
                "unverified": len(res.get("unverified_numbers") or []), "seconds": round(time.time() - t0, 1),
                "parts": {c.get("key"): c.get("value") for c in (res.get("confidence") or {}).get("components", [])},
                "notes": "; ".join(res.get("notes") or [])[:160], "stop": (res.get("budget") or {}).get("stop_reason", "")})
            if concl == "attack":
                out[s.sid] = (v.model_copy(update={"verdict": "confirmed"}), "done")
            elif concl == "benign":
                out[s.sid] = (v.model_copy(update={"is_attack": False, "verdict": "rejected", "attack_type": ""}), "done")
    ctx["adaptive_stats"] = dict(stats, investigated=len(nv))
    return out, lat


CFG = {"rule_only": cfg_rule_only, "rule_playbook": cfg_rule_playbook, "single_agent": cfg_single_agent, "multi_agent": cfg_multi_agent,
       "multi_model": cfg_multi_model, "adaptive": cfg_adaptive}


# ------------------------------------------------------------------ số đo từ telemetry
def telemetry_stats(ws_tags: list[str]) -> dict:
    telemetry.flush()
    from sqlalchemy import select

    from app.db import session_scope
    from app.models import AgentRun

    with session_scope() as db:
        rows = list(db.scalars(select(AgentRun).where(AgentRun.workspace_id.in_(ws_tags), AgentRun.kind == "llm")))
    answered = [r for r in rows if r.status in ("ok", "ok_retry", "fake", "schema_error")]
    requests = sum(2 if r.status == "ok_retry" else 1 for r in answered)
    failed = sum(1 for r in rows if r.status in ("unavailable", "busy", "circuit_open", "error"))
    lat = [r.latency_ms / 1000 for r in answered]
    return {"calls": len(rows), "requests": requests, "failed": failed, "schema_error": sum(1 for r in rows if r.status == "schema_error"),
            "prompt_tokens": sum(r.prompt_tokens for r in answered), "completion_tokens": sum(r.completion_tokens for r in answered),
            "estimated": sum(1 for r in answered if r.tokens_estimated), "llm_p50": pct(lat, 0.5), "llm_p95": pct(lat, 0.95),
            "by_task": dict(Counter(r.task for r in rows))}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", nargs="?", default=str(HERE / "blind" / "blind.jsonl"))
    ap.add_argument("--configs", default=",".join(ALL))
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    ds = Path(a.dataset)
    digest = hashlib.sha256(ds.read_bytes()).hexdigest()
    events, labels = load(ds)
    events_by_id = {e["id"]: e for e in events}
    instances: dict[str, dict] = {}
    for e in events:
        lab = labels[e["id"]]
        if lab and lab.startswith("atk-") and lab not in instances:
            instances[lab] = {"start": e["ts"]}
    hard = {x for x in labels.values() if x and x.startswith("hard-")}
    hard_counts = Counter("hard-" + h.split("-")[1] for h in hard)
    t0 = time.time()
    signals = run_rules(events)
    t_rule = time.time() - t0
    if a.limit:
        signals = signals[:a.limit]
    from app.db import init_db

    if HAS_INVESTIGATOR:
        import app.agents.investigator  # noqa: F401  (đăng ký bảng Investigation trước khi tạo bảng)
    init_db()
    print(f"{ds.name}: {len(events)} dòng, {len(instances)} vụ, {len(hard)} ca khó; {len(signals)} tín hiệu; LLM={llm.mode}", flush=True)

    results, skipped, ctx = {}, {}, {"labels": labels}
    for name in [c.strip() for c in a.configs.split(",") if c.strip()]:
        if name not in CFG:
            skipped[name] = "không có cấu hình này"
            continue
        tag = f"bench-{name}"
        ctx["ws"] = tag
        print(f"  {name} ...", flush=True)
        t1 = time.time()
        try:
            with telemetry.scope(tag):
                verdicts, lat = CFG[name](signals, events_by_id, ctx)
        except Skip as e:
            skipped[name] = str(e)
            print(f"    bỏ qua: {e}", flush=True)
            continue
        wall = time.time() - t1
        # adaptive dùng lại kết quả đa tác tử: cộng cả số gọi LLM của lượt đa tác tử (nếu lượt đó chạy riêng)
        tags = [tag] + (["bench-multi_agent"] if name == "adaptive" and "multi_agent" in results else [])
        rows, tot, fp_src, hard_rate = evaluate(signals, verdicts, labels, events_by_id, instances, hard_counts)
        nv = sum(1 for s in signals if verdicts[s.sid][0].is_attack and getattr(verdicts[s.sid][0], "verdict", "") == "needs_validation")
        pending = sum(1 for s in signals if verdicts[s.sid][1] == "pending")
        lats = [lat[s.sid] for s in signals]
        results[name] = {"tot": tot, "rows": rows, "fp_src": fp_src, "hard_rate": hard_rate, "nv": nv, "pending": pending, "wall": wall,
                         "lat_p50": pct(lats, 0.5), "lat_p95": pct(lats, 0.95), "tele": telemetry_stats(tags), "verdicts": verdicts}
        print(f"    xong trong {wall:.1f}s: P={tot['precision']:.2f} R={tot['recall']:.2f} FPR={tot['fpr']:.2f} cần xác minh={nv}", flush=True)

    write_report(ds, digest, events, instances, hard, hard_counts, signals, t_rule, results, skipped, ctx)


def _f(x, nd=2):
    return "–" if x is None else f"{x:.{nd}f}"


def write_report(ds, digest, events, instances, hard, hard_counts, signals, t_rule, results, skipped, ctx) -> None:
    mode = llm.mode
    n = len(signals)
    L = ["# So sánh cấu hình tác tử", "",
         f"- Thời điểm: {datetime.now():%d/%m/%Y %H:%M} · LLM: **{mode}** (mô hình thường {settings.llm_model}; mô hình lớn {settings.llm_model_large})",
         f"- Bộ log: `{ds.relative_to(HERE.parent) if ds.is_relative_to(HERE.parent) else ds}` (SHA-256 `{digest[:16]}…`): {len(events)} dòng, "
         f"{len(instances)} vụ tấn công, {len(hard)} ca khó; rule lọc ra {n} tín hiệu trong {t_rule:.2f}s",
         "- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.",
         "- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.",
         "- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.", ""]
    if mode == "fake":
        L += ["> **CẢNH BÁO: LLM GIẢ.** Bảng này chỉ để kiểm luồng của bộ đánh giá. KHÔNG dùng số này trong README, slide hay báo cáo.", ""]
    L += ["| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | "
          "Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, r in results.items():
        t, te = r["tot"], r["tele"]
        fci = wilson(t["fp"], t["benign_signals"])
        est = f" (ước lượng {te['estimated']}/{te['requests'] or 1})" if te["estimated"] else ""
        L.append(f"| {NAMES[name]} | {_f(t['precision'])} ({_f(t['p_ci'][0])}–{_f(t['p_ci'][1])}) | {_f(t['recall'])} ({_f(t['r_ci'][0])}–{_f(t['r_ci'][1])}) | "
                 f"{_f(t['f1'])} | {_f(t['fpr'])} ({_f(fci[0])}–{_f(fci[1])}) | {t['tp']} / {t['fp']} | {r['nv']}/{n} ({r['nv'] / n * 100:.0f}%) | "
                 f"{r['pending']} | {_f(r['lat_p50'], 3)} / {_f(r['lat_p95'], 3)} | {te['calls']} ({te['requests']}) | "
                 f"{te['prompt_tokens']:,} / {te['completion_tokens']:,}{est} | {_f(te['llm_p50'])} / {_f(te['llm_p95'])} |".replace(",", "."))
    for name, why in skipped.items():
        L.append(f"| {NAMES.get(name, name)} | bỏ qua: {why} | | | | | | | | | | |")
    if "adaptive" in results and ctx.get("adaptive_stats"):
        s = ctx["adaptive_stats"]
        L += ["", f"- Adaptive: điều tra {s.get('investigated', 0)} tín hiệu cần xác minh; kết luận tấn công {s.get('attack', 0)}, "
                  f"bình thường {s.get('benign', 0)}, chưa kết luận {s.get('undetermined', 0)}. Số gọi LLM của adaptive gồm cả phần đa tác tử."]
        det = ctx.get("adaptive_detail") or []
        if det:
            ta = sum(1 for d in det if d["conclusion"] == "attack" and d["truth"])
            fa = sum(1 for d in det if d["conclusion"] == "attack" and not d["truth"])
            tb = sum(1 for d in det if d["conclusion"] == "benign" and not d["truth"])
            fb = sum(1 for d in det if d["conclusion"] == "benign" and d["truth"])
            und = [d for d in det if d["conclusion"] == "undetermined"]
            secs = sorted(d["seconds"] for d in det)
            L += ["", "### Supervisor điều tra trên các ca cần xác minh", "",
                  "Chỉ kết luận đã chốt với độ tin cậy từ 0,6 mới đổi kết quả; còn lại giữ ở trạng thái cần chuyên viên xác minh.", "",
                  "| Kết luận của supervisor | Đúng | Sai |", "|---|---|---|",
                  f"| Tấn công | {ta} | {fa} (thật ra bình thường) |",
                  f"| Bình thường | {tb} | {fb} (thật ra là tấn công, bị loại nhầm) |",
                  f"| Chưa kết luận (vẫn chuyển chuyên viên) | {len(und)} ca: {sum(1 for d in und if d['truth'])} tấn công, {sum(1 for d in und if not d['truth'])} bình thường | |",
                  "",
                  f"- Mã bằng chứng bịa bị loại: {sum(d['dropped'] for d in det)} mã trên {sum(1 for d in det if d['dropped'])} ca. "
                  f"Số đếm không kiểm được bị gắn cờ: {sum(d['unverified'] for d in det)} trên {sum(1 for d in det if d['unverified'])} ca.",
                  f"- Thời gian mỗi ca: trung vị {secs[len(secs) // 2]:.1f} s, lớn nhất {secs[-1]:.1f} s.", "",
                  "| Rule | Thật | Mô hình kết luận | Trạng thái | Độ tin cậy | Số lượng / chất lượng / nhất quán / độ phủ | Dừng vì | Ghi chú |",
                  "|---|---|---|---|---|---|---|---|"]
            for d in det:
                pp = d.get("parts") or {}
                L.append(f"| {d['rule']} | {'tấn công' if d['truth'] else 'bình thường'} | {d['raw']} | {d['status']} | {d['confidence']} | "
                         f"{pp.get('quantity')} / {pp.get('quality')} / {pp.get('consistency')} / {pp.get('coverage')} | {d.get('stop', '')} | {d.get('notes', '')} |")
    L += ["", "## Recall theo loại tấn công (phát hiện / tổng)", "", "| Loại | " + " | ".join(NAMES[x] for x in results) + " |",
          "|---|" + "---|" * len(results)]
    types = sorted({k for r in results.values() for k in r["rows"]})
    for ty in types:
        L.append(f"| {ty} | " + " | ".join(f"{r['rows'][ty]['detected']}/{r['rows'][ty]['instances']}" for r in results.values()) + " |")
    L += ["", "## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)", "", "| Ca khó | Số ca | " + " | ".join(NAMES[x] for x in results) + " |",
          "|---|---|" + "---|" * len(results)]
    for k, c in sorted(hard_counts.items()):
        L.append(f"| {k} | {c} | " + " | ".join(str(r["fp_src"].get(k, 0)) for r in results.values()) + " |")
    L += ["", "## Số lần gọi LLM theo tác vụ", ""]
    for name, r in results.items():
        if r["tele"]["by_task"]:
            L.append(f"- {NAMES[name]}: " + ", ".join(f"{k}: {v}" for k, v in sorted(r["tele"]["by_task"].items()))
                     + f"; lỗi/không sẵn sàng {r['tele']['failed']}, sai schema {r['tele']['schema_error']}; tổng thời gian {r['wall']:.0f}s")
    L += ["", "Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác."]
    stem = ds.stem
    out = OUT / f"benchmark-{mode}-{stem}.md"
    out.write_text("\n".join(L) + "\n", encoding="utf-8")
    with open(OUT / f"benchmark-verdicts-{mode}-{stem}.jsonl", "w", encoding="utf-8") as fv:
        for name, r in results.items():
            for s in signals:
                v, st = r["verdicts"][s.sid]
                fv.write(json.dumps({"config": name, "sid": s.sid, "rule": s.rule, "status": st, "is_attack": v.is_attack,
                                     "verdict": getattr(v, "verdict", ""), "type": v.attack_type, "conf": v.confidence,
                                     "why": v.explanation_vi[:160]}, ensure_ascii=False) + "\n")
    print("\n".join(L))
    print(f"\nĐã ghi {out}")


if __name__ == "__main__":
    main()
