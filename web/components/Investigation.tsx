"use client";
// Supervisor điều tra: chạy thêm vòng điều tra chỉ đọc cho một sự cố, hiện giả thuyết, bằng chứng đã kiểm, độ tin cậy và nguồn tri thức.
import { useEffect, useState } from "react";
import { SearchCheck } from "lucide-react";
import { api, ApiError, fmtTime } from "@/lib/api";
import { Err } from "./ui";

const TOOL_VI: Record<string, string> = {
  query_logs: "Lọc log", entity_history: "Lịch sử đối tượng", account_state: "Trạng thái tài khoản, IP", prevention_state: "Biện pháp đang bật",
  vuln_lookup: "Tra lỗ hổng", knowledge_search: "Tra kho tri thức", graph_neighbors: "Đồ thị đối tượng",
};
const CALL_VI: Record<string, [string, string]> = {
  ok: ["Đã chạy", "b-low"], rejected: ["Bị từ chối", "b-critical"], error: ["Lỗi", "b-high"], skipped: ["Bỏ qua (hết ngân sách)", "b-gray"],
};
const KIND_VI: Record<string, string> = { attack: "Tấn công", benign: "Bình thường", other: "Khác" };
const CONCL_VI: Record<string, string> = { attack: "Tấn công", benign: "Bình thường", undetermined: "Chưa kết luận" };
const STOP_VI: Record<string, string> = {
  done: "đủ độ tin cậy", rounds: "hết số vòng", tool_calls: "hết số lần gọi công cụ", time: "hết thời gian", tokens: "hết ngân sách token",
};
const SRC_VI: Record<string, string> = { llm: "mô hình", llm_large: "mô hình lớn", rule: "kế hoạch tất định", budget: "ngân sách" };

export function Cite({ c }: { c: { id: string; title: string; url: string } }) {
  return c.url?.startsWith("http")
    ? <a className="chip" href={c.url} target="_blank" rel="noreferrer" title={c.title}>{c.id}</a>
    : <span className="chip" title={`${c.title} (${c.url})`}>{c.id}</span>;
}

export function EvRef({ e }: { e: { id: string; kind: string; label: string } }) {
  return <span className="chip mono" title={e.label} style={{ fontSize: 12 }}>{e.id}</span>;
}

export function ToolTrace({ calls }: { calls: any[] }) {
  if (!calls?.length) return <p className="muted" style={{ fontSize: 13 }}>Không gọi công cụ nào.</p>;
  return (
    <div className="tablewrap">
      <table>
        <thead><tr><th>Vòng</th><th>Mã</th><th>Công cụ</th><th>Tham số</th><th>Kết quả</th></tr></thead>
        <tbody>
          {calls.map((t: any, k: number) => {
            const st = CALL_VI[t.status] || [t.status, "b-gray"];
            return (
              <tr key={k}>
                <td>{t.round}</td>
                <td className="mono">{t.id || "-"}</td>
                <td>{TOOL_VI[t.tool] || <span className="mono">{t.tool}</span>}{t.why_vi && <div className="muted" style={{ fontSize: 12 }}>{t.why_vi}</div>}</td>
                <td className="mono" style={{ fontSize: 12, wordBreak: "break-all", maxWidth: 280 }}>{JSON.stringify(t.args)}</td>
                <td><span className={`badge ${st[1]}`}>{st[0]}</span> <span style={{ fontSize: 12.5 }}>{t.summary_vi || t.error_vi}</span></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function Confidence({ c }: { c: any }) {
  const color = c.score >= c.threshold_high ? "var(--low)" : c.score >= c.threshold_low ? "var(--med)" : "var(--crit)";
  return (
    <div className="mt">
      <b>Độ tin cậy {Math.round(c.score * 100)}/100 ({c.level})</b>
      <span className="muted" style={{ fontSize: 12.5 }}> · do code tính từ bốn thành phần, dưới {Math.round(c.threshold_low * 100)} thì chuyển chuyên viên xác minh</span>
      <div className="riskbar"><i style={{ width: `${Math.round(c.score * 100)}%`, background: color }} /></div>
      <table className="mt">
        <tbody>
          {c.components.map((x: any) => (
            <tr key={x.key}>
              <td>{x.label_vi}<div className="muted" style={{ fontSize: 12 }}>{x.detail_vi}</div></td>
              <td className="mono" style={{ textAlign: "right", whiteSpace: "nowrap" }}>{x.value.toFixed(2)} × {x.weight}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Investigation({ incidentId }: { incidentId: number }) {
  const [d, setD] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    let live = true;
    setD(null); setErr("");
    api(`/api/incidents/${incidentId}/investigation`)
      .then((r) => { if (live) setD(r); })
      .catch((e: any) => { if (live && !(e instanceof ApiError && e.status === 404)) setErr(e.message); });
    return () => { live = false; };
  }, [incidentId]);

  // điều tra chạy nền: hỏi lại mỗi 2 giây tới khi xong hoặc lỗi
  const running = d?.state === "running";
  useEffect(() => {
    if (!running) return;
    let live = true;
    const t = setInterval(() => {
      api(`/api/incidents/${incidentId}/investigation`).then((r) => { if (live) setD(r); }).catch((e: any) => live && setErr(e.message));
    }, 2000);
    return () => { live = false; clearInterval(t); };
  }, [running, incidentId]);

  async function run() {
    setBusy(true); setErr("");
    try { setD(await api(`/api/incidents/${incidentId}/investigate`, { method: "POST" })); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  const prog = d?.progress || {};

  const used = d?.budget?.used, lim = d?.budget?.limits;
  return (
    <div className="card mt">
      <div className="row" style={{ justifyContent: "space-between" }}>
        <h2 style={{ display: "flex", alignItems: "center", gap: 8, margin: 0 }}><SearchCheck size={18} /> Điều tra thêm</h2>
        <button className="primary" onClick={run} disabled={busy || running}>{busy || running ? "Đang điều tra…" : d ? "Điều tra lại" : "Điều tra thêm"}</button>
      </div>
      <p className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>
        Supervisor điều tra chỉ đọc dữ liệu của workspace này, tối đa 3 vòng và 8 lần gọi công cụ. Không duyệt và không thực thi hành động.
        Mã bằng chứng không có thật bị loại trước khi hiển thị.
      </p>
      <Err msg={err} />
      {running && (
        <div className="note mt">
          <b>Đang điều tra</b>{prog.stage_vi ? ` · ${prog.stage_vi}` : ""}
          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
            {prog.rounds ?? 0}/{prog.max_rounds ?? 3} vòng · {prog.tool_calls ?? 0}/{prog.max_tool_calls ?? 8} lần gọi công cụ
            {prog.seconds != null ? ` · ${prog.seconds} giây` : ""}. Có thể rời trang, kết quả được lưu lại.
          </div>
        </div>
      )}
      {d?.state === "failed" && <div className="err mt"><b>Điều tra lỗi.</b> {d.error_vi || "Lần điều tra không hoàn tất."} Bấm Điều tra lại để chạy lần nữa.</div>}
      {d && !running && d.state !== "failed" && (
        <>
          <div className={d.status === "concluded" ? "ok mt" : "warnbox mt"}>
            <b>{d.status_vi}</b> · Kết luận: {CONCL_VI[d.conclusion] || d.conclusion}
            {d.escalated_to_large && <span className="badge b-gray" style={{ marginLeft: 6 }}>đã hỏi mô hình lớn</span>}
            {d.mode === "rule" && <span className="badge b-gray" style={{ marginLeft: 6 }}>kế hoạch tất định, mô hình không trả lời</span>}
            <div style={{ marginTop: 4 }}>{d.summary_vi}</div>
            <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
              {fmtTime(d.created_at)}{d.created_by ? ` · ${d.created_by}` : ""} · {used?.rounds}/{lim?.max_rounds} vòng · {used?.tool_calls}/{lim?.max_tool_calls} lần gọi công cụ
              · {used?.seconds} giây · khoảng {used?.tokens_estimated} token · dừng vì {STOP_VI[d.budget?.stop_reason] || d.budget?.stop_reason}
            </div>
          </div>
          {d.unverified_numbers?.length > 0 && (
            <div className="warnbox mt" style={{ fontSize: 13 }}>
              <b>Số đếm chưa kiểm được:</b> {d.unverified_numbers.map((u: any) => `${u.value}${u.context_vi ? ` (“${u.context_vi}”)` : ""}`).join(", ")}.
              Các số này không khớp số tổng hợp do code tính hay dữ liệu của sự cố; đừng dùng khi chưa kiểm lại.
            </div>
          )}
          {d.injection_suspected && (
            <div className="err mt">Log chứa chuỗi giống câu lệnh nhắm vào mô hình ngôn ngữ (<span className="mono">{d.injection_suspected}</span>); chuỗi đã được lược trước khi đưa cho mô hình.</div>
          )}
          {d.missing_info?.length > 0 && (
            <div className="note mt">
              <b>Thông tin còn thiếu</b>
              <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>{d.missing_info.map((m: string, k: number) => <li key={k}>{m}</li>)}</ul>
            </div>
          )}

          <h3 className="mt">Giả thuyết</h3>
          {d.hypotheses.map((h: any) => (
            <div key={h.id} className="note mt" style={h.id === d.leading_hypothesis ? { borderColor: "var(--brand)" } : undefined}>
              <div className="row" style={{ gap: 6 }}>
                <span className="mono">{h.id}</span>
                <span className={`badge ${h.kind === "attack" ? "b-high" : h.kind === "benign" ? "b-low" : "b-gray"}`}>{KIND_VI[h.kind] || h.kind}</span>
                <b>{h.label_vi}</b>
                {h.id === d.leading_hypothesis && <span className="badge b-brand">dẫn đầu</span>}
              </div>
              {h.assessment_vi && <div style={{ fontSize: 13, marginTop: 4 }}>{h.assessment_vi}</div>}
              <div style={{ fontSize: 12.5, marginTop: 6 }}>
                <span className="muted">Ủng hộ ({h.supporting.length}): </span>
                {h.supporting.length ? h.supporting.map((e: any) => <EvRef key={e.id} e={e} />) : <span className="muted">không có</span>}
              </div>
              <div style={{ fontSize: 12.5, marginTop: 4 }}>
                <span className="muted">Bác bỏ ({h.refuting.length}): </span>
                {h.refuting.length ? h.refuting.map((e: any) => <EvRef key={e.id} e={e} />) : <span className="muted">không có</span>}
              </div>
            </div>
          ))}
          {d.dropped_citations?.length > 0 && (
            <p className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>
              Đã loại {d.dropped_citations.length} mã bằng chứng không tồn tại: <span className="mono">{d.dropped_citations.slice(0, 8).map((x: any) => x.ref).join(", ")}</span>
              {d.dropped_hypotheses?.length ? ` · loại ${d.dropped_hypotheses.length} giả thuyết không còn bằng chứng` : ""}
            </p>
          )}

          <Confidence c={d.confidence} />

          {d.recommendations?.length > 0 && (
            <>
              <h3 className="mt">Khuyến nghị (gợi ý, hành động vẫn chờ trưởng nhóm duyệt)</h3>
              <ul style={{ margin: "4px 0 0 18px", padding: 0 }}>
                {d.recommendations.map((r: any, k: number) => (
                  <li key={k} style={{ marginBottom: 6 }}>
                    {r.text_vi}
                    <div className="row" style={{ gap: 4, marginTop: 2, flexWrap: "wrap" }}>
                      {r.citations.map((c: any) => <Cite key={c.id} c={c} />)}
                      {r.evidence?.map((e: any) => <EvRef key={e.id} e={e} />)}
                    </div>
                  </li>
                ))}
              </ul>
            </>
          )}
          {d.knowledge?.length > 0 && (
            <div className="row mt" style={{ gap: 4, flexWrap: "wrap" }}>
              <span className="muted" style={{ fontSize: 12.5 }}>Nguồn tri thức đã dùng:</span>
              {d.knowledge.map((c: any) => <Cite key={c.id} c={c} />)}
            </div>
          )}

          <details className="mt">
            <summary><b>Các vòng và lần gọi công cụ</b> <span className="muted" style={{ fontSize: 13 }}>({d.rounds.length} vòng, {d.tool_calls.length} lần gọi)</span></summary>
            <ol style={{ margin: "8px 0 8px 18px", padding: 0, fontSize: 13 }}>
              {d.rounds.map((r: any) => (
                <li key={r.n + r.source}>
                  {SRC_VI[r.source] || r.source}: {r.requested.length ? `xin ${r.requested.length} công cụ, chạy ${r.executed}` : "không gọi công cụ"}
                  {r.missing_info_vi?.length ? <span className="muted"> · thiếu: {r.missing_info_vi.join("; ")}</span> : null}
                  {r.note_vi && <span className="muted"> · {r.note_vi}</span>}
                </li>
              ))}
            </ol>
            <ToolTrace calls={d.tool_calls} />
          </details>
        </>
      )}
    </div>
  );
}
