"use client";
// Trợ lý điều tra: hỏi bằng tiếng Việt, trợ lý gọi công cụ chỉ đọc rồi trả lời kèm mã bằng chứng và nguồn tri thức.
import { useState } from "react";
import { Bot } from "lucide-react";
import { api } from "@/lib/api";
import { Err } from "./ui";
import { Cite, EvRef, ToolTrace } from "./Investigation";

const SAMPLES = ["IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?", "Tài khoản user0042 đang bị khóa không?", "Lỗ hổng CVE-2021-44228 có trên tài sản nào?"];
const SAMPLES_INC = ["Tóm tắt bằng chứng của sự cố này", "Soạn báo cáo ngắn cho sự cố này", "IP của sự cố này đã xuất hiện ở sự cố nào khác?"];

export default function Assistant({ incidentId }: { incidentId?: number }) {
  const [q, setQ] = useState("");
  const [d, setD] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function ask(text: string) {
    if (text.trim().length < 3) return;
    setQ(text); setBusy(true); setErr("");
    try {
      const body: any = { question: text.trim() };
      if (incidentId) body.incident_id = incidentId;
      setD(await api("/api/assistant/ask", { method: "POST", json: body }));
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }

  return (
    <div className="card mt">
      <h2 style={{ display: "flex", alignItems: "center", gap: 8 }}><Bot size={18} /> Trợ lý điều tra{incidentId ? ` · sự cố #${incidentId}` : ""}</h2>
      <form className="row" onSubmit={(e) => { e.preventDefault(); ask(q); }}>
        <input value={q} onChange={(e) => setQ(e.target.value)} maxLength={500} style={{ maxWidth: 560 }}
          placeholder={incidentId ? "Ví dụ: IP của sự cố này đã xuất hiện ở đâu?" : "Ví dụ: IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?"} />
        <button className="primary" disabled={busy || q.trim().length < 3}>{busy ? "Đang tra…" : "Hỏi"}</button>
      </form>
      <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
        <span className="muted" style={{ fontSize: 12.5 }}>Thử:</span>
        {(incidentId ? SAMPLES_INC : SAMPLES).map((s) => <button key={s} type="button" className="chip" onClick={() => ask(s)}>{s}</button>)}
      </div>
      <p className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>
        Trợ lý chỉ đọc dữ liệu của workspace này qua các công cụ cố định, không duyệt và không thực thi hành động. Mã bằng chứng trong câu trả lời đã được kiểm là có thật.
      </p>
      <Err msg={err} />
      {d && (
        <div className="mt">
          {d.note_vi && <div className="warnbox">{d.note_vi}</div>}
          <div className="card ai mt">
            <div className="ai-label">Trả lời{d.mode === "rule" ? " (kế hoạch tất định, mô hình không trả lời)" : ""}</div>
            <div style={{ whiteSpace: "pre-wrap" }}>{d.answer_vi}</div>
          </div>
          {!d.supported && <div className="err mt">Câu trả lời chưa có bằng chứng hợp lệ đi kèm, cần kiểm lại trên log trước khi dùng.</div>}
          {d.injection_suspected && <div className="err mt">Log liên quan chứa chuỗi giống câu lệnh nhắm vào mô hình ngôn ngữ; chuỗi đã được lược.</div>}
          {d.evidence?.length > 0 && (
            <div className="mt" style={{ fontSize: 13 }}>
              <span className="muted">Bằng chứng: </span>
              {d.evidence.map((e: any) => <EvRef key={e.id} e={e} />)}
            </div>
          )}
          {d.knowledge?.length > 0 && (
            <div className="row mt" style={{ gap: 4, flexWrap: "wrap" }}>
              <span className="muted" style={{ fontSize: 12.5 }}>Nguồn tri thức:</span>
              {d.knowledge.map((c: any) => <Cite key={c.id} c={c} />)}
            </div>
          )}
          {d.missing_info?.length > 0 && (
            <div className="note mt"><b>Còn thiếu</b><ul style={{ margin: "4px 0 0 18px", padding: 0 }}>{d.missing_info.map((m: string, k: number) => <li key={k}>{m}</li>)}</ul></div>
          )}
          {d.draft_report_vi && (
            <details className="mt" open>
              <summary><b>Báo cáo nháp</b> <span className="muted" style={{ fontSize: 13 }}>(chưa duyệt, người trực kiểm lại trước khi gửi)</span></summary>
              <textarea readOnly value={d.draft_report_vi} rows={8} style={{ width: "100%", marginTop: 6, fontSize: 13 }} />
            </details>
          )}
          {d.dropped_citations?.length > 0 && (
            <p className="muted" style={{ fontSize: 12.5, marginTop: 6 }}>Đã loại {d.dropped_citations.length} mã bằng chứng không tồn tại.</p>
          )}
          <details className="mt">
            <summary><b>Các lần gọi công cụ</b> <span className="muted" style={{ fontSize: 13 }}>({d.tool_calls.length} lần, {d.budget.used.rounds} vòng, {d.budget.used.seconds} giây)</span></summary>
            <div className="mt"><ToolTrace calls={d.tool_calls} /></div>
          </details>
        </div>
      )}
    </div>
  );
}
