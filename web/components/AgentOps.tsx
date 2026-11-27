"use client";
import { useEffect, useState } from "react";
import { Bot, MessagesSquare } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { Err } from "./ui";

const STATUS: Record<string, [string, string]> = {
  ok: ["thành công", "b-low"], ok_retry: ["thành công sau thử lại", "b-low"], cache: ["dùng lại kết quả", "b-gray"], fake: ["LLM giả", "b-gray"],
  schema_error: ["sai định dạng", "b-critical"], unavailable: ["mô hình không phản hồi", "b-critical"], error: ["lỗi", "b-critical"], busy: ["nhường quota", "b-medium"], circuit_open: ["ngắt mạch, không gọi", "b-critical"], off: ["tắt LLM", "b-gray"],
};
const ms = (v: number | null) => (v == null ? "–" : v >= 1000 ? `${(v / 1000).toFixed(1)} s` : `${Math.round(v)} ms`);
const pct = (v: number | null) => (v == null ? "–" : `${Math.round(v * 100)}%`);
const num = (v: number) => v.toLocaleString("vi-VN");

function Hourly({ rows }: { rows: { hour: string; ok: number; fail: number }[] }) {
  if (!rows.length) return <p className="muted">Chưa có lượt chạy nào trong khoảng này.</p>;
  const max = Math.max(...rows.map((r) => r.ok + r.fail), 1);
  const W = 640, H = 110, bw = Math.max(4, Math.min(28, W / rows.length - 4));
  return (
    <svg viewBox={`0 0 ${W} ${H + 18}`} style={{ width: "100%", maxWidth: W }} role="img" aria-label="Số lượt chạy theo giờ">
      {rows.map((r, i) => {
        const x = i * (W / rows.length) + 2, hOk = (r.ok / max) * H, hF = (r.fail / max) * H;
        const t = new Date(r.hour);
        return (
          <g key={r.hour}>
            <title>{`${t.getHours()}:00 · ${r.ok} thành công, ${r.fail} lỗi`}</title>
            <rect x={x} y={H - hOk - hF} width={bw} height={hOk} fill="var(--brand)" rx={2} />
            <rect x={x} y={H - hF} width={bw} height={hF} fill="var(--crit)" rx={2} />
            {(i % Math.ceil(rows.length / 8) === 0) && <text x={x} y={H + 14} fontSize={10} fill="currentColor" opacity={0.6}>{t.getHours()}h</text>}
          </g>
        );
      })}
    </svg>
  );
}

export default function AgentOps({ tick }: { tick: number }) {
  const [hours, setHours] = useState(24);
  const [d, setD] = useState<any>(null);
  const [fb, setFb] = useState<any>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    let live = true;
    const load = () => Promise.all([api(`/api/agents/activity?hours=${hours}`), api("/api/agents/feedback?days=30")])
      .then(([a, f]) => { if (live) { setD(a); setFb(f); setErr(""); } }).catch((e) => live && setErr(e.message));
    load();
    const t = setInterval(load, 5000);   // theo dõi gần thời gian thực
    return () => { live = false; clearInterval(t); };
  }, [hours, tick]);

  return (
    <div>
      <div className="card">
      <p className="muted">Mỗi lần một tác tử gọi mô hình hoặc gọi công cụ đều được ghi lại: tác tử nào, việc gì, kết quả, thời gian, số token. Số liệu tự làm mới 5 giây một lần.</p>
      <Err msg={err} />
      </div>
      {d && (
        <>
          <div className="grid g4 mt">
            <div className="card stat"><div className="v">{d.mode === "nvidia" ? "Mô hình thật" : d.mode === "fake" ? "LLM giả" : "Tắt LLM"}</div><div className="l">{d.mode === "fake" ? "không gọi mô hình thật" : d.model}{d.mode !== "fake" && d.model_large && d.model_large !== d.model ? ` · mô hình lớn: ${d.model_large}` : ""}</div></div>
            <div className="card stat"><div className="v">{num(d.totals.runs)}</div><div className="l">lượt chạy trong {d.hours} giờ</div></div>
            <div className="card stat"><div className="v">{num(d.totals.fail)}</div><div className="l">lượt lỗi (sai định dạng, mô hình không phản hồi)</div></div>
            <div className="card stat"><div className="v">{num(d.totals.tokens)}</div><div className="l">token{d.agents.some((a: any) => a.tokens_estimated) ? " (có phần ước lượng)" : ""}</div></div>
          </div>

          <div className="card mt">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2><Bot size={16} /> Theo tác tử</h2>
              <select value={hours} onChange={(e) => setHours(+e.target.value)} style={{ width: "auto" }}>
                {[[1, "1 giờ"], [6, "6 giờ"], [24, "24 giờ"], [168, "7 ngày"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
            <div style={{ overflowX: "auto" }}>
              <table>
                <thead><tr><th>Tác tử</th><th>Việc</th><th>Gọi mô hình</th><th>Gọi công cụ</th><th>Lỗi</th><th>Nhường quota</th><th>P50</th><th>P95</th><th>Token vào / ra</th>{d.price_configured && <th>Chi phí (USD)</th>}<th>Gần nhất</th></tr></thead>
                <tbody>
                  {d.agents.map((a: any) => (
                    <tr key={a.agent}>
                      <td><b>{a.agent}</b></td><td className="mono" style={{ fontSize: 12, maxWidth: 240 }}>{a.tasks.join(", ")}</td><td>{num(a.calls)}{a.cache ? <span className="muted"> ({a.cache} dùng lại)</span> : null}</td>
                      <td>{num(a.tool_calls)}</td><td>{a.fail ? <span className="badge b-critical" style={{ whiteSpace: "nowrap" }}>{a.fail} · {pct(a.error_rate)}</span> : "0"}</td><td>{a.busy || "0"}</td>
                      <td style={{ whiteSpace: "nowrap" }}>{ms(a.p50_ms)}</td><td style={{ whiteSpace: "nowrap" }}>{ms(a.p95_ms)}</td><td style={{ whiteSpace: "nowrap" }}>{num(a.prompt_tokens)} / {num(a.completion_tokens)}{a.tokens_estimated ? " *" : ""}</td>
                      {d.price_configured && <td>{a.cost_usd?.toFixed(4)}</td>}<td style={{ whiteSpace: "nowrap" }}>{a.last_at ? fmtTime(a.last_at) : "–"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="muted" style={{ fontSize: 12 }}>* Nhà cung cấp không trả số token cho lượt này nên hệ thống ước lượng theo độ dài văn bản (khoảng 4 ký tự một token).
              {!d.price_configured && " Chưa cấu hình đơn giá (LLM_PRICE_IN_PER_M, LLM_PRICE_OUT_PER_M) nên không hiện chi phí."}</p>
            <h4>Số lượt chạy theo giờ</h4>
            <Hourly rows={d.hourly} />
          </div>

          <div className="card mt">
            <h2>Lượt chạy gần nhất</h2>
            <div style={{ overflowX: "auto" }}>
              <table>
                <thead><tr><th>Thời điểm</th><th>Tác tử</th><th>Loại</th><th>Việc</th><th>Kết quả</th><th>Thời gian</th><th>Token</th><th>Đối tượng</th></tr></thead>
                <tbody>
                  {d.recent.map((r: any) => {
                    const [label, cls] = STATUS[r.status] || [r.status, "b-gray"];
                    return (
                      <tr key={r.id}>
                        <td className="mono">{fmtTime(r.ts)}</td><td>{r.agent}</td><td>{r.kind === "tool" ? "công cụ" : "mô hình"}</td>
                        <td className="mono">{r.task}{r.detail ? <div className="muted" style={{ fontSize: 12 }}>{r.detail}</div> : null}</td>
                        <td><span className={`badge ${cls}`}>{label}</span></td><td>{ms(r.latency_ms)}</td><td>{r.tokens ? num(r.tokens) + (r.tokens_estimated ? " *" : "") : "–"}</td>
                        <td className="mono">{r.ref || (r.system ? "hệ thống (dùng chung)" : "luồng phát hiện")}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {fb && (
        <div className="card mt">
          <h2><MessagesSquare size={16} /> Kết luận của tác tử so với quyết định của người (30 ngày)</h2>
          <p className="muted">Chuyên viên xác minh và chuyển lên hoặc trưởng nhóm duyệt thì tính là người xác nhận tấn công. Chuyên viên loại vì báo nhầm thì tính là tác tử kết luận sai.
            Đã có quyết định: {fb.decided}/{fb.incidents} sự cố; trưởng nhóm từ chối hành động: {fb.lead_rejected_actions}.</p>
          <div style={{ overflowX: "auto" }}>
            <table>
              <thead><tr><th>Tác tử</th><th>Kết luận</th><th>Số sự cố đã quyết</th><th>Người xác nhận tấn công</th><th>Người loại vì báo nhầm</th><th>Tỷ lệ khớp</th></tr></thead>
              <tbody>
                {fb.agents.map((a: any) => (
                  <tr key={a.verdict}><td>{a.agent}</td><td>{a.verdict}</td><td>{a.total}</td><td>{a.agreed}</td><td>{a.overturned}</td><td>{pct(a.agreement)}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          {fb.rules.length > 0 && (
            <>
              <h4>Theo luật phát hiện</h4>
              <div style={{ overflowX: "auto" }}>
                <table>
                  <thead><tr><th>Luật</th><th>Tấn công</th><th>Báo nhầm</th><th>Tỷ lệ báo nhầm</th><th>Gợi ý</th></tr></thead>
                  <tbody>{fb.rules.map((r: any) => <tr key={r.rule}><td className="mono">{r.rule}</td><td>{r.attack}</td><td>{r.benign}</td><td>{pct(r.fp_ratio)}</td><td style={{ fontSize: 12 }}>{r.suggestion || "–"}</td></tr>)}</tbody>
                </table>
              </div>
            </>
          )}
          {fb.top_reasons.length > 0 && (
            <>
              <h4>Lý do chuyên viên hay ghi khi loại hoặc từ chối</h4>
              <ul>{fb.top_reasons.map((r: any) => <li key={r.reason}>{r.reason} <span className="muted">· {r.count} lần</span></li>)}</ul>
              <p className="muted" style={{ fontSize: 12 }}>Các lý do này dùng để rà lại prompt và playbook. Hệ thống không tự đổi ngưỡng hay chính sách; mọi thay đổi phải chạy thử và được trưởng nhóm duyệt.</p>
            </>
          )}
        </div>
      )}
    </div>
  );
}
