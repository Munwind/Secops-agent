"use client";
import Assistant from "./Assistant";
import EvidenceGraph from "./EvidenceGraph";
import { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { Err, riskColor, Sev, TYPE_VI } from "./ui";
import LogAsk from "./LogAsk";

const KIND_VI: Record<string, string> = { ip: "Địa chỉ IP", user: "Tài khoản ví", account: "Số tài khoản nhận", merchant: "Merchant", other: "Chuỗi tìm kiếm" };
const EV_VI: Record<string, string> = { login: "Đăng nhập", balance: "Xem số dư", transfer: "Chuyển tiền", beneficiary_add: "Thêm người nhận",
  ipn: "IPN", order_view: "Xem giao dịch", other: "Khác", logout: "Đăng xuất", admin: "Quản trị" };

export function Pivot({ v, onPick }: { v: string; onPick: (v: string) => void }) {
  return <button className="chip mono" onClick={() => onPick(v)} title="Truy vết đối tượng này">{v}</button>;
}

// loại đối tượng của Truy vết -> loại nút trên đồ thị bằng chứng
const GRAPH_TYPE: Record<string, string> = { ip: "ip", user: "account", account: "recipient", merchant: "merchant" };

export default function Trace({ q0, openIncident }: { q0?: string; openIncident: (id: number) => void }) {
  const [q, setQ] = useState(q0 || "");
  const [d, setD] = useState<any>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [hist, setHist] = useState<string[]>([]);
  async function run(v: string) {
    if (v.trim().length < 3) return;
    setQ(v); setBusy(true); setErr("");
    try {
      setD(await api(`/api/trace?q=${encodeURIComponent(v.trim())}`));
      setHist((h) => [v.trim(), ...h.filter((x) => x !== v.trim())].slice(0, 6));
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  useEffect(() => { if (q0) run(q0); }, [q0]); // eslint-disable-line react-hooks/exhaustive-deps
  const rel = d?.related || {};
  return (
    <div>
      <div className="card">
        <form className="row" onSubmit={(e) => { e.preventDefault(); run(q); }}>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="IP, tài khoản ví, số tài khoản nhận hoặc mã merchant" style={{ maxWidth: 460 }} />
          <button className="primary" disabled={busy || q.trim().length < 3}><Search size={14} /> {busy ? "Đang truy vết…" : "Truy vết"}</button>
        </form>
        <p className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>Tìm mọi hoạt động của một đối tượng trên log còn giữ, các phát hiện và sự cố liên quan, rồi bấm vào đối tượng có liên hệ để lần tiếp.</p>
        {hist.length > 1 && <div className="row" style={{ gap: 6 }}><span className="muted" style={{ fontSize: 12.5 }}>Đã lần:</span>{hist.map((h) => <Pivot key={h} v={h} onPick={run} />)}</div>}
      </div>
      <LogAsk onPick={(v) => { run(v); window.scrollTo({ top: 0, behavior: "smooth" }); }} />
      <div className="mt"><Assistant /></div>
      <Err msg={err} />
      {d && (
        <>
          <div className="grid g4 mt">
            <div className="card stat"><div className="v" style={{ fontSize: 22 }}>{d.total.toLocaleString("vi-VN")}</div><div className="l">sự kiện của {KIND_VI[d.kind]} <b className="mono">{d.q}</b></div></div>
            <div className="card stat"><div className="v" style={{ fontSize: 22 }}>{d.incidents.length}</div><div className="l">sự cố liên quan</div></div>
            <div className="card stat"><div className="v" style={{ fontSize: 22, color: d.blocked ? "var(--high)" : undefined }}>{d.blocked}</div><div className="l">request bị lớp bảo vệ chặn · {d.fails} thất bại</div></div>
            <div className="card stat"><div className="v" style={{ fontSize: 15 }}>{d.first_seen ? `${fmtTime(d.first_seen)} → ${fmtTime(d.last_seen)}` : "–"}</div><div className="l">lần đầu → lần cuối thấy (log giữ {d.retention_days} ngày)</div></div>
          </div>
          {d.status.length > 0 && <div className="note mt">{d.status.join(" · ")}</div>}
          {GRAPH_TYPE[d.kind] && (
            <div className="mt"><EvidenceGraph key={`${d.kind}:${d.q}`} entityType={GRAPH_TYPE[d.kind]} entityValue={d.q} onOpenIncident={openIncident} /></div>
          )}
          <div className="grid g2 mt">
            <div className="card">
              <h2>Đối tượng có liên hệ</h2>
              {[["ips", "IP đã dùng / dùng chung"], ["users", "Tài khoản ví liên quan"], ["recipients", "Tài khoản được chuyển tiền tới (kể cả lần bị chặn)"], ["devices", "Thiết bị"]].map(([k, label]) => (
                (rel[k] || []).length > 0 && (
                  <div key={k} className="mt">
                    <div className="muted" style={{ fontSize: 12.5 }}>{label}</div>
                    <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>
                      {rel[k].map(([v, n]: [string, number]) => k === "devices"
                        ? <span key={v} className="chip">{v} <span className="muted">×{n}</span></span>
                        : <span key={v}><Pivot v={v} onPick={run} /> <span className="muted" style={{ fontSize: 12 }}>×{n}</span></span>)}
                    </div>
                  </div>
                )
              ))}
              {d.sessions > 0 && <div className="muted mt" style={{ fontSize: 12.5 }}>{d.sessions} phiên đăng nhập khác nhau</div>}
              <div className="mt">
                <div className="muted" style={{ fontSize: 12.5 }}>Theo loại sự kiện</div>
                <div className="row" style={{ gap: 6, flexWrap: "wrap" }}>{Object.entries(d.by_event).map(([k, n]: any) => <span key={k} className="chip">{EV_VI[k] || k} <b>{n}</b></span>)}</div>
              </div>
            </div>
            <div className="card">
              <h2>Sự cố và phát hiện</h2>
              {!d.incidents.length && !d.findings.length && <p className="muted">Chưa có sự cố hay phát hiện nào liên quan.</p>}
              {d.incidents.map((i: any) => (
                <button key={i.id} className="ov-inc click" onClick={() => openIncident(i.id)} style={{ width: "100%", marginBottom: 8 }}>
                  <span className="r" style={{ color: riskColor(i.risk) }}>{i.risk}</span>
                  <span className="b"><b>#{i.id} {i.title}</b><span className="muted" style={{ fontSize: 12 }}>{fmtTime(i.first_seen)} · {i.status === "open" ? "đang mở" : i.status === "dismissed" ? "đã bỏ qua" : "đã đóng"}</span></span>
                </button>
              ))}
              {d.findings.slice(0, 8).map((f: any) => (
                <div key={f.id} className="row" style={{ fontSize: 13, marginTop: 4 }}><Sev s={f.severity} /> <span className="mono muted">{f.rule_id}</span> {TYPE_VI[f.attack_type] || f.attack_type || "tín hiệu"} · {fmtTime(f.first_seen)}{f.status === "dismissed" && <span className="muted">(đánh giá là bình thường)</span>}</div>
              ))}
            </div>
          </div>
          <div className="card mt">
            <h2>Dòng thời gian ({d.timeline.length} sự kiện gần nhất)</h2>
            <div className="tablewrap">
              <table>
                <thead><tr><th>Thời điểm</th><th>Sự kiện</th><th>Tài khoản</th><th>IP</th><th>Endpoint</th><th>KQ</th></tr></thead>
                <tbody>
                  {[...d.timeline].reverse().map((r: any) => (
                    <tr key={r.id}>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(r.ts)}</td>
                      <td>{EV_VI[r.event_type] || r.event_type}{r.extra?.reason && <div className="muted" style={{ fontSize: 12 }}>{r.extra.reason}</div>}</td>
                      <td>{r.user && r.user !== d.q ? <Pivot v={r.user} onPick={run} /> : <span className="mono">{r.user}</span>}</td>
                      <td>{r.ip && r.ip !== d.q ? <Pivot v={r.ip} onPick={run} /> : <span className="mono">{r.ip}</span>}</td>
                      <td className="mono" style={{ fontSize: 12.5, wordBreak: "break-all" }}>{r.method} {r.endpoint}{r.extra?.to ? ` → ${r.extra.to}` : ""}</td>
                      <td>{r.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
