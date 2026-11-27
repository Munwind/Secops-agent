"use client";
import { useState } from "react";
import { MessageSquareText, Play } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { Err } from "./ui";

const EV: [string, string][] = [["login", "Đăng nhập"], ["balance", "Xem số dư"], ["transfer", "Chuyển tiền"], ["beneficiary_add", "Thêm người nhận"],
  ["ipn", "IPN"], ["order_view", "Xem giao dịch"], ["admin", "Quản trị"], ["other", "Khác"]];
const REASON: [string, string][] = [["", "(bất kỳ)"], ["bad_credentials", "sai mật khẩu"], ["otp_invalid", "nhập sai OTP"], ["step_up_otp_sent", "yêu cầu gửi OTP"],
  ["bad_signature", "IPN sai chữ ký"], ["virtual_patch", "bị vá ảo chặn"], ["login_throttled", "bị siết đăng nhập"], ["beneficiary_cooldown", "chờ với người nhận mới"],
  ["recipient_blocked", "tài khoản nhận bị chặn"], ["ip_blocked", "IP bị chặn"], ["locked", "tài khoản đang khóa"]];
const GROUP: [string, string][] = [["none", "không đếm"], ["ip", "theo IP"], ["user", "theo tài khoản"], ["event_type", "theo loại sự kiện"], ["endpoint", "theo endpoint"], ["status", "theo mã trả về"]];
const SAMPLES = ["IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?", "Các lần nhập sai OTP hôm nay", "IPN sai chữ ký trong 24 giờ qua", "Request bị trả 403 trong 30 phút, đếm theo endpoint"];
const SINCE: [number, string][] = [[15, "15 phút"], [30, "30 phút"], [60, "1 giờ"], [360, "6 giờ"], [1440, "24 giờ"], [10080, "7 ngày"], [43200, "30 ngày"]];

const list = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

export default function LogAsk({ onPick }: { onPick: (v: string) => void }) {
  const [q, setQ] = useState("");
  const [d, setD] = useState<any>(null);
  const [f, setF] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  async function ask(text: string) {
    if (text.trim().length < 3) return;
    setQ(text); setBusy(true); setErr("");
    try { const r = await api("/api/logs/ask", { method: "POST", json: { question: text.trim() } }); setD(r); setF(r.filter); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  async function rerun() {
    setBusy(true); setErr("");
    try { const r = await api("/api/logs/query", { method: "POST", json: f }); setD({ ...r, question: d?.question }); setF(r.filter); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  const set = (k: string, v: any) => setF((x: any) => ({ ...x, [k]: v }));
  const since = f ? (SINCE.some(([m]) => m === f.since_minutes) ? SINCE : [...SINCE, [f.since_minutes, `${f.since_minutes} phút`] as [number, string]]) : SINCE;

  return (
    <div className="card mt">
      <h2 style={{ display: "flex", alignItems: "center", gap: 8 }}><MessageSquareText size={18} /> Hỏi log bằng ngôn ngữ tự nhiên</h2>
      <form className="row" onSubmit={(e) => { e.preventDefault(); ask(q); }}>
        <input id="ask-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Ví dụ: IP nào đăng nhập sai nhiều nhất trong 1 giờ qua?" style={{ maxWidth: 560 }} />
        <button className="primary" disabled={busy || q.trim().length < 3}>{busy ? "Đang tìm…" : "Hỏi"}</button>
      </form>
      <div className="row" style={{ gap: 6, marginTop: 8 }}>
        <span className="muted" style={{ fontSize: 12.5 }}>Thử:</span>
        {SAMPLES.map((s) => <button key={s} type="button" className="chip" onClick={() => ask(s)}>{s}</button>)}
      </div>
      <p className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>
        Mô hình chỉ dịch câu hỏi thành bộ lọc bên dưới, không viết câu truy vấn và không đọc được dữ liệu của đơn vị khác. Kiểm tra bộ lọc, sửa nếu cần rồi bấm Chạy lại.
      </p>
      <Err msg={err} />
      {f && (
        <div className="ask-filter mt">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <b style={{ fontSize: 13.5 }}>Bộ lọc đã hiểu {d?.source === "rule" ? "(đọc theo từ khóa, mô hình không trả lời)" : d?.source === "manual" ? "(đã sửa tay)" : ""}</b>
            <button className="small primary" onClick={rerun} disabled={busy}><Play size={13} /> Chạy lại</button>
          </div>
          {f.explanation_vi && <p className="muted" style={{ fontSize: 13, margin: "4px 0 8px" }}>{f.explanation_vi}</p>}
          <div className="ask-grid">
            <label>Khoảng thời gian<select value={f.since_minutes} onChange={(e) => set("since_minutes", Number(e.target.value))}>{since.map(([m, l]) => <option key={m} value={m}>{l}</option>)}</select></label>
            <label>Kết quả<select value={f.result} onChange={(e) => set("result", e.target.value)}><option value="any">bất kỳ</option><option value="fail">thất bại</option><option value="success">thành công</option></select></label>
            <label>Lý do<select value={f.reason} onChange={(e) => set("reason", e.target.value)}>{REASON.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
            <label>Đếm<select value={f.group_by} onChange={(e) => set("group_by", e.target.value)}>{GROUP.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
            <label>IP<input value={f.ips.join(", ")} onChange={(e) => set("ips", list(e.target.value))} placeholder="để trống: mọi IP" /></label>
            <label>Tài khoản<input value={f.users.join(", ")} onChange={(e) => set("users", list(e.target.value))} placeholder="để trống: mọi tài khoản" /></label>
            <label>Mã trả về<input value={f.status_codes.join(", ")} onChange={(e) => set("status_codes", list(e.target.value).map(Number).filter((n) => n >= 100 && n <= 599))} placeholder="ví dụ 403" /></label>
            <label>Endpoint chứa<input value={f.endpoint_contains} onChange={(e) => set("endpoint_contains", e.target.value)} placeholder="ví dụ /admin" /></label>
          </div>
          <div className="row" style={{ gap: 6, marginTop: 8, flexWrap: "wrap" }}>
            <span className="muted" style={{ fontSize: 12.5 }}>Loại sự kiện:</span>
            {EV.map(([k, l]) => (
              <label key={k} className="chip" style={{ cursor: "pointer", gap: 4, display: "inline-flex", alignItems: "center" }}>
                <input type="checkbox" style={{ width: "auto" }} checked={f.event_types.includes(k)}
                  onChange={(e) => set("event_types", e.target.checked ? [...f.event_types, k] : f.event_types.filter((x: string) => x !== k))} />{l}
              </label>
            ))}
            <span className="muted" style={{ fontSize: 12 }}>(không chọn: mọi loại)</span>
          </div>
        </div>
      )}
      {d && (
        <div className="mt">
          <div className="muted" style={{ fontSize: 13 }}><b style={{ color: "var(--text)" }}>{d.total.toLocaleString("vi-VN")}</b> dòng khớp{d.truncated ? " (đã quét tối đa 20.000 dòng gần nhất)" : ""}</div>
          {d.groups.length > 0 && (
            <div className="row mt" style={{ gap: 6, flexWrap: "wrap" }}>
              {d.groups.map((g: any) => (f.group_by === "ip" || f.group_by === "user")
                ? <button key={g.key} className="chip mono" onClick={() => onPick(g.key)} title="Truy vết đối tượng này">{g.key} <b>{g.count}</b></button>
                : <span key={g.key} className="chip mono">{g.key} <b>{g.count}</b></span>)}
            </div>
          )}
          {d.rows.length > 0 && (
            <div className="tablewrap mt">
              <table>
                <thead><tr><th>Thời điểm</th><th>Sự kiện</th><th>Tài khoản</th><th>IP</th><th>Endpoint</th><th>Mã</th></tr></thead>
                <tbody>
                  {d.rows.map((r: any) => (
                    <tr key={r.id}>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(r.ts)}</td>
                      <td>{(EV.find(([k]) => k === r.event_type) || [0, r.event_type])[1]}{r.extra?.reason && <div className="muted" style={{ fontSize: 12 }}>{r.extra.reason}</div>}</td>
                      <td className="mono">{r.user}</td>
                      <td>{r.ip ? <button className="chip mono" onClick={() => onPick(r.ip)} title="Truy vết IP này">{r.ip}</button> : ""}</td>
                      <td className="mono" style={{ fontSize: 12.5, wordBreak: "break-all" }}>{r.method} {r.endpoint}</td>
                      <td>{r.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
