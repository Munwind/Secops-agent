"use client";
import { useState } from "react";
import { Check, Minus } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { Err, useLoad } from "./ui";

function PermTable({ rows, cols }: { rows: any[]; cols: [string, string][] }) {
  return (
    <table className="mt">
      <thead><tr><th>Quyền</th>{cols.map(([k, v]) => <th key={k} style={{ textAlign: "center", width: 170 }}>{v}</th>)}</tr></thead>
      <tbody>
        {rows.map((p) => (
          <tr key={p.name}><td>{p.name}</td>
            {cols.map(([k]) => <td key={k} style={{ textAlign: "center" }}>{p[k] ? <Check size={16} color="var(--brand)" aria-label="được phép" /> : <Minus size={16} color="var(--muted)" aria-label="không được phép" />}</td>)}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ------------------------------------------------------------------ Hồ sơ cá nhân
export function Profile({ onChanged }: { onChanged: () => void }) {
  const { data, reload } = useLoad<any>("/api/profile");
  const [name, setName] = useState<string | null>(null);
  const [cur, setCur] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  if (!data) return <div className="muted">Đang tải…</div>;
  const shown = name ?? data.display_name;
  async function saveName() {
    setErr(""); setMsg("");
    try { await api("/api/profile", { method: "PUT", json: { display_name: shown } }); setMsg("Đã lưu tên hiển thị."); setName(null); reload(); onChanged(); }
    catch (e: any) { setErr(e.message); }
  }
  async function savePw() {
    setErr(""); setMsg("");
    if (pw !== pw2) { setErr("Hai lần nhập mật khẩu mới không khớp"); return; }
    try { await api("/api/profile/password", { method: "POST", json: { current_password: cur, new_password: pw } }); setMsg("Đã đổi mật khẩu."); setCur(""); setPw(""); setPw2(""); }
    catch (e: any) { setErr(e.message); }
  }
  return (
    <div>
      <div className="card">
        <h2>Thông tin tài khoản</h2>
        <table className="mt"><tbody>
          <tr><td style={{ width: 200 }} className="muted">Tên đăng nhập</td><td className="mono">{data.username}</td></tr>
          <tr><td className="muted">Tên hiển thị</td><td><b>{data.display_name}</b></td></tr>
          <tr><td className="muted">Vai trò</td><td><span className="badge b-brand">{data.role_vi}</span></td></tr>
          <tr><td className="muted">Email công ty</td><td>{data.email || <span className="muted">chưa có</span>}</td></tr>
          <tr><td className="muted">Đơn vị (workspace)</td><td>{data.workspace.name}</td></tr>
          <tr><td className="muted">Ngày tạo</td><td>{fmtTime(data.created_at)}</td></tr>
        </tbody></table>
        <label htmlFor="pf-name">Tên hiển thị</label>
        <div className="row"><input id="pf-name" value={shown} onChange={(e) => setName(e.target.value)} style={{ maxWidth: 320 }} />
          <button className="primary" onClick={saveName} disabled={shown.trim().length < 2 || shown === data.display_name}>Lưu</button></div>
      </div>
      <div className="card mt">
        <h2>Đổi mật khẩu</h2>
        <p className="muted" style={{ fontSize: 13 }}>Ít nhất 10 ký tự, có cả chữ và số. Tài khoản cấp sẵn cho bản demo đổi mật khẩu trong file cấu hình.</p>
        <label htmlFor="pf-cur">Mật khẩu hiện tại</label><input id="pf-cur" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} style={{ maxWidth: 320 }} />
        <label htmlFor="pf-new">Mật khẩu mới</label><input id="pf-new" type="password" autoComplete="new-password" value={pw} onChange={(e) => setPw(e.target.value)} style={{ maxWidth: 320 }} />
        <label htmlFor="pf-new2">Nhập lại mật khẩu mới</label><input id="pf-new2" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} style={{ maxWidth: 320 }} />
        <div className="mt"><button className="primary" onClick={savePw} disabled={!cur || pw.length < 10}>Đổi mật khẩu</button></div>
        <Err msg={err} />
        {msg && <p style={{ color: "var(--ok, #0a7a43)", fontSize: 13.5 }}>{msg}</p>}
      </div>
      <div className="card mt">
        <h2>Quyền của bạn</h2>
        <PermTable rows={data.permissions} cols={[["allowed", "Được phép"]]} />
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ Người dùng và phân quyền
export function Accounts() {
  const { data, reload } = useLoad<any>("/api/accounts");
  const [f, setF] = useState({ username: "", display_name: "", email: "", role: "analyst" });
  const [temp, setTemp] = useState<{ user: string; email: string; pw: string } | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  if (!data) return <div className="muted">Đang tải…</div>;
  const can = data.can_manage;
  async function run(fn: () => Promise<any>, ok: string) {
    setErr(""); setMsg("");
    try { await fn(); setMsg(ok); reload(); } catch (e: any) { setErr(e.message); }
  }
  const create = () => run(async () => { const r = await api("/api/accounts", { method: "POST", json: f }); setTemp({ user: r.username, email: r.email, pw: r.temp_password }); setF({ username: "", display_name: "", email: "", role: "analyst" }); }, "Đã tạo tài khoản.");
  const setRole = (a: any, role: string) => run(() => api(`/api/accounts/${a.id}`, { method: "PATCH", json: { role } }), `Đã đổi vai trò của ${a.username}.`);
  const remove = (a: any) => { if (window.confirm(`Xóa tài khoản ${a.username}? Người này sẽ không đăng nhập được nữa.`)) run(() => api(`/api/accounts/${a.id}`, { method: "DELETE" }), `Đã xóa ${a.username}.`); };
  return (
    <div>
      <div className="card">
        <h2>Người dùng ({data.accounts.length})</h2>
        <table className="mt">
          <thead><tr><th>Tên hiển thị</th><th>Tên đăng nhập</th><th>Email công ty</th><th>Vai trò</th><th>Ngày tạo</th>{can && <th />}</tr></thead>
          <tbody>
            {data.accounts.map((a: any) => (
              <tr key={a.id}>
                <td>{a.display_name} {a.is_me && <span className="badge b-gray">bạn</span>}</td>
                <td className="mono">{a.username}</td>
                <td>{a.email || <span className="muted">chưa có</span>}</td>
                <td>{can && !a.is_me
                  ? <select value={a.role} aria-label={`Vai trò của ${a.username}`} onChange={(e) => setRole(a, e.target.value)}>{Object.entries(data.roles).map(([k, v]) => <option key={k} value={k}>{v as string}</option>)}</select>
                  : <span className="badge b-brand">{a.role_vi}</span>}</td>
                <td>{fmtTime(a.created_at)}</td>
                {can && <td style={{ textAlign: "right" }}>{!a.is_me && <button className="small danger" onClick={() => remove(a)}>Xóa</button>}</td>}
              </tr>
            ))}
          </tbody>
        </table>
        <Err msg={err} />
        {msg && <p style={{ color: "var(--ok, #0a7a43)", fontSize: 13.5 }}>{msg}</p>}
      </div>
      {can && (
        <div className="card mt">
          <h2>Thêm người dùng</h2>
          <div className="row" style={{ alignItems: "flex-end", gap: 12 }}>
            <div><label htmlFor="ac-u">Tên đăng nhập</label><input id="ac-u" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} placeholder="vd: lan.nguyen" /></div>
            <div><label htmlFor="ac-n">Tên hiển thị</label><input id="ac-n" value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></div>
            <div><label htmlFor="ac-e">Email công ty</label><input id="ac-e" type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} placeholder="vd: lan.nguyen@congty.vn" style={{ minWidth: 240 }} /></div>
            <div><label htmlFor="ac-r">Vai trò</label><select id="ac-r" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{Object.entries(data.roles).map(([k, v]) => <option key={k} value={k}>{v as string}</option>)}</select></div>
            <button className="primary" onClick={create} disabled={f.username.length < 3 || f.display_name.trim().length < 2 || !/^\S+@\S+\.\S+$/.test(f.email)}>Tạo tài khoản</button>
          </div>
          <p className="muted" style={{ fontSize: 13 }}>Không cần đặt mật khẩu. Hệ thống sinh mật khẩu tạm cho người dùng mới, và họ tự đổi ở Hồ sơ cá nhân.</p>
          {temp && <div className="warnbox mt">Mật khẩu tạm của <b>{temp.user}</b> (chỉ hiện một lần): <code>{temp.pw}</code><br />Bản demo chưa nối máy chủ thư nên chưa tự gửi tới {temp.email}. Hãy chuyển mật khẩu này cho người dùng qua kênh an toàn.</div>}
        </div>
      )}
      <div className="card mt">
        <h2>Bảng phân quyền</h2>
        <p className="muted" style={{ fontSize: 13 }}>Máy chủ kiểm tra quyền ở từng thao tác. Giao diện chỉ ẩn các nút mà vai trò đó không dùng được.</p>
        <PermTable rows={data.permissions} cols={[["lead", data.roles.lead], ["analyst", data.roles.analyst]]} />
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ Cài đặt
export function Settings({ onChanged }: { onChanged: () => void }) {
  const { data, reload } = useLoad<any>("/api/settings");
  const [th, setTh] = useState<number | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  if (!data) return <div className="muted">Đang tải…</div>;
  const v = th ?? data.settings.alert_risk_threshold;
  async function save() {
    setErr(""); setMsg("");
    try { await api("/api/settings", { method: "PUT", json: { alert_risk_threshold: v } }); setMsg("Đã lưu cài đặt."); setTh(null); reload(); onChanged(); }
    catch (e: any) { setErr(e.message); }
  }
  const sys = data.system;
  return (
    <div>
      <div className="card">
        <h2>Thông báo sự cố</h2>
        <p className="muted" style={{ fontSize: 13 }}>Sự cố có điểm rủi ro từ mức này trở lên sẽ hiện thông báo ở góc màn hình. Sự cố thấp hơn vẫn nằm trong danh sách Sự cố.</p>
        <label htmlFor="st-th">Ngưỡng điểm rủi ro: <b>{v}</b>/100</label>
        <div className="row"><input id="st-th" type="range" min={30} max={100} step={5} value={v} disabled={!data.can_edit} onChange={(e) => setTh(Number(e.target.value))} style={{ width: 320 }} />
          {data.can_edit && <button className="primary" onClick={save} disabled={v === data.settings.alert_risk_threshold}>Lưu</button>}</div>
        {!data.can_edit && <p className="muted" style={{ fontSize: 13 }}>Chỉ trưởng nhóm ATTT đổi được cài đặt.</p>}
        <Err msg={err} />
        {msg && <p style={{ color: "var(--ok, #0a7a43)", fontSize: 13.5 }}>{msg}</p>}
      </div>
      <div className="card mt">
        <h2>Thông số hệ thống</h2>
        <p className="muted" style={{ fontSize: 13 }}>Các thông số này đặt trong file cấu hình của máy chủ, ở đây chỉ để xem.</p>
        <table className="mt"><tbody>
          <tr><td style={{ width: 320 }} className="muted">Mô hình ngôn ngữ</td><td className="mono">{sys.llm_mode === "fake" ? "LLM giả (chế độ kiểm thử)" : sys.llm_mode === "off" ? "đang tắt" : sys.llm_model}</td></tr>
          <tr><td className="muted">Chu kỳ chạy phát hiện trên log</td><td>{sys.detect_interval_s} giây</td></tr>
          <tr><td className="muted">Đồng bộ danh mục lỗ hổng (KEV, OSV)</td><td>{sys.intel_sync}</td></tr>
          <tr><td className="muted">Độ tin cậy tối thiểu để tác tử được loại một tín hiệu</td><td>{sys.benign_min_confidence}</td></tr>
        </tbody></table>
      </div>
    </div>
  );
}
