"use client";
import { useState } from "react";
import { api, API_BASE, fmtMoney, fmtTime } from "@/lib/api";
import { ExposureTable } from "./Vulns";
import { Err, useLoad } from "./ui";

const KIND_VI: Record<string, string> = { mobile_app: "ứng dụng di động", gateway: "cổng API", service: "dịch vụ", web: "web", web_admin: "web nội bộ", sdk: "SDK" };

// ------------------------------------------------------------------ Tài sản
export function Assets({ tick }: any) {
  const { data, err } = useLoad<any[]>("/api/assets", [tick]);
  return (
    <div className="card">
      <h2>Tài sản (SBOM)</h2>
      <p className="muted">Các dịch vụ và ứng dụng của ví cùng thư viện đang dùng (SBOM), gồm cả dự án bạn tải lên hoặc gửi qua API. Lỗ hổng được đối chiếu theo đúng phiên bản khai báo ở đây.</p>
      <Err msg={err} />
      <table>
        <thead><tr><th>Tài sản</th><th>Đặc điểm</th><th>Thành phần</th><th>Lỗ hổng</th></tr></thead>
        <tbody>
          {(data || []).map((a) => (
            <tr key={a.id}>
              <td><b>{a.name}</b><div className="muted" style={{ fontSize: 12 }}>{KIND_VI[a.kind] || a.kind} · {a.source === "sample" ? "khai báo sẵn" : a.source === "upload" ? "tải lên" : "API"}</div></td>
              <td>{a.internet_facing && <span className="badge b-high">Internet</span>} {a.payment_flow && <span className="badge b-accent">Luồng thanh toán</span>}</td>
              <td className="mono" style={{ fontSize: 12 }}>{a.components.slice(0, 6).map((c: any) => `${c.name}@${c.version}`).join(", ")}{a.components.length > 6 ? ` … (+${a.components.length - 6})` : ""}</td>
              <td><b>{a.findings}</b>{a.top_score ? <span className="muted"> · cao nhất {a.top_score}</span> : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ------------------------------------------------------------------ Tải dữ liệu
async function postForm(path: string, file: File | null, text: string, extra: Record<string, string> = {}) {
  const fd = new FormData();
  if (file) fd.append("file", file);
  else fd.append("text", text);
  Object.entries(extra).forEach(([k, v]) => fd.append(k, v));
  return api(path, { method: "POST", body: fd });
}

export function Uploads({ tick, openIncident }: any) {
  return (
    <div className="grid">
      <DepsUpload />
      <LogUpload openIncident={openIncident} />
      <div className="card" style={{ gridColumn: "1 / -1" }}><UploadHistory tick={tick} /></div>
    </div>
  );
}

function DepsUpload() {
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [name, setName] = useState("package.json");
  const [pay, setPay] = useState(true);
  const [res, setRes] = useState<any>(null);
  const [rows, setRows] = useState<any[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function go() {
    setBusy(true); setErr(""); setRes(null); setRows([]);
    try {
      const r = await postForm("/api/uploads/deps", file, text, { filename: file ? file.name : name, payment_flow: String(pay) });
      setRes(r);
      setRows(await api(`/api/findings?kind=exposure&upload_id=${r.upload_id}`));
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  return (
    <div className="card ai">
      <h2>File phụ thuộc của bạn</h2>
      <p className="muted">package.json, package-lock.json, requirements.txt, pom.xml, go.mod (tối đa 1 MB). Hệ thống tìm lỗ hổng đánh trúng, xếp ưu tiên, tính hạn vá và gợi ý cách xử lý.</p>
      <input type="file" accept=".json,.txt,.xml,.mod,.pom" onChange={(e) => setFile(e.target.files?.[0] || null)} />
      <label>Hoặc dán nội dung (tên file giúp nhận định dạng)</label>
      <input value={name} onChange={(e) => setName(e.target.value)} style={{ marginBottom: 6 }} />
      <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder='{"dependencies": {"lodash": "4.17.20"}}' />
      <label className="row" style={{ width: "auto" }}><input type="checkbox" style={{ width: "auto" }} checked={pay} onChange={(e) => setPay(e.target.checked)} /> Dự án nằm trong luồng thanh toán</label>
      <button className="primary mt" onClick={go} disabled={busy || (!file && !text.trim())}>{busy ? "Đang phân tích (tối đa ~60 giây)…" : "Phân tích"}</button>
      <Err msg={err} />
      {res && <div className="ok mt">{res.message}</div>}
      {rows.length > 0 && <div className="mt"><ExposureTable rows={rows} /></div>}
    </div>
  );
}

const STD = ["ts", "ip", "user", "endpoint", "method", "status", "result", "device", "event_type"];

function LogUpload({ openIncident }: any) {
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [res, setRes] = useState<any>(null);
  const [mapping, setMapping] = useState<any>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function go() {
    setBusy(true); setErr(""); setRes(null); setMapping(null);
    try {
      const r = await postForm("/api/uploads/logs", file, text, { filename: file ? file.name : "pasted.log" });
      setRes(r);
      if (r.status === "needs_confirmation") setMapping(r.mapping);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  async function confirm() {
    setBusy(true); setErr("");
    try {
      const r = await api(`/api/uploads/${res.upload_id}/confirm`, { method: "POST", json: { mapping } });
      setRes(r); setMapping(null);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  return (
    <div className="card ai">
      <h2>File log của bạn</h2>
      <p className="muted">JSON lines, log truy cập Nginx/Apache, CSV có tiêu đề (tối đa 5 MB hoặc 20.000 dòng). Định dạng khác: hệ thống tự nhận diện các cột và hỏi bạn xác nhận.</p>
      <input type="file" accept=".log,.txt,.json,.jsonl,.csv" onChange={(e) => setFile(e.target.files?.[0] || null)} />
      <label>Hoặc dán log</label>
      <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder='45.155.205.233 - - [20/Nov/2026:10:13:00 +0700] "POST /login HTTP/1.1" 401 512 "-" "python-requests/2.31"' />
      <button className="primary mt" onClick={go} disabled={busy || (!file && !text.trim())}>{busy ? "Đang phân tích…" : "Phân tích"}</button>
      <Err msg={err} />
      {mapping && (
        <div className="warnbox mt">
          <b>Hệ thống đề xuất cách đọc định dạng này, bạn kiểm tra giúp trước khi phân tích</b>
          <div className="muted">{mapping.note_vi}</div>
          <div className="row mt">Ký tự phân tách: <input style={{ width: 70 }} value={mapping.delimiter} onChange={(e) => setMapping({ ...mapping, delimiter: e.target.value })} /></div>
          <div className="grid g2 mt">
            {STD.map((f) => (
              <div key={f} className="row"><span style={{ width: 90 }}>{f}</span>
                <input style={{ width: 120 }} placeholder="cột số / khóa" value={mapping.fields[f] ?? ""} onChange={(e) => {
                  const v = e.target.value.trim();
                  const fields = { ...mapping.fields };
                  if (v === "") delete fields[f]; else fields[f] = /^\d+$/.test(v) ? Number(v) : v;
                  setMapping({ ...mapping, fields });
                }} /></div>
            ))}
          </div>
          {res?.preview?.length > 0 && (
            <div className="tablewrap mt"><table><thead><tr>{["ts", "ip", "user", "endpoint", "result"].map((h) => <th key={h}>{h}</th>)}</tr></thead>
              <tbody>{res.preview.slice(0, 5).map((p: any, i: number) => <tr key={i}>{["ts", "ip", "user", "endpoint", "result"].map((h) => <td key={h} className="mono">{String(p[h] ?? "")}</td>)}</tr>)}</tbody></table></div>
          )}
          <button className="primary mt" onClick={confirm} disabled={busy}>Xác nhận và phân tích</button>
        </div>
      )}
      {res && res.status === "done" && (
        <div className="ok mt">
          {res.message}
          {res.incidents?.map((id: number) => <button key={id} className="small" style={{ marginLeft: 6 }} onClick={() => openIncident(id)}>Mở sự cố #{id}</button>)}
        </div>
      )}
    </div>
  );
}

function UploadHistory({ tick }: any) {
  const { data } = useLoad<any[]>("/api/uploads", [tick]);
  return (
    <>
      <h2>Lịch sử tải lên</h2>
      <table><tbody>
        {(data || []).map((u) => (
          <tr key={u.id}><td className="mono">{fmtTime(u.created_at)}</td><td>{u.kind === "deps" ? "Phụ thuộc" : "Log"}</td><td><b>{u.filename}</b> <span className="badge b-gray">{u.format}</span></td><td>{u.message}</td></tr>
        ))}
      </tbody></table>
      {data && !data.length && <p className="muted">Chưa tải file nào. File mẫu: <code>samples/</code> trong mã nguồn.</p>}
    </>
  );
}

// ------------------------------------------------------------------ API key
export function ApiKeys() {
  const { data, reload } = useLoad<any[]>("/api/keys");
  const [newKey, setNewKey] = useState("");
  const [err, setErr] = useState("");
  const base = API_BASE || (typeof window !== "undefined" ? window.location.origin : "");
  async function create() {
    try { const r = await api("/api/keys", { method: "POST", json: { label: "giám khảo" } }); setNewKey(r.key); reload(); }
    catch (e: any) { setErr(e.message); }
  }
  async function revoke(id: number) {
    await api(`/api/keys/${id}`, { method: "DELETE" });
    reload();
  }
  const k = newKey || "<API_KEY>";
  const now = new Date().toISOString().slice(0, 19) + "Z";
  return (
    <div>
      <div className="card">
        <div className="row between"><h2>API key của workspace</h2><button className="primary lead-only" onClick={create}>Tạo API key</button></div>
        <Err msg={err} />
        {newKey && <div className="warnbox mt">Key mới (chỉ hiện một lần): <code>{newKey}</code></div>}
        <table className="mt"><tbody>
          {(data || []).map((x) => (
            <tr key={x.id}><td className="mono">{x.prefix}…</td><td>{x.label}</td><td>{fmtTime(x.created_at)}</td>
              <td>{x.revoked_at ? <span className="badge b-gray">đã thu hồi</span> : <button className="small danger lead-only" onClick={() => revoke(x.id)}>Thu hồi</button>}</td></tr>
          ))}
        </tbody></table>
      </div>
      <div className="card mt">
        <h2>Ví dụ gọi API</h2>
        <p className="muted">Tài liệu đầy đủ: <a href={`${base}/docs`} target="_blank" rel="noreferrer">{base}/docs</a> (OpenAPI). Giới hạn 60 request/phút/key; sai hoặc thiếu key trả 401.</p>
        <label>Gửi log (tối đa 1.000 dòng mỗi lần)</label>
        <pre>{`curl -X POST ${base}/api/v1/logs \\
  -H "X-API-Key: ${k}" -H "Content-Type: application/json" \\
  -d '{"logs":[${[1, 2, 3, 4, 5, 6].map((i) => `{"ts":"${now}","ip":"198.18.0.9","user":"shopuser${i}","endpoint":"/api/login","method":"POST","status":401}`).join(",")}]}'`}</pre>
        <label>Gửi SBOM</label>
        <pre>{`curl -X POST ${base}/api/v1/sbom -H "X-API-Key: ${k}" -H "Content-Type: application/json" \\
  -d '{"asset_name":"Shop API","payment_flow":true,"components":[{"name":"lodash","version":"4.17.20","ecosystem":"npm"}]}'`}</pre>
        <label>Lấy sự cố / phát hiện</label>
        <pre>{`curl ${base}/api/v1/incidents -H "X-API-Key: ${k}"
curl "${base}/api/v1/findings?kind=anomaly" -H "X-API-Key: ${k}"`}</pre>
      </div>
    </div>
  );
}

// ------------------------------------------------------------------ Khách hàng & merchant: trạng thái bảo vệ
export function CustomerBlock({ c }: { c: any }) {
  if (!c) return null;
  return (
    <div className="grid g3">
      <div>
        <h3>Tài khoản ví</h3>
        {!c.accounts.length && <p className="muted">Chưa tài khoản nào bị khóa, hủy phiên hay nhận cảnh báo.</p>}
        {c.accounts.map((a: any) => (
          <div key={a.username} className="note" style={{ marginBottom: 8 }}>
            <div className="row"><b className="mono">{a.username}</b>
              {a.locked ? <span className="badge b-critical">Đã khóa tạm</span> : <span className="badge b-low">Đang hoạt động</span>}
              {a.sessions_revoked && <span className="badge b-gray">Đã hủy phiên</span>}
              {a.notified > 0 ? <span className="badge b-ai">Đã nhận {a.notified} cảnh báo</span> : <span className="badge b-gray">Chưa cảnh báo</span>}
            </div>
            {a.last_message && <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>Khách thấy: “{a.last_message}”</div>}
          </div>
        ))}
      </div>
      <div>
        <h3>Merchant</h3>
        {!c.merchants.length && <p className="muted">Chưa merchant nào được báo.</p>}
        {c.merchants.map((m: any) => (
          <div key={m.code} className="note" style={{ marginBottom: 8 }}>
            <div className="row"><b>{m.name}</b> <span className="mono muted">{m.code}</span>
              {m.notified > 0 ? <span className="badge b-ai">Đã báo</span> : <span className="badge b-gray">Chưa báo</span>}</div>
            {m.last_message && <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>“{m.last_message}”</div>}
          </div>
        ))}
      </div>
      <div>
        <h3>IP</h3>
        {!c.ips.length && <p className="muted">Không có IP nào đang bị chặn.</p>}
        {c.ips.map((i: any) => (
          <div key={i.ip} className="row" style={{ marginBottom: 6 }}><span className="mono">{i.ip}</span>
            {i.blocked ? <span className="badge b-critical">Đang bị chặn</span> : <span className="badge b-gray">Chưa chặn</span>}</div>
        ))}
      </div>
    </div>
  );
}

export function Customers({ tick }: any) {
  const { data, err } = useLoad<any>("/api/customers/status", [tick]);
  return (
    <div className="card">
      <h2>Trạng thái bảo vệ khách hàng và merchant</h2>
      <p className="muted" style={{ fontSize: 13 }}>Các tài khoản ví, merchant và IP đang có biện pháp bảo vệ sau khi trưởng nhóm ATTT duyệt.</p>
      <Err msg={err} />
      {data && <CustomerBlock c={data} />}
    </div>
  );
}
