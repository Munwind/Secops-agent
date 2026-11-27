"use client";
// Kho IOC: danh sách có bộ lọc, thêm IOC riêng (Đội điều tra trở lên), trạng thái nguồn công khai, xuất CSV/STIX.
// Máy chủ mới là nơi kiểm tra quyền; giao diện chỉ ẩn nút với Đội giám sát.
import { useState } from "react";
import { API_BASE, api, fmtTime, getToken } from "@/lib/api";
import { isLead, tier } from "@/lib/session";
import { Err, useLoad } from "./ui";

const TYPES: [string, string][] = [
  ["", "Tự nhận dạng"], ["ip", "Địa chỉ IP"], ["cidr", "Dải IP (CIDR)"], ["domain", "Tên miền"], ["url", "URL"],
  ["sha256", "SHA256"], ["sha1", "SHA1"], ["md5", "MD5"], ["user_agent", "User-Agent"],
];
const SOURCE_VI: Record<string, string> = { feodo: "Feodo Tracker", sslbl: "SSL Blacklist", analyst: "Chuyên viên thêm", incident: "Từ sự cố" };

export default function Ioc({ tick }: any) {
  const [f, setF] = useState({ q: "", type: "", source: "", scope: "all", active: "true" });
  const [page, setPage] = useState(0);
  const limit = 50;
  const qs = new URLSearchParams({ ...f, limit: String(limit), offset: String(page * limit) }).toString();
  const { data, err, reload } = useLoad<any>(`/api/ioc?${qs}`, [tick]);
  const feeds = useLoad<any>("/api/ioc/feeds", [tick]);
  const [msg, setMsg] = useState("");
  const set = (k: string, v: string) => { setPage(0); setF({ ...f, [k]: v }); };
  const canEdit = tier() >= 2;

  async function remove(x: any) {
    if (!window.confirm(`Xóa IOC ${x.value}?`)) return;
    setMsg("");
    try { await api(`/api/ioc/${x.id}`, { method: "DELETE" }); reload(); feeds.reload(); } catch (e: any) { setMsg(e.message); }
  }

  async function exportAs(format: "csv" | "stix") {
    setMsg("");
    const p = new URLSearchParams({ format, q: f.q, type: f.type, source: f.source, scope: f.scope, active: f.active }).toString();
    const r = await fetch(`${API_BASE}/api/ioc/export?${p}`, { headers: { Authorization: `Bearer ${getToken()}` } });
    if (!r.ok) { setMsg("Không xuất được IOC"); return; }
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `ioc-${new Date().toISOString().slice(0, 10)}.${format === "csv" ? "csv" : "stix.json"}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function sync(offline: boolean) {
    setMsg("");
    try { await api(`/api/ioc/feeds/sync?offline=${offline}`, { method: "POST" }); feeds.reload(); reload(); } catch (e: any) { setMsg(e.message); }
  }

  const total = data?.total || 0;
  return (
    <div>
      <FeedStatus d={feeds.data} err={feeds.err} onSync={sync} />
      {canEdit && <AddForm onDone={() => { reload(); feeds.reload(); }} />}
      <div className="card mt">
        <div className="row between">
          <h2>Danh sách IOC</h2>
          <div className="row">
            <button className="small" onClick={() => exportAs("csv")}>Xuất CSV</button>
            <button className="small" onClick={() => exportAs("stix")}>Xuất STIX 2.1</button>
          </div>
        </div>
        <div className="row mt">
          <input aria-label="Tìm IOC" placeholder="Tìm theo giá trị hoặc mô tả" value={f.q} onChange={(e) => set("q", e.target.value)} style={{ flex: 1, minWidth: 220 }} />
          <select aria-label="Kiểu IOC" value={f.type} onChange={(e) => set("type", e.target.value)}>
            <option value="">Mọi kiểu</option>
            {TYPES.slice(1).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <select aria-label="Nguồn" value={f.source} onChange={(e) => set("source", e.target.value)}>
            <option value="">Mọi nguồn</option>
            {Object.entries(SOURCE_VI).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
          <select aria-label="Phạm vi" value={f.scope} onChange={(e) => set("scope", e.target.value)}>
            <option value="all">Chung và riêng</option>
            <option value="global">Nguồn công khai</option>
            <option value="workspace">Riêng workspace</option>
          </select>
          <select aria-label="Hiệu lực" value={f.active} onChange={(e) => set("active", e.target.value)}>
            <option value="true">Còn hiệu lực</option>
            <option value="false">Đã hết hạn</option>
            <option value="all">Tất cả</option>
          </select>
        </div>
        <Err msg={err || msg} />
        <div className="tablewrap mt">
          <table>
            <thead>
              <tr><th>Kiểu</th><th>Giá trị</th><th>Nguồn</th><th>Tin cậy</th><th>Nhãn</th><th>Lần cuối thấy</th><th>Hết hạn</th><th></th></tr>
            </thead>
            <tbody>
              {(data?.items || []).map((x: any) => (
                <tr key={x.id}>
                  <td>{x.type_vi}</td>
                  <td className="mono" style={{ wordBreak: "break-all", maxWidth: 360 }} title={x.description}>{x.value}</td>
                  <td>
                    <span className={`badge ${x.scope === "global" ? "b-gray" : "b-brand"}`}>{SOURCE_VI[x.source] || x.source}</span>
                    {x.incident_id && <div className="muted" style={{ fontSize: 12 }}>Sự cố #{x.incident_id}</div>}
                  </td>
                  <td>{x.confidence}</td>
                  <td>{(x.tags || []).map((t: string) => <span key={t} className="chip">{t}</span>)}</td>
                  <td className="muted">{fmtTime(x.last_seen)}</td>
                  <td>{x.active ? <span className="muted">{x.expires_at ? fmtTime(x.expires_at) : "Không"}</span> : <span className="badge b-gray">Đã hết hạn</span>}</td>
                  <td>{canEdit && x.scope === "workspace" && <button className="small danger" onClick={() => remove(x)}>Xóa</button>}</td>
                </tr>
              ))}
              {data && !data.items.length && <tr><td colSpan={8} className="muted">Không có IOC phù hợp bộ lọc.</td></tr>}
            </tbody>
          </table>
        </div>
        {total > limit && (
          <div className="row mt">
            <button className="small" disabled={page === 0} onClick={() => setPage(page - 1)}>Trang trước</button>
            <span className="muted">{page * limit + 1}–{Math.min(total, (page + 1) * limit)} / {total}</span>
            <button className="small" disabled={(page + 1) * limit >= total} onClick={() => setPage(page + 1)}>Trang sau</button>
          </div>
        )}
      </div>
    </div>
  );
}

function FeedStatus({ d, err, onSync }: { d: any; err: string; onSync: (offline: boolean) => void }) {
  return (
    <div className="card">
      <div className="row between">
        <h2>Nguồn IOC công khai</h2>
        {isLead() && (
          <div className="row">
            <button className="small lead-only" onClick={() => onSync(false)}>Đồng bộ ngay</button>
            <button className="small lead-only" onClick={() => onSync(true)}>Nạp bản chụp offline</button>
          </div>
        )}
      </div>
      <Err msg={err} />
      {d && (
        <div className="tablewrap mt">
          <table>
            <thead><tr><th>Nguồn</th><th>Giấy phép</th><th>Đồng bộ gần nhất</th><th>Dữ liệu</th><th>Còn hiệu lực / tổng</th><th>Lỗi</th></tr></thead>
            <tbody>
              {d.feeds.map((x: any) => (
                <tr key={x.feed}>
                  <td><a href={x.url} target="_blank" rel="noopener noreferrer">{x.name}</a></td>
                  <td><a href={x.terms} target="_blank" rel="noopener noreferrer">{x.license}</a></td>
                  <td className="muted">{fmtTime(x.last_sync)}</td>
                  <td>{x.source === "online" ? "Tải trực tuyến" : x.source === "snapshot" ? "Bản chụp trong repo" : "-"}</td>
                  <td>{x.active} / {x.total}</td>
                  <td>{x.error ? <span className="err">{x.error}</span> : <span className="muted">-</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {d && (
        <div className="muted mt" style={{ fontSize: 12.5 }}>
          IOC riêng của workspace còn hiệu lực: <b>{d.custom_active}</b>.{" "}
          {d.not_used.map((x: any) => `Không dùng ${x.name}: ${x.reason}`).join(" ")}
        </div>
      )}
    </div>
  );
}

function AddForm({ onDone }: { onDone: () => void }) {
  const [f, setF] = useState({ value: "", type: "", confidence: 70, tags: "", description: "", expires_days: "30" });
  const [msg, setMsg] = useState("");
  const [ok, setOk] = useState("");
  async function submit() {
    setMsg(""); setOk("");
    try {
      const r = await api("/api/ioc", {
        method: "POST",
        json: {
          value: f.value.trim(), type: f.type, confidence: Number(f.confidence), description: f.description,
          tags: f.tags.split(",").map((t) => t.trim()).filter(Boolean),
          expires_days: f.expires_days === "never" ? null : Number(f.expires_days),
        },
      });
      setOk(`${r.created ? "Đã thêm" : "Đã cập nhật"} IOC ${r.ioc.type_vi} ${r.ioc.value}.`);
      setF({ ...f, value: "", description: "" });
      onDone();
    } catch (e: any) { setMsg(e.message); }
  }
  return (
    <div className="card mt">
      <h2>Thêm IOC riêng của workspace</h2>
      <div className="muted" style={{ fontSize: 12.5 }}>Chỉ Đội điều tra trở lên. Mọi lần thêm, xóa được ghi nhật ký kiểm toán. Rule R-IOC so log với IOC còn hiệu lực.</div>
      <div className="row mt">
        <input aria-label="Giá trị IOC" placeholder="IP, dải CIDR, tên miền, URL, hash hoặc User-Agent" value={f.value}
          onChange={(e) => setF({ ...f, value: e.target.value })} style={{ flex: 2, minWidth: 260 }} />
        <select aria-label="Kiểu" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })}>
          {TYPES.map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <label className="muted" style={{ fontSize: 12.5 }}>Tin cậy
          <input type="number" min={0} max={100} value={f.confidence} onChange={(e) => setF({ ...f, confidence: Number(e.target.value) })} style={{ width: 70, marginLeft: 6 }} />
        </label>
        <select aria-label="Hết hạn" value={f.expires_days} onChange={(e) => setF({ ...f, expires_days: e.target.value })}>
          <option value="7">Hết hạn sau 7 ngày</option>
          <option value="30">Hết hạn sau 30 ngày</option>
          <option value="90">Hết hạn sau 90 ngày</option>
          <option value="365">Hết hạn sau 365 ngày</option>
          <option value="never">Không hết hạn</option>
        </select>
      </div>
      <div className="row mt">
        <input aria-label="Nhãn" placeholder="Nhãn, cách nhau bằng dấu phẩy (ví dụ: c2, phishing)" value={f.tags}
          onChange={(e) => setF({ ...f, tags: e.target.value })} style={{ flex: 1, minWidth: 200 }} />
        <input aria-label="Mô tả" placeholder="Mô tả, nguồn gốc" value={f.description}
          onChange={(e) => setF({ ...f, description: e.target.value })} style={{ flex: 2, minWidth: 220 }} />
        <button className="primary" disabled={!f.value.trim()} onClick={submit}>Thêm IOC</button>
      </div>
      <Err msg={msg} />
      {ok && <div className="note mt">{ok}</div>}
    </div>
  );
}
