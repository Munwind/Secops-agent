"use client";
import { Fragment, useState } from "react";
import { api, fmtTime } from "@/lib/api";
import { Days, Err, Sev, useLoad } from "./ui";
import PatchFlow, { ExploitFlags, PATCH_STATE_VI, StateBadge } from "./PatchFlow";

export default function Vulns({ tick }: any) {
  const [sub, setSub] = useState<"exposure" | "intel" | "advisory">("exposure");
  return (
    <div>
      <div className="tabs">
        <button className={sub === "exposure" ? "active" : ""} onClick={() => setSub("exposure")}>Đánh trúng tài sản</button>
        <button className={sub === "intel" ? "active" : ""} onClick={() => setSub("intel")}>Threat Intel</button>
        <button className={sub === "advisory" ? "active" : ""} onClick={() => setSub("advisory")}>Đọc bản tin bảo mật</button>
      </div>
      {sub === "exposure" && <Exposure tick={tick} />}
      {sub === "intel" && <Intel />}
      {sub === "advisory" && <Advisory />}
    </div>
  );
}

const STATUS_VI: Record<string, [string, string]> = {
  open: ["Cần xử lý", "b-high"], in_progress: ["Đang vá", "b-accent"], accepted: ["Chấp nhận rủi ro", "b-gray"], resolved: ["Đã vá", "b-low"],
};

export function ExposureTable({ rows, onChange }: { rows: any[]; onChange?: () => void }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <div className="tablewrap">
      <table>
        <thead>
          <tr><th>Ưu tiên</th><th>Lỗ hổng</th><th>Thư viện</th><th>Tài sản</th><th>Hạn vá</th><th>Trạng thái</th></tr>
        </thead>
        <tbody>
          {rows.map((f) => {
            const p = f.patch;
            const zero = p ? p.exploit?.zero_day : !f.fixed_version;
            return (
              <Fragment key={f.id}>
                <tr className="click" onClick={() => setOpen(open === f.id ? null : f.id)}>
                  <td><b>{f.score}</b></td>
                  <td>
                    <div className="row"><b className="mono">{f.vuln_id}</b> {f.kev && <span className="badge b-kev">KEV</span>} <Sev s={f.severity} />
                      {p && <ExploitFlags e={p.exploit} />}
                      {f.exploit_seen && <span className="badge b-critical" title={`Phát hiện payload khai thác lúc ${fmtTime(f.exploit_seen)}`}>Đang bị dò khai thác</span>}</div>
                    <div className="muted" style={{ fontSize: 12.5, maxWidth: 420 }}>{(f.explanation || "").slice(0, 160)}</div>
                  </td>
                  <td className="mono">{f.package}<br />{f.version} → <b>{f.fixed_version || "chưa có bản vá"}</b></td>
                  <td style={{ fontSize: 12.5 }}>{f.title.slice(f.title.indexOf(" (", f.title.indexOf(f.version)) + 2, -1)}</td>
                  <td>
                    {zero ? <span className="badge b-high" title="0-day: không đặt hạn vá, theo dõi bản vá của hãng và dùng biện pháp tạm">Theo dõi bản vá hãng</span>
                      : p ? <><Days d={p.days_left} /><div className="muted" style={{ fontSize: 12 }}>{p.due ? new Date(p.due).toLocaleDateString("vi-VN") : ""}</div></>
                      : <><Days d={f.days_left} /><div className="muted" style={{ fontSize: 12 }}>{f.due_date ? new Date(f.due_date).toLocaleDateString("vi-VN") : ""}</div></>}
                  </td>
                  <td>
                    {p ? <StateBadge p={p} /> : STATUS_VI[f.status] && <span className={`badge ${STATUS_VI[f.status][1]}`}>{STATUS_VI[f.status][0]}</span>}
                    {p?.owner && <div className="muted" style={{ fontSize: 12 }}>{p.owner}</div>}
                    <div style={{ marginTop: 4 }}>{f.ai_status === "done" ? <span className="badge b-ai">Đã phân tích</span> : <span className="badge b-gray" title="Hướng xử lý sơ bộ, bản phân tích chi tiết sẽ cập nhật sau">sơ bộ</span>}</div>
                  </td>
                </tr>
                {open === f.id && (
                  <tr>
                    <td></td>
                    <td colSpan={5}>
                      <div className="card ai">
                        <div className="ai-label">HƯỚNG XỬ LÝ {f.ai_status === "done" ? "" : "(bản sơ bộ)"}</div>
                        <div style={{ whiteSpace: "pre-wrap" }}>{f.remediation}</div>
                        <div className="muted mt" style={{ fontSize: 12.5 }}>
                          CVSS {f.cvss ?? "?"} · Điểm = CVSS×6 + 20 (KEV) + 10 (Internet) + 10 (luồng thanh toán) · Hạn vá: KEV 7 ngày, nghiêm trọng 30 ngày, khẩn (nghiêm trọng kèm RCE, PoC hoặc KEV) tối đa 7 ngày (do đội đặt) · 0-day không đặt hạn
                        </div>
                        <PatchFlow fid={f.id} onChange={onChange} />
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const GROUPS: [string, string, string[]][] = [
  ["todo", "Cần xử lý", ["new", "escalated_mm"]],
  ["patching", "Đang vá", ["assigned", "dev_test", "wait_cr", "production", "wait_rescan"]],
  ["mitigated", "Biện pháp tạm", ["mitigated"]],
  ["accepted", "Chấp nhận rủi ro", ["risk_accepted"]],
  ["closed", "Đã đóng", ["closed"]],
  ["all", "Tất cả", []],
];

function SlaStrip({ s, onPick }: { s: any; onPick: (states: string) => void }) {
  if (!s) return null;
  const cell = (label: string, n: number, warn: boolean, states: string, title = "") => (
    <div className="stat" title={title} onClick={() => states && onPick(states)} style={{ cursor: states ? "pointer" : "default" }}>
      <div className="muted" style={{ fontSize: 12 }}>{label}</div>
      <div className="v" style={{ fontSize: 22, color: warn && n ? "var(--critical)" : undefined }}>{n}</div>
    </div>
  );
  const overdueBy = (s.by_state || []).filter((x: any) => x.overdue).map((x: any) => `${x.state_vi}: ${x.overdue}`).join(" · ");
  return (
    <div className="grid mt" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
      {cell("Quá hạn vá", s.overdue.length, true, "new,assigned,dev_test,wait_cr,production,wait_rescan", overdueBy ? `Theo trạng thái: ${overdueBy}` : "")}
      {cell("Chờ CR", s.wait_cr.length, false, "wait_cr")}
      {cell("Chờ quét lại", s.wait_rescan.length, false, "wait_rescan")}
      {cell("Chờ quản lý quyết", s.escalated_mm.length, true, "escalated_mm")}
      {cell("0-day theo dõi hãng", s.zero_day.length, false, "")}
      {cell("Hết hạn chấp nhận rủi ro", s.accept_expired.length, true, "risk_accepted")}
    </div>
  );
}

function Exposure({ tick }: any) {
  const [kev, setKev] = useState(false);
  const [g, setG] = useState("todo");
  const [custom, setCustom] = useState("");
  const states = custom || (GROUPS.find((x) => x[0] === g)?.[2] || []).join(",");
  const { data, err, reload } = useLoad<any>(`/api/vulns/board?state=${states}`, [tick, states]);
  const sla = useLoad<any>("/api/vulns/sla", [tick]);
  const rows = (data?.items || []).filter((f: any) => !kev || f.kev);
  const reloadAll = () => { reload(); sla.reload(); };
  const counts: Record<string, number> = data?.counts || {};
  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return (
    <div className="card">
      <div className="row between">
        <h2>Lỗ hổng đánh trúng tài sản ({rows.length})</h2>
        <label className="row" style={{ width: "auto" }}><input type="checkbox" style={{ width: "auto" }} checked={kev} onChange={(e) => setKev(e.target.checked)} /> Chỉ CISA KEV</label>
      </div>
      <p className="muted">So khớp chính xác tên thư viện và khoảng phiên bản bị ảnh hưởng. Bấm một dòng để xem cách xử lý và vòng đời vá: giao vá, Dev/Test, CR, Production, quét lại, đóng. Chỉ đóng được khi quét lại SBOM của tài sản không còn bản lỗi.</p>
      <p className="muted" style={{ fontSize: 12.5 }}>Mức nghiêm trọng theo thang CVSS v3.1 của FIRST (Thấp 0,1–3,9; Trung bình 4,0–6,9; Cao 7,0–8,9; Nghiêm trọng 9,0–10,0), không dùng thang riêng; ưu tiên cộng thêm bối cảnh khai thác: KEV, PoC công khai, RCE, 0-day.</p>
      <Err msg={sla.err} />
      <SlaStrip s={sla.data} onPick={setCustom} />
      <div className="tabs mt">
        {GROUPS.map(([k, v, sts]) => (
          <button key={k} className={!custom && g === k ? "active" : ""} onClick={() => { setCustom(""); setG(k); }}>
            {v} ({sts.length ? sts.reduce((a, s) => a + (counts[s] || 0), 0) : total})
          </button>
        ))}
        {custom && <button className="active" onClick={() => setCustom("")}>Lọc: {custom.split(",").map((s) => PATCH_STATE_VI[s]?.[0] || s).join(", ")} ×</button>}
      </div>
      <Err msg={err} />
      <ExposureTable rows={rows} onChange={reloadAll} />
    </div>
  );
}

function Intel() {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const { data, err } = useLoad<any>(`/api/vulns?q=${encodeURIComponent(query)}`, [query]);
  return (
    <div>
      <div className="card">
        <form className="row" onSubmit={(e) => { e.preventDefault(); setQuery(q); }}>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Tìm CVE, sản phẩm (vd: log4j, CVE-2024-3400)" style={{ maxWidth: 420 }} />
          <button type="submit">Tìm</button>
        </form>
        <Err msg={err} />
        <h2 className="mt">{query ? "Kết quả tìm" : "Lỗ hổng liên quan workspace"}</h2>
        <VulnList rows={data?.hits || []} />
      </div>
      <div className="card mt">
        <h2>CISA KEV mới nhất</h2>
        <VulnList rows={data?.latest_kev || []} />
      </div>
    </div>
  );
}

function VulnList({ rows }: { rows: any[] }) {
  return (
    <table>
      <tbody>
        {rows.map((v) => (
          <tr key={v.id}>
            <td style={{ width: 170 }}>
              <a className="mono" href={v.source_url} target="_blank" rel="noreferrer">{v.id}</a>
              <div className="row">{v.kev && <span className="badge b-kev">KEV {v.kev_date_added}</span>}{v.cvss && <span className="badge b-gray">CVSS {v.cvss}</span>}</div>
            </td>
            <td>
              <div><b>{v.kev_product || v.packages.join(", ")}</b> {v.title && <span className="muted">· {v.title.slice(0, 120)}</span>}</div>
              {v.summary_vi ? <div><span className="ai-label">Tóm tắt: </span>{v.summary_vi}</div> : <div className="muted" style={{ fontSize: 12.5 }}>{v.details.slice(0, 220)}</div>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const SAMPLE_ADV = "The Jakarta Multipart parser in Apache Struts 2 2.3.x before 2.3.32 and 2.5.x before 2.5.10.1 has incorrect exception handling and error-message generation during file-upload attempts, which allows remote attackers to execute arbitrary commands via a crafted Content-Type header.";

function Advisory() {
  const [text, setText] = useState(SAMPLE_ADV);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  async function go() {
    setBusy(true); setErr(""); setRes(null);
    try { setRes(await api("/api/intel/advisory", { method: "POST", json: { text } })); }
    catch (e: any) { setErr(e.message); }
    finally { setBusy(false); }
  }
  return (
    <div className="card ai">
      <h2>Phân tích bản tin bảo mật</h2>
      <p className="muted">Dán bản tin bảo mật (email nhà cung cấp, mô tả NVD, thông báo của hãng). Hệ thống trích sản phẩm, khoảng phiên bản bị ảnh hưởng, bản vá, điều kiện khai thác.</p>
      <textarea value={text} onChange={(e) => setText(e.target.value)} />
      <button className="primary mt" onClick={go} disabled={busy || text.length < 20}>{busy ? "Đang phân tích…" : "Phân tích"}</button>
      <Err msg={err} />
      {res && (
        <div className="mt">
          <div><b>Sản phẩm:</b> {res.vendor} {res.product} {res.package && <code>{res.package}</code>} {res.ecosystem && <span className="badge b-gray">{res.ecosystem}</span>}</div>
          <div><b>Khoảng bị ảnh hưởng:</b> {res.affected_ranges.map((r: any, i: number) => (
            <span key={i} className="badge b-high" style={{ marginRight: 4 }}>{r.introduced || "?"} → {r.fixed ? `< ${r.fixed}` : `≤ ${r.last_affected || "?"}`}</span>
          ))}</div>
          <div><b>Bản vá:</b> {res.fixed_versions.join(", ") || "-"}</div>
          {res.exploit_conditions && <div><b>Điều kiện khai thác:</b> {res.exploit_conditions}</div>}
          {res.summary_vi && <div><b>Tóm tắt:</b> {res.summary_vi}</div>}
        </div>
      )}
    </div>
  );
}
