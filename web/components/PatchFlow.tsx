"use client";
// Vòng đời vá của một lỗ hổng: trạng thái, người phụ trách, CR, quét lại xác minh, không vá được + biện pháp tạm, chuyển quản lý.
// Máy chủ mới là nơi kiểm tra quyền; giao diện chỉ ẩn nút theo tier để đỡ bấm nhầm.
import { useEffect, useState } from "react";
import { api, fmtTime } from "@/lib/api";
import { tier } from "@/lib/session";
import { Err } from "./ui";

export const PATCH_STATE_VI: Record<string, [string, string]> = {
  new: ["Mới", "b-high"], assigned: ["Đã giao", "b-accent"], dev_test: ["Dev/Test", "b-accent"], wait_cr: ["Chờ CR", "b-accent"],
  production: ["Production", "b-accent"], wait_rescan: ["Chờ quét lại", "b-medium"], closed: ["Đã đóng", "b-low"],
  mitigated: ["Biện pháp tạm", "b-medium"], escalated_mm: ["Chờ quản lý quyết", "b-critical"], risk_accepted: ["Chấp nhận rủi ro", "b-gray"],
};
const MAIN = ["new", "assigned", "dev_test", "wait_cr", "production", "wait_rescan", "closed"];
const MIT_KINDS: [string, string, boolean][] = [
  ["virtual_patch", "Vá ảo (chặn payload ở lớp API)", true], ["ip_block", "Chặn IP nguồn tấn công", true],
  ["waf", "Rule WAF", false], ["ips", "Chữ ký IPS", false], ["firewall", "Rule tường lửa", false], ["endpoint", "Chính sách bảo mật endpoint", false],
];
const MIT_STATUS: Record<string, [string, string]> = {
  active: ["đã bật", "b-low"], pending_approval: ["chờ Quản lý ATTT bật", "b-high"], recorded: ["ghi nhận thủ công", "b-gray"],
};
const SCAN_VI: Record<string, string> = { fixed: "không còn bản lỗi", still_vulnerable: "vẫn còn bản lỗi", asset_missing: "không tìm thấy tài sản" };
const day = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const dVi = (s?: string | null) => (s ? new Date(s).toLocaleDateString("vi-VN") : "-");

export function ExploitFlags({ e }: { e: any }) {
  if (!e) return null;
  return (
    <>
      {e.urgent && <span className="badge b-critical" title="Nghiêm trọng kèm RCE, PoC hoặc KEV">Khẩn</span>}
      {e.rce && <span className="badge b-high" title={`Nhận diện ${e.rce_source}`}>RCE</span>}
      {e.poc && <a className="badge b-high" href={e.poc.url} target="_blank" rel="noreferrer" title={`Đánh dấu bởi ${e.poc.by}`}>PoC công khai</a>}
      {e.zero_day && <span className="badge b-critical" title="Hãng chưa có bản vá">0-day</span>}
    </>
  );
}

export function StateBadge({ p }: { p: any }) {
  const s = PATCH_STATE_VI[p?.state];
  return s ? <span className={`badge ${s[1]}`}>{s[0]}</span> : null;
}

export default function PatchFlow({ fid, onChange }: { fid: number; onChange?: () => void }) {
  const [f, setF] = useState<any>(null);
  const [tl, setTl] = useState<any[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState<"" | "assign" | "cr" | "back" | "cannot" | "mm" | "sbom" | "poc" | "reopen">("");
  const t = tier();

  async function load() {
    try {
      const [d, x] = await Promise.all([api(`/api/vulns/${fid}`), api(`/api/vulns/${fid}/timeline`)]);
      setF(d); setTl(x.events || []); setErr("");
    } catch (e: any) { setErr(e.message); }
  }
  useEffect(() => { load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [fid]);

  async function call(path: string, json?: any, body?: any) {
    setBusy(true); setErr("");
    try {
      await api(path, body ? { method: "POST", body } : { method: "POST", json: json ?? {} });
      setForm(""); await load(); onChange?.();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  const tr = (action: string, extra: any = {}) => call(`/api/vulns/${fid}/transition`, { action, ...extra });

  if (!f) return <div className="mt"><Err msg={err} />{!err && <span className="muted">Đang tải vòng đời vá…</span>}</div>;
  const p = f.patch, e = p.exploit, st = p.state;
  const pending = (p.mitigations || []).map((m: any, i: number) => [m, i]).filter(([m]: any) => m.status === "pending_approval");

  return (
    <div className="mt">
      <div className="ai-label">VÒNG ĐỜI VÁ</div>
      <div className="row" style={{ gap: 4, flexWrap: "wrap" }}>
        {MAIN.map((s, i) => (
          <span key={s} className={`badge ${s === st ? PATCH_STATE_VI[s][1] : "b-gray"}`} style={{ opacity: s === st ? 1 : 0.6 }}>
            {i + 1}. {PATCH_STATE_VI[s][0]}
          </span>
        ))}
        {!MAIN.includes(st) && <StateBadge p={p} />}
      </div>

      <div className="row mt" style={{ gap: 6 }}>
        {e.kev && <span className="badge b-kev">KEV {e.kev_date_added}</span>}
        <ExploitFlags e={e} />
        {e.exploit_seen && <span className="badge b-critical">Đang bị dò khai thác</span>}
      </div>

      <PriorityCard f={f} busy={busy} canAct={t >= 2}
        onSuggest={() => call(`/api/vulns/${fid}/score-suggest`)}
        onDecide={(accept: boolean) => call(`/api/vulns/${fid}/score-decision`, { accept })} />

      <div className="grid g2 mt" style={{ fontSize: 13 }}>
        <div>
          <div><b>App owner:</b> {p.owner || <span className="muted">chưa giao</span>}</div>
          <div><b>Hạn vá:</b> {p.vendor_watch ? <span>Không đặt hạn: theo dõi bản vá của hãng và dùng biện pháp tạm</span>
            : <>{dVi(p.due)} {p.overdue && <span className="badge b-critical">quá hạn</span>}</>}</div>
          {p.impact && <div><b>Ảnh hưởng vận hành:</b> {p.impact}</div>}
          {p.compat && <div><b>Tương thích:</b> {p.compat}</div>}
        </div>
        <div>
          {p.cr && <div><b>CR:</b> {p.cr.link ? <a href={p.cr.link} target="_blank" rel="noreferrer">{p.cr.id}</a> : p.cr.id} · cửa sổ {p.cr.window_start}{p.cr.window_end ? ` đến ${p.cr.window_end}` : ""}</div>}
          {p.last_scan && <div><b>Quét lại gần nhất:</b> {fmtTime(p.last_scan.at)}: {SCAN_VI[p.last_scan.result] || p.last_scan.result}{p.last_scan.version_found ? ` (đang chạy ${p.last_scan.version_found})` : ""}</div>}
          {st === "closed" && !p.verified && <div className="badge b-high">Đóng qua nút cũ, chưa quét lại xác minh</div>}
          {p.cannot_patch && <div><b>Không vá được:</b> {p.cannot_patch.reason_vi}. {p.cannot_patch.reason}</div>}
          {p.mm && p.mm.status === "decided" && <div><b>Quản lý quyết:</b> {p.mm.decision === "accept_risk" ? `chấp nhận rủi ro đến ${p.mm.until}` : "bắt buộc vá"}{p.mm.reason ? `. ${p.mm.reason}` : ""}{p.accept_expired && <span className="badge b-critical"> đã hết hạn</span>}</div>}
        </div>
      </div>

      {(p.mitigations || []).length > 0 && (
        <div className="note mt">
          <b>Biện pháp tạm</b>
          {p.mitigations.map((m: any, i: number) => (
            <div key={i} className="row" style={{ fontSize: 12.5 }}>
              <span>{m.kind_vi}{m.target ? `: ${m.target}` : ""}</span>
              <span className={`badge ${MIT_STATUS[m.status]?.[1] || "b-gray"}`}>{MIT_STATUS[m.status]?.[0] || m.status}</span>
              {m.owner && <span className="muted">phụ trách {m.owner}</span>}
              {m.evidence && <a href={m.evidence} target="_blank" rel="noreferrer">bằng chứng</a>}
              {m.status === "pending_approval" && t >= 3 && <button className="small primary" disabled={busy} onClick={() => call(`/api/vulns/${fid}/mitigations/${i}/apply`)}>Bật</button>}
            </div>
          ))}
        </div>
      )}
      {st === "escalated_mm" && <div className="warnbox mt" style={{ fontSize: 13 }}>Không vá được và chưa có biện pháp tạm: chờ Quản lý ATTT quyết chấp nhận rủi ro có thời hạn hoặc bắt buộc vá.</div>}
      {pending.length > 0 && t < 3 && <div className="muted mt" style={{ fontSize: 12.5 }}>Vá ảo và chặn IP chạy thật trên hệ thống mẫu nên cần Quản lý ATTT bật.</div>}

      <div className="row mt" style={{ gap: 6 }}>
        {t >= 2 && ["new", "mitigated", "assigned"].includes(st) && !e.zero_day && <button className="small primary" onClick={() => setForm(form === "assign" ? "" : "assign")}>{st === "assigned" ? "Giao lại" : "Giao vá"}</button>}
        {t >= 2 && st === "assigned" && <button className="small primary" disabled={busy} onClick={() => tr("start_dev")}>Bắt đầu Dev/Test</button>}
        {t >= 2 && st === "dev_test" && <button className="small primary" onClick={() => setForm(form === "cr" ? "" : "cr")}>Tạo change request</button>}
        {t >= 3 && st === "wait_cr" && <button className="small primary" disabled={busy} onClick={() => tr("deploy")}>CR đã duyệt, đã lên Production</button>}
        {t >= 2 && st === "production" && <button className="small primary" disabled={busy} onClick={() => tr("request_rescan")}>Yêu cầu quét lại</button>}
        {t >= 2 && st !== "closed" && <button className="small" disabled={busy} title="So khớp lại thư viện theo SBOM đang giữ của tài sản" onClick={() => call(`/api/vulns/${fid}/rescan`)}>Quét lại{st === "wait_rescan" ? " để đóng" : ""}</button>}
        {t >= 2 && f.asset_id && <button className="small" onClick={() => setForm(form === "sbom" ? "" : "sbom")}>Thay SBOM tài sản</button>}
        {t >= 2 && ["dev_test", "wait_cr", "production", "wait_rescan"].includes(st) && <button className="small" onClick={() => setForm(form === "back" ? "" : "back")}>Lùi bước</button>}
        {t >= 2 && !["closed", "risk_accepted"].includes(st) && <button className="small" onClick={() => setForm(form === "cannot" ? "" : "cannot")}>Không vá được</button>}
        {t >= 3 && st === "escalated_mm" && <button className="small primary" onClick={() => setForm(form === "mm" ? "" : "mm")}>Quyết định của quản lý</button>}
        {t >= 3 && ["closed", "risk_accepted", "mitigated"].includes(st) && <button className="small" onClick={() => setForm(form === "reopen" ? "" : "reopen")}>Mở lại</button>}
        <button className="small" onClick={() => setForm(form === "poc" ? "" : "poc")}>{e.poc ? "PoC" : "Đánh dấu PoC"}</button>
      </div>
      {e.zero_day && st !== "closed" && <div className="muted mt" style={{ fontSize: 12.5 }}>0-day: chưa giao vá được. Ghi biện pháp tạm (Không vá được, lý do "Hãng chưa có bản vá"); bấm Quét lại để kiểm tra hãng đã có bản vá chưa.</div>}

      {form === "assign" && <AssignForm busy={busy} due={p.due} onGo={(b) => tr("assign", b)} />}
      {form === "cr" && <CrForm busy={busy} onGo={(b) => tr("request_cr", b)} />}
      {form === "back" && <NoteForm busy={busy} ph="Lý do lùi bước (test lỗi, CR bị từ chối, rollback)" label="Lùi bước" onGo={(note) => tr("back", { note })} />}
      {form === "reopen" && <NoteForm busy={busy} ph="Lý do mở lại" label="Mở lại" onGo={(note) => tr("reopen", { note })} />}
      {form === "cannot" && <CannotForm busy={busy} zeroDay={e.zero_day} onGo={(b) => call(`/api/vulns/${fid}/cannot-patch`, b)} />}
      {form === "mm" && <MmForm busy={busy} kev={e.kev} onGo={(b) => call(`/api/vulns/${fid}/mm-decision`, b)} />}
      {form === "sbom" && <SbomForm busy={busy} onGo={(fd) => call(`/api/assets/${f.asset_id}/sbom`, undefined, fd)} />}
      {form === "poc" && <PocForm busy={busy} poc={e.poc} canClear={t >= 2} onGo={(b) => call(`/api/vulns/${fid}/poc`, b)} />}
      <Err msg={err} />

      <details className="mt">
        <summary className="muted" style={{ fontSize: 12.5, cursor: "pointer" }}>Dòng thời gian ({tl.length}) và ghi chú</summary>
        <div className="timeline mt">
          {tl.map((x, i) => (
            <div key={i} className="it" style={{ fontSize: 12.5 }}>
              <span className="muted">{fmtTime(x.ts)} · {x.actor || "-"}</span>
              {x.to && x.from !== x.to && <> · {PATCH_STATE_VI[x.from]?.[0] || x.from} → <b>{PATCH_STATE_VI[x.to]?.[0] || x.to}</b></>}
              <div>{x.note}</div>
            </div>
          ))}
        </div>
        <NoteForm busy={busy} ph="Ghi chú (ai cũng ghi được)" label="Ghi chú" onGo={(note) => tr("note", { note })} />
      </details>
    </div>
  );
}

function NoteForm({ busy, ph, label, onGo }: { busy: boolean; ph: string; label: string; onGo: (n: string) => void }) {
  const [n, setN] = useState("");
  return (
    <div className="row mt">
      <input value={n} onChange={(e) => setN(e.target.value)} placeholder={ph} style={{ flex: 1, minWidth: 240 }} />
      <button className="small primary" disabled={busy || n.trim().length < 3} onClick={() => onGo(n)}>{label}</button>
    </div>
  );
}

function AssignForm({ busy, due, onGo }: { busy: boolean; due?: string | null; onGo: (b: any) => void }) {
  const [owner, setOwner] = useState(""); const [d, setD] = useState((due || "").slice(0, 10));
  const [impact, setImpact] = useState(""); const [compat, setCompat] = useState("");
  return (
    <div className="note mt">
      <div className="row">
        <input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="App owner (người/nhóm phụ trách ứng dụng)" style={{ flex: 1, minWidth: 220 }} />
        <input type="date" value={d} onChange={(e) => setD(e.target.value)} style={{ width: 170 }} title="Để trống: hạn theo chính sách. Muộn hơn chính sách cần Quản lý ATTT" />
      </div>
      <div className="row mt">
        <input value={impact} onChange={(e) => setImpact(e.target.value)} placeholder="Ảnh hưởng vận hành (downtime, khởi động lại…)" style={{ flex: 1, minWidth: 220 }} />
        <input value={compat} onChange={(e) => setCompat(e.target.value)} placeholder="Ghi chú tương thích" style={{ flex: 1, minWidth: 220 }} />
        <button className="small primary" disabled={busy || owner.trim().length < 2} onClick={() => onGo({ owner, due: d, impact, compat })}>Giao</button>
      </div>
    </div>
  );
}

function CrForm({ busy, onGo }: { busy: boolean; onGo: (b: any) => void }) {
  const [id, setId] = useState(""); const [link, setLink] = useState("");
  const [ws, setWs] = useState(day(1)); const [we, setWe] = useState("");
  return (
    <div className="row note mt">
      <input value={id} onChange={(e) => setId(e.target.value)} placeholder="Mã CR" style={{ width: 140 }} />
      <input value={link} onChange={(e) => setLink(e.target.value)} placeholder="Link CR (https://…)" style={{ flex: 1, minWidth: 200 }} />
      <label className="muted" style={{ fontSize: 12 }}>Cửa sổ</label>
      <input type="date" value={ws} onChange={(e) => setWs(e.target.value)} style={{ width: 160 }} />
      <input type="date" value={we} onChange={(e) => setWe(e.target.value)} style={{ width: 160 }} />
      <button className="small primary" disabled={busy || id.trim().length < 2} onClick={() => onGo({ cr_id: id, cr_link: link, window_start: ws, window_end: we })}>Chờ CR</button>
    </div>
  );
}

function CannotForm({ busy, zeroDay, onGo }: { busy: boolean; zeroDay: boolean; onGo: (b: any) => void }) {
  const [code, setCode] = useState(zeroDay ? "no_fix" : "incompatible");
  const [reason, setReason] = useState("");
  const [sel, setSel] = useState<Record<string, any>>({});
  const toggle = (k: string) => setSel((s) => { const n = { ...s }; if (n[k]) delete n[k]; else n[k] = { kind: k, target: "", owner: "", evidence: "" }; return n; });
  const upd = (k: string, field: string, v: string) => setSel((s) => ({ ...s, [k]: { ...s[k], [field]: v } }));
  const chosen = Object.values(sel);
  return (
    <div className="warnbox mt" style={{ fontSize: 13 }}>
      <div className="row">
        <select value={code} onChange={(e) => setCode(e.target.value)} style={{ width: 200 }}>
          <option value="incompatible">Không tương thích</option><option value="no_fix">Hãng chưa có bản vá</option><option value="business">Lý do nghiệp vụ</option>
        </select>
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Lý do cụ thể (bắt buộc)" style={{ flex: 1, minWidth: 240 }} />
      </div>
      <div className="mt"><b>Biện pháp tạm</b> <span className="muted">Trên hệ thống mẫu chỉ vá ảo (Log4Shell, Spring4Shell) và chặn IP chạy thật, cần Quản lý ATTT bật. WAF, IPS, tường lửa, endpoint chỉ được ghi nhận: cần người phụ trách và link bằng chứng.</span></div>
      {MIT_KINDS.map(([k, vi, exec]) => (
        <div key={k} className="row" style={{ marginTop: 4 }}>
          <label className="row" style={{ width: 260 }}><input type="checkbox" style={{ width: "auto" }} checked={!!sel[k]} onChange={() => toggle(k)} /> {vi} {exec ? <span className="badge b-ai">chạy thật</span> : <span className="badge b-gray">ghi nhận</span>}</label>
          {sel[k] && k === "ip_block" && <input value={sel[k].target} onChange={(e) => upd(k, "target", e.target.value)} placeholder="IP, cách nhau dấu phẩy" style={{ flex: 1, minWidth: 200 }} />}
          {sel[k] && !exec && <>
            <input value={sel[k].owner} onChange={(e) => upd(k, "owner", e.target.value)} placeholder="Người phụ trách" style={{ width: 160 }} />
            <input value={sel[k].evidence} onChange={(e) => upd(k, "evidence", e.target.value)} placeholder="Link bằng chứng https://…" style={{ flex: 1, minWidth: 180 }} />
            <input value={sel[k].target} onChange={(e) => upd(k, "target", e.target.value)} placeholder="Mô tả rule" style={{ width: 160 }} />
          </>}
        </div>
      ))}
      {chosen.length === 0 && <div className="err mt">Không chọn biện pháp nào: mục sẽ chuyển Quản lý ATTT quyết chấp nhận rủi ro hoặc bắt buộc vá.</div>}
      <button className="small primary mt" disabled={busy || reason.trim().length < 5} onClick={() => onGo({ reason_code: code, reason, mitigations: chosen })}>
        {chosen.length ? "Ghi lý do và biện pháp tạm" : "Chuyển quản lý quyết"}
      </button>
    </div>
  );
}

function MmForm({ busy, kev, onGo }: { busy: boolean; kev: boolean; onGo: (b: any) => void }) {
  const [dec, setDec] = useState("accept_risk"); const [reason, setReason] = useState("");
  const [until, setUntil] = useState(day(kev ? 14 : 30)); const [owner, setOwner] = useState(""); const [due, setDue] = useState("");
  return (
    <div className="warnbox mt" style={{ fontSize: 13 }}>
      <div className="row">
        <select value={dec} onChange={(e) => setDec(e.target.value)} style={{ width: 220 }}>
          <option value="accept_risk">Chấp nhận rủi ro có thời hạn</option><option value="force_patch">Bắt buộc vá</option>
        </select>
        <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Lý do" style={{ flex: 1, minWidth: 220 }} />
      </div>
      <div className="row mt">
        {dec === "accept_risk" ? <>
          <input type="date" value={until} onChange={(e) => setUntil(e.target.value)} style={{ width: 170 }} />
          <span className="muted">{kev ? "KEV: tối đa 30 ngày" : "Tối đa 90 ngày"}</span>
        </> : <>
          <input value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="App owner" style={{ width: 220 }} />
          <input type="date" value={due} onChange={(e) => setDue(e.target.value)} style={{ width: 170 }} />
        </>}
        <button className="small primary" disabled={busy || (dec === "accept_risk" ? reason.trim().length < 5 : owner.trim().length < 2)}
          onClick={() => onGo({ decision: dec, reason, until, owner, due })}>Ghi quyết định</button>
      </div>
    </div>
  );
}

function SbomForm({ busy, onGo }: { busy: boolean; onGo: (fd: FormData) => void }) {
  const [file, setFile] = useState<File | null>(null); const [text, setText] = useState(""); const [name, setName] = useState("pom.xml");
  function go() {
    const fd = new FormData();
    if (file) fd.append("file", file); else { fd.append("text", text); fd.append("filename", name); }
    onGo(fd);
  }
  return (
    <div className="note mt" style={{ fontSize: 13 }}>
      <div className="muted">Thay danh sách thư viện của tài sản (package.json, package-lock.json, requirements.txt, pom.xml, go.mod). Sau đó bấm Quét lại để xác minh.</div>
      <div className="row mt">
        <input type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} style={{ width: 260 }} />
        {!file && <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Tên file" style={{ width: 160 }} />}
      </div>
      {!file && <textarea className="mt" value={text} onChange={(e) => setText(e.target.value)} placeholder="Hoặc dán nội dung file" />}
      <button className="small primary mt" disabled={busy || (!file && text.trim().length < 5)} onClick={go}>Thay SBOM</button>
    </div>
  );
}

function PocForm({ busy, poc, canClear, onGo }: { busy: boolean; poc: any; canClear: boolean; onGo: (b: any) => void }) {
  const [url, setUrl] = useState(poc?.url || ""); const [note, setNote] = useState("");
  return (
    <div className="row note mt">
      <span className="muted" style={{ fontSize: 12.5 }}>Dữ liệu KEV/OSV không có trường PoC tin cậy: chuyên viên đánh dấu tay kèm link nguồn.</span>
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://… (link PoC)" style={{ flex: 1, minWidth: 220 }} />
      <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Ghi chú" style={{ width: 180 }} />
      <button className="small primary" disabled={busy || !/^https?:\/\//.test(url)} onClick={() => onGo({ url, note })}>Lưu</button>
      {poc && canClear && <button className="small" disabled={busy} onClick={() => onGo({ url: "", note: "Bỏ đánh dấu" })}>Bỏ đánh dấu</button>}
    </div>
  );
}


// Điểm ưu tiên: bảng cách tính do code tính; gợi ý chỉnh điểm của tác tử chỉ có hiệu lực khi Đội điều tra hoặc Quản lý ATTT chấp nhận
function PriorityCard({ f, busy, canAct, onSuggest, onDecide }: { f: any; busy: boolean; canAct: boolean; onSuggest: () => void; onDecide: (a: boolean) => void }) {
  const pr = f.priority, ai = f.ai_score;
  if (!pr) return null;
  const AI_VI: Record<string, string> = { pending: "chờ Đội điều tra hoặc Quản lý ATTT quyết định", accepted: "đã chấp nhận", rejected: "đã bác", no_change: "không đề nghị chỉnh", unavailable: "mô hình không trả lời" };
  return (
    <div className="mt" style={{ border: "1px solid var(--border)", borderRadius: 10, padding: "10px 12px", fontSize: 13 }}>
      <div className="row" style={{ justifyContent: "space-between" }}>
        <b>Điểm ưu tiên {pr.score}/100</b>
        {canAct && <button className="small" onClick={onSuggest} disabled={busy}>Tác tử gợi ý chỉnh điểm</button>}
      </div>
      <table style={{ marginTop: 6 }}><tbody>
        {pr.parts.map((x: any, i: number) => (
          <tr key={i}><td>{x.label}</td><td className="mono" style={{ textAlign: "right", whiteSpace: "nowrap" }}>{x.points > 0 ? "+" : ""}{x.points}</td>
            <td className="muted" style={{ fontSize: 12 }}>{x.note}</td></tr>
        ))}
      </tbody></table>
      {!pr.epss && <div className="muted" style={{ fontSize: 12 }}>Chưa có EPSS cho lỗ hổng này (không có mã CVE hoặc chưa tra được).</div>}
      {ai && (
        <div className="mt" style={{ fontSize: 12.5 }}>
          <b>Tác tử Exposure gợi ý {ai.adjust > 0 ? "+" : ""}{ai.adjust ?? 0} điểm</b> · {AI_VI[ai.status] || ai.status}
          {ai.decided_by ? ` (${ai.decided_by})` : ""}
          <ul style={{ margin: "4px 0 0 18px" }}>{(ai.reasons_vi || []).map((r: string, i: number) => <li key={i}>{r}</li>)}</ul>
          {ai.status === "pending" && canAct && (
            <div className="row mt" style={{ gap: 6 }}>
              <button className="small primary" onClick={() => onDecide(true)} disabled={busy}>Chấp nhận</button>
              <button className="small" onClick={() => onDecide(false)} disabled={busy}>Bác</button>
            </div>
          )}
        </div>
      )}
      <div className="muted" style={{ fontSize: 11.5, marginTop: 6 }}>Công thức cố định; gợi ý của tác tử nằm trong khoảng −15 đến +15 và chỉ được cộng khi Đội điều tra hoặc Quản lý ATTT chấp nhận. EPSS do FIRST.org công bố.</div>
    </div>
  );
}
