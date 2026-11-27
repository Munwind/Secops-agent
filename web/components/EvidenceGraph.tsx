"use client";
// Đồ thị bằng chứng: vẽ SVG thuần, bố cục cột theo loại đối tượng, vị trí tất định (không dùng mô phỏng vật lý).
import { useEffect, useMemo, useState } from "react";
import { api, fmtTime } from "@/lib/api";
import { Err } from "./ui";
import s from "./EvidenceGraph.module.css";

type GNode = { id: string; type: string; value: string; label: string; depth: number; attrs: Record<string, any> };
type GEdge = { id: string; source: string; target: string; type: string; label: string; count: number;
  first_seen: string | null; last_seen: string | null; evidence_ids: number[] };
type GData = { center: string | null; nodes: GNode[]; edges: GEdge[]; truncated: boolean; found?: boolean;
  limits: Record<string, any>; legend: Record<string, string> };
type Center = { type: string; value: string };

// thứ tự cột: sự cố, phát hiện, nguồn truy cập, tài khoản, dòng tiền, hạ tầng
const ORDER = ["incident", "finding", "ip", "device", "session", "account", "recipient", "transaction", "merchant", "cve", "asset"];
const TYPE_VI: Record<string, string> = { incident: "Sự cố", finding: "Phát hiện", ip: "IP", device: "Thiết bị", session: "Phiên",
  account: "Tài khoản ví", recipient: "Tài khoản nhận", transaction: "Giao dịch", merchant: "Merchant", cve: "CVE", asset: "Tài sản" };
const ATTR_VI: Record<string, string> = { degree: "Số đối tượng nối trực tiếp", hub: "Đối tượng phổ biến (không mở rộng tiếp)",
  blocked: "IP đang bị chặn", locked: "Tài khoản đang khóa", emulator: "Máy giả lập", tampered: "Thiết bị đã root / bị can thiệp",
  risk: "Điểm rủi ro", status: "Trạng thái", attack_type: "Loại tấn công", severity: "Mức độ", rule_id: "Rule",
  attack_chain: "Chuỗi tấn công", first_seen: "Lần đầu thấy", last_seen: "Lần cuối thấy", kev: "Trong danh sách KEV", cvss: "CVSS",
  exploit_seen: "Đã thấy dò khai thác", internet_facing: "Mở ra Internet", payment_flow: "Thuộc luồng thanh toán", incident_id: "Thuộc sự cố" };
const ROWS = 18, ROWH = 30, SUBW = 136, GAP = 14, TOP = 40, LEFT = 14, R = 7;

const color = (t: string) => `var(--eg-${t})`;
const short = (v: string, n = 16) => (v.length > n ? v.slice(0, n - 1) + "…" : v);

function layout(nodes: GNode[]) {
  const cols: Record<string, GNode[]> = {};
  for (const n of nodes) (cols[n.type] ||= []).push(n);
  const pos: Record<string, { x: number; y: number }> = {};
  const heads: { type: string; x: number; n: number }[] = [];
  let x = LEFT;
  let maxRows = 1;
  for (const t of ORDER) {
    const list = cols[t];
    if (!list?.length) continue;
    list.sort((a, b) => a.depth - b.depth || (b.attrs.degree || 0) - (a.attrs.degree || 0) || a.label.localeCompare(b.label));
    const sub = Math.ceil(list.length / ROWS);
    const rows = Math.ceil(list.length / sub);
    maxRows = Math.max(maxRows, rows);
    heads.push({ type: t, x, n: list.length });
    list.forEach((n, i) => { pos[n.id] = { x: x + R + 2 + Math.floor(i / rows) * SUBW, y: TOP + (i % rows) * ROWH + R }; });
    x += sub * SUBW + GAP;
  }
  return { pos, heads, width: Math.max(x, 320), height: TOP + maxRows * ROWH + 10 };
}

export default function EvidenceGraph({ incidentId, entityType, entityValue, maxNodes = 150, onOpenIncident }: {
  incidentId?: number; entityType?: string; entityValue?: string; maxNodes?: number; onOpenIncident?: (id: number) => void;
}) {
  const root: Center | null = incidentId ? { type: "incident", value: String(incidentId) }
    : entityType && entityValue ? { type: entityType, value: entityValue } : null;
  const [hist, setHist] = useState<Center[]>(root ? [root] : []);
  const [depth, setDepth] = useState(2);
  const [d, setD] = useState<GData | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [sel, setSel] = useState<string | null>(null);
  const [selEdge, setSelEdge] = useState<GEdge | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  const center = hist[hist.length - 1];

  useEffect(() => { setHist(root ? [root] : []); }, [incidentId, entityType, entityValue]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!center) return;
    const url = center.type === "incident"
      ? `/api/graph/incident/${encodeURIComponent(center.value)}?depth=${depth}&max_nodes=${maxNodes}`
      : `/api/graph/entity?type=${encodeURIComponent(center.type)}&value=${encodeURIComponent(center.value)}&depth=${depth}&max_nodes=${maxNodes}`;
    let live = true;
    setBusy(true); setErr("");
    api<GData>(url).then((x) => { if (live) { setD(x); setSel(x.center); setSelEdge(null); } })
      .catch((e) => { if (live) setErr(e.message); }).finally(() => { if (live) setBusy(false); });
    return () => { live = false; };
  }, [center?.type, center?.value, depth, maxNodes]); // eslint-disable-line react-hooks/exhaustive-deps

  const nodes = useMemo(() => (d?.nodes || []).filter((n) => !hidden.has(n.type) || n.id === d?.center), [d, hidden]);
  const L = useMemo(() => layout(nodes), [nodes]);
  const byId = useMemo(() => Object.fromEntries((d?.nodes || []).map((n) => [n.id, n])), [d]);
  const edges = useMemo(() => (d?.edges || []).filter((e) => L.pos[e.source] && L.pos[e.target]), [d, L]);
  const present = useMemo(() => {
    const c: Record<string, number> = {};
    for (const n of d?.nodes || []) c[n.type] = (c[n.type] || 0) + 1;
    return ORDER.filter((t) => c[t]).map((t) => ({ t, n: c[t] }));
  }, [d]);
  const focus = hover || sel;
  const near = useMemo(() => {
    const out = new Set<string>();
    if (!focus) return out;
    out.add(focus);
    for (const e of edges) if (e.source === focus || e.target === focus) { out.add(e.source); out.add(e.target); }
    return out;
  }, [focus, edges]);

  function pivot(n: GNode) {
    if (center && n.type === center.type && n.value === center.value) return;
    setHist((h) => [...h, { type: n.type, value: n.value }].slice(-8));
  }
  function toggle(t: string) {
    setHidden((h) => { const x = new Set(h); if (x.has(t)) x.delete(t); else x.add(t); return x; });
  }

  if (!root) return <div className="card muted">Chọn một sự cố hoặc một đối tượng để xem đồ thị bằng chứng.</div>;
  const selNode = sel ? byId[sel] : null;
  const selEdges = selNode ? edges.filter((e) => e.source === selNode.id || e.target === selNode.id) : [];
  return (
    <div className={`card ${s.wrap}`}>
      <div className="card-h">
        <h2>Đồ thị bằng chứng</h2>
        <div className="row">
          <label className="muted" style={{ fontSize: 12.5 }}>Số bước
            <select value={depth} onChange={(e) => setDepth(Number(e.target.value))} style={{ marginLeft: 6 }}>
              {[1, 2, 3].map((x) => <option key={x} value={x}>{x}</option>)}
            </select>
          </label>
        </div>
      </div>
      <div className={s.crumbs}>
        <span className="muted">Đang xem:</span>
        {hist.map((h, i) => (
          <span key={i} className="row" style={{ gap: 4 }}>
            {i > 0 && <span className="muted">→</span>}
            <button className="small ghost mono" disabled={i === hist.length - 1} onClick={() => setHist(hist.slice(0, i + 1))}>
              {TYPE_VI[h.type] || h.type} {short(h.type === "incident" ? `#${h.value}` : h.value, 28)}
            </button>
          </span>
        ))}
        {busy && <span className="muted">Đang tải…</span>}
      </div>
      <Err msg={err} />
      {d && (
        <>
          <div className={`${s.legend} mt`}>
            {present.map(({ t, n }) => (
              <span key={t} className={`${s.lg} ${hidden.has(t) ? s.off : ""}`} onClick={() => toggle(t)} title="Bấm để ẩn hoặc hiện loại này">
                <span className={s.dot} style={{ background: color(t) }} />{TYPE_VI[t] || t} <b>{n}</b>
              </span>
            ))}
          </div>
          {d.found === false && <div className="note mt">Không thấy đối tượng này trong log {d.limits.window_days} ngày gần nhất, phát hiện hay sự cố của workspace.</div>}
          {d.truncated && <div className="note mt">Đồ thị đã cắt bớt ở {d.limits.max_nodes} nút (mỗi nút mở rộng tối đa {d.limits.fanout} cạnh nhiều bằng chứng nhất). Bấm vào một nút rồi chọn "Lần từ đây" để xem tiếp.</div>}
          <div className={s.side}>
            <div className={s.canvas}>
              <svg viewBox={`0 0 ${L.width} ${L.height}`} width={L.width} height={L.height} role="img" aria-label="Đồ thị bằng chứng">
                {L.heads.map((h) => <text key={h.type} x={h.x} y={18} className={s.colh}>{TYPE_VI[h.type] || h.type} ({h.n})</text>)}
                <g>
                  {edges.map((e) => {
                    const a = L.pos[e.source], b = L.pos[e.target];
                    const mx = (a.x + b.x) / 2;
                    const dpath = `M${a.x},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}`;
                    const on = focus ? e.source === focus || e.target === focus : false;
                    const w = Math.min(4, 1 + Math.log2(e.count));
                    const tip = `${byId[e.source]?.label} ↔ ${byId[e.target]?.label}\n${e.label} · ${e.count.toLocaleString("vi-VN")} lần`
                      + (e.first_seen ? `\n${fmtTime(e.first_seen)} → ${fmtTime(e.last_seen)}` : "")
                      + (e.evidence_ids.length ? `\nBằng chứng: log #${e.evidence_ids.slice(0, 5).join(", #")}` : "");
                    return (
                      <g key={e.id} className={s.edge} onClick={() => setSelEdge(e)}>
                        <path d={dpath} fill="none" stroke={on ? "var(--brand)" : "var(--eg-edge)"} strokeWidth={on ? w + 0.5 : w}
                          strokeOpacity={focus ? (on ? 0.9 : 0.08) : 0.35} />
                        <path d={dpath} fill="none" stroke="transparent" strokeWidth={9}><title>{tip}</title></path>
                      </g>
                    );
                  })}
                </g>
                <g>
                  {nodes.map((n) => {
                    const p = L.pos[n.id];
                    if (!p) return null;
                    const dim = focus && !near.has(n.id);
                    const isC = n.id === d.center;
                    const warn = n.attrs.blocked || n.attrs.locked || n.attrs.tampered || n.attrs.emulator;
                    return (
                      <g key={n.id} className={s.node} opacity={dim ? 0.25 : 1} transform={`translate(${p.x},${p.y})`}
                        onClick={() => { setSel(n.id); setSelEdge(null); }} onDoubleClick={() => pivot(n)}
                        onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)}>
                        <title>{`${TYPE_VI[n.type] || n.type}: ${n.label}\n${n.attrs.degree || 0} đối tượng nối trực tiếp${n.attrs.hub ? " (phổ biến, không mở rộng)" : ""}\nBấm đúp để lần từ đây`}</title>
                        {isC && <circle r={R + 5} fill="none" stroke="var(--brand)" strokeWidth={2} />}
                        <circle r={R} fill={color(n.type)} stroke={warn ? "var(--crit)" : sel === n.id ? "var(--brand)" : "var(--panel)"}
                          strokeWidth={warn || sel === n.id ? 2.5 : 1.5} strokeDasharray={n.attrs.hub ? "3 2" : undefined} />
                        <text x={R + 5} y={4} fontWeight={isC ? 700 : 400}>{short(n.type === "finding" || n.type === "incident" ? n.label : n.value)}</text>
                      </g>
                    );
                  })}
                </g>
              </svg>
            </div>
            <div className={s.panel}>
              {selEdge ? (
                <>
                  <b>{selEdge.label}</b>
                  <dl>
                    <dt>Giữa</dt><dd className="mono">{byId[selEdge.source]?.label} ↔ {byId[selEdge.target]?.label}</dd>
                    <dt>Số lần</dt><dd>{selEdge.count.toLocaleString("vi-VN")}</dd>
                    {selEdge.first_seen && <><dt>Thời gian</dt><dd>{fmtTime(selEdge.first_seen)} → {fmtTime(selEdge.last_seen)}</dd></>}
                    {selEdge.evidence_ids.length > 0 && <><dt>Bằng chứng</dt><dd className="mono">log #{selEdge.evidence_ids.join(", #")}</dd></>}
                  </dl>
                  <button className="small" onClick={() => setSelEdge(null)}>Đóng</button>
                </>
              ) : selNode ? (
                <>
                  <div className="row" style={{ gap: 6 }}>
                    <span className={s.dot} style={{ background: color(selNode.type) }} />
                    <b>{TYPE_VI[selNode.type] || selNode.type}</b>
                  </div>
                  <div className="mono" style={{ marginTop: 4, overflowWrap: "anywhere" }}>{selNode.label}</div>
                  <dl>
                    {Object.entries(selNode.attrs).filter(([k]) => ATTR_VI[k] && k !== "proposals").map(([k, v]) => (
                      <span key={k} style={{ display: "contents" }}>
                        <dt>{ATTR_VI[k]}</dt>
                        <dd>{typeof v === "boolean" ? (v ? "có" : "không") : /seen$/.test(k) && typeof v === "string" ? fmtTime(v) : String(v)}</dd>
                      </span>
                    ))}
                  </dl>
                  {(selNode.attrs.proposals || []).length > 0 && (
                    <div className="muted" style={{ fontSize: 12.5 }}>Đề xuất liên quan: {selNode.attrs.proposals.map((p: any) => `${p.action} (#${p.incident}, ${p.status})`).join(", ")}</div>
                  )}
                  <div className="row mt">
                    {selNode.id !== d.center && <button className="small primary" onClick={() => pivot(selNode)}>Lần từ đây</button>}
                    {selNode.type === "incident" && onOpenIncident && <button className="small" onClick={() => onOpenIncident(Number(selNode.value))}>Mở sự cố</button>}
                  </div>
                  {selEdges.length > 0 && (
                    <div className="mt" style={{ fontSize: 12.5 }}>
                      <div className="muted">Liên hệ trực tiếp ({selEdges.length})</div>
                      {selEdges.slice(0, 12).map((e) => {
                        const o = byId[e.source === selNode.id ? e.target : e.source];
                        return <div key={e.id} style={{ cursor: "pointer" }} onClick={() => setSelEdge(e)}>{e.label}: <span className="mono">{short(o?.label || "", 26)}</span> <span className="muted">×{e.count}</span></div>;
                      })}
                    </div>
                  )}
                </>
              ) : <span className="muted">Bấm vào một nút để xem chi tiết, bấm đúp để lần từ nút đó.</span>}
            </div>
          </div>
          <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>
            {d.nodes.length} nút, {d.edges.length} cạnh, từ {Number(d.limits.log_rows || 0).toLocaleString("vi-VN")} dòng log trong {d.limits.window_days} ngày gần nhất.
            Viền đỏ: IP bị chặn, tài khoản khóa hoặc thiết bị bị can thiệp. Viền nét đứt: đối tượng phổ biến (nối hơn {d.limits.hub_degree} đối tượng), không mở rộng tiếp.
          </p>
        </>
      )}
    </div>
  );
}
