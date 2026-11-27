"use client";
import { useEffect, useRef, useState } from "react";
import { TYPE_VI, SEV_VI } from "./ui";

// Màu dữ liệu tông MoMo: magenta + tím (đã kiểm bằng validate_palette: đạt CVD và độ tương phản trên nền sáng, nền tối).

function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null);
  const [w, setW] = useState(600);
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver((e) => setW(Math.max(260, Math.floor(e[0].contentRect.width))));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

// Đo cả rộng và cao của vùng vẽ (để cột giãn theo chiều cao thẻ)
function useSize<T extends HTMLElement>(): [React.RefObject<T>, number, number] {
  const ref = useRef<T>(null);
  const [s, setS] = useState({ w: 600, h: 0 });
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver((e) => setS({ w: Math.max(260, Math.floor(e[0].contentRect.width)), h: Math.floor(e[0].contentRect.height) }));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, s.w, s.h];
}

function niceMax(v: number) {
  if (v <= 5) return 5;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function Tip({ x, y, children, w }: any) {
  const left = Math.min(Math.max(x + 12, 0), w - 190);
  return <div className="viz-tip" style={{ left, top: Math.max(y - 10, 0) }}>{children}</div>;
}

function TableToggle({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt viz-table">
      <button className="small ghost" onClick={() => setOpen(!open)} aria-expanded={open}>{open ? "Ẩn bảng" : "Xem dạng bảng"}</button>
      {open && (
        <div className="tablewrap mt"><table><thead><tr>{head.map((h) => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>{rows.map((r, i) => <tr key={i}>{r.map((c, j) => <td key={j} className={j ? "mono" : ""}>{c}</td>)}</tr>)}</tbody></table></div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ biểu đồ đường: sự kiện theo thời gian
const STEP_MS: Record<string, number> = { hour: 300000, day: 3600000, month: 86400000 };

export function EventsLine({ data, range = "hour", unit = "mỗi điểm 5 phút" }: { data: any[]; range?: string; unit?: string }) {
  const [ref, W] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const H = 300, L = 40, R = 64, T = 14, B = 28;
  const iw = W - L - R, ih = H - T - B;
  const series = [{ k: "signals", name: "Tín hiệu đáng ngờ", c: "var(--series-1)" }, { k: "blocked", name: "Request bị lớp bảo vệ chặn", c: "var(--series-2)" }];
  const max = niceMax(Math.max(4, ...data.flatMap((d) => series.map((s) => d[s.k] || 0))));
  const x = (i: number) => L + (data.length <= 1 ? 0 : (i * iw) / (data.length - 1));
  const y = (v: number) => T + ih - (v / max) * ih;
  const path = (k: string) => data.map((d, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join("");
  const hhmm = (t: string) => {
    const d = new Date(t);
    if (range === "month") return d.toLocaleDateString("vi-VN", { day: "2-digit", month: "2-digit" });
    if (range === "year" || range === "3y") return `T${d.getMonth() + 1}/${String(d.getFullYear()).slice(2)}`;
    return d.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
  };
  const span = (t: string) => {
    if (range === "year" || range === "3y") return new Date(t).toLocaleDateString("vi-VN", { month: "long", year: "numeric" });
    if (range === "month") return new Date(t).toLocaleDateString("vi-VN", { weekday: "short", day: "2-digit", month: "2-digit", year: "numeric" });
    return `${hhmm(t)}–${hhmm(new Date(new Date(t).getTime() + STEP_MS[range]).toISOString())}`;
  };
  const every = range === "3y" ? 6 : range === "month" ? 5 : range === "day" ? 3 : 2;
  const last = data[data.length - 1];
  return (
    <div ref={ref} className="viz" style={{ position: "relative" }}>
      <div className="viz-legend">{series.map((s) => <span key={s.k}><i style={{ background: s.c }} />{s.name}</span>)}</div>
      <span className="viz-unit muted">{unit}</span>
      <svg width={W} height={H} role="img" aria-label={`Tín hiệu đáng ngờ và request bị chặn, ${unit}`}
        onMouseMove={(e) => {
          const r = (e.currentTarget as SVGElement).getBoundingClientRect();
          const i = Math.round(((e.clientX - r.left - L) / iw) * (data.length - 1));
          setHover(i >= 0 && i < data.length ? i : null);
        }} onMouseLeave={() => setHover(null)}>
        {[0, 0.25, 0.5, 0.75, 1].map((f) => (
          <g key={f}>
            <line x1={L} x2={L + iw} y1={y(max * f)} y2={y(max * f)} className="viz-grid" />
            <text x={L - 6} y={y(max * f) + 4} textAnchor="end" className="viz-axis">{Number.isInteger(max * f) ? max * f : ""}</text>
          </g>
        ))}
        {data.map((d, i) => ((i % every === 0 && data.length - 1 - i >= every / 2) || i === data.length - 1) && (
          <text key={i} x={x(i)} y={H - 6} textAnchor="middle" className="viz-axis">{hhmm(d.t)}</text>
        ))}
        {series.map((s) => <path key={s.k} d={path(s.k)} fill="none" stroke={s.c} strokeWidth={2.5} strokeLinejoin="round" strokeLinecap="round" />)}
        {last && series.map((s) => (
          <text key={s.k} x={x(data.length - 1) + 8} y={y(last[s.k]) + 4} className="viz-label">{last[s.k]}</text>
        ))}
        {hover !== null && (
          <g>
            <line x1={x(hover)} x2={x(hover)} y1={T} y2={T + ih} className="viz-cross" />
            {series.map((s) => <circle key={s.k} cx={x(hover)} cy={y(data[hover][s.k])} r={5} fill={s.c} stroke="var(--panel)" strokeWidth={2} />)}
          </g>
        )}
      </svg>
      {hover !== null && (
        <Tip x={x(hover)} y={T} w={W}>
          <b>{span(data[hover].t)}</b>
          {series.map((s) => <div key={s.k}><i style={{ background: s.c }} />{s.name}: <b>{data[hover][s.k]}</b></div>)}
          <div className="muted">Sự cố mới: <b>{data[hover].incidents}</b> · Tổng sự kiện log: {data[hover].total.toLocaleString("vi-VN")}</div>
        </Tip>
      )}
      <TableToggle head={[range === "year" || range === "3y" ? "Tháng" : range === "month" ? "Ngày" : "Mốc", "Tín hiệu đáng ngờ", "Request bị chặn", "Sự cố mới", "Tổng sự kiện log"]} rows={data.map((d) => [span(d.t), d.signals, d.blocked, d.incidents, d.total])} />
    </div>
  );
}

// ------------------------------------------------------------------ cột ngang (1 hoặc 2 phần xếp chồng)
function HBars({ rows, parts, label, aria, head }: { rows: any[]; parts: { k: string; name: string; c: string }[]; label: (r: any) => string; aria: string; head: string[] }) {
  const [ref, W, AH] = useSize<HTMLDivElement>();
  const [hover, setHover] = useState<{ i: number; x: number; y: number } | null>(null);
  const n = Math.max(1, rows.length);
  const MIN_STEP = 28;  // nhiều loại thì hàng mỏng lại; vẫn không đủ chỗ thì vùng biểu đồ cuộn dọc, không tràn khỏi thẻ
  // chia đều chiều cao còn trống của thẻ cho các hàng; cột dày 55% mỗi hàng, tối đa 40px
  const step = Math.max(MIN_STEP, Math.min(96, (AH - 8) / n));
  const bh = Math.min(40, Math.max(14, step * 0.58)), gap = step - bh;
  const H = n * step + 6;
  // cột nhãn đủ rộng cho nhãn dài nhất (~7,5px mỗi ký tự ở cỡ chữ 13px), tối đa 40% bề ngang
  const L = Math.min(Math.max(110, Math.max(0, ...rows.map((r) => label(r).length)) * 7.6 + 18), W * 0.4), R = 48;
  const iw = Math.max(10, W - L - R);
  const maxChars = Math.max(6, Math.floor((L - 18) / 7.6));
  const fit = (t: string) => (t.length > maxChars ? t.slice(0, maxChars - 1) + "…" : t);
  const max = niceMax(Math.max(1, ...rows.map((r) => parts.reduce((s, p) => s + r[p.k], 0))));
  return (
    <div className="viz viz-fill">
      {parts.length > 1 && <div className="viz-legend">{parts.map((p) => <span key={p.k}><i style={{ background: p.c }} />{p.name}</span>)}</div>}
      {!rows.length && <p className="muted">Chưa có dữ liệu.</p>}
      {H > AH + 2 && AH > 0 && <p className="muted" style={{ fontSize: 12, margin: "0 0 4px" }}>Có {n} mục, cuộn trong khung để xem hết.</p>}
      <div ref={ref} className="viz-plot" style={{ minHeight: Math.min(n, 5) * MIN_STEP + 6, overflowY: H > AH + 2 ? "auto" : "hidden", overflowX: "hidden" }}>
      <svg width={W} height={H} role="img" aria-label={aria} onMouseLeave={() => setHover(null)} style={{ position: "absolute", left: 0, top: 0 }}>
        {rows.map((r, i) => {
          const y0 = i * step + gap / 2 + 3;
          let acc = 0;
          const total = parts.reduce((s, p) => s + r[p.k], 0);
          return (
            <g key={i} onMouseMove={(e) => { const b = (e.currentTarget.ownerSVGElement as SVGElement).getBoundingClientRect(); setHover({ i, x: e.clientX - b.left, y: e.clientY - b.top }); }}>
              <rect x={0} y={y0 - gap / 2} width={W} height={bh + gap} fill="transparent" />
              <text x={L - 10} y={y0 + bh / 2 + 4} textAnchor="end" className="viz-cat"><title>{label(r)}</title>{fit(label(r))}</text>
              <line x1={L} x2={L} y1={y0 - 3} y2={y0 + bh + 3} className="viz-grid" />
              {parts.map((p, j) => {
                const w = (r[p.k] / max) * iw;
                const xs = L + acc;
                acc += w;
                if (w <= 0) return null;
                const isEnd = parts.slice(j + 1).every((q) => !r[q.k]);
                const ww = Math.max(w - (isEnd ? 0 : 2), 1);
                return isEnd
                  ? <path key={p.k} d={`M${xs},${y0}h${Math.max(ww - 4, 0)}a4,4 0 0 1 4,4v${bh - 8}a4,4 0 0 1 -4,4h${-Math.max(ww - 4, 0)}z`} fill={p.c} />
                  : <rect key={p.k} x={xs} y={y0} width={ww} height={bh} fill={p.c} />;
              })}
              <text x={L + (total / max) * iw + 6} y={y0 + bh / 2 + 4} className="viz-label">{total}</text>
            </g>
          );
        })}
      </svg>
      </div>
      {hover && rows[hover.i] && (
        <Tip x={hover.x} y={hover.y} w={W}>
          <b>{label(rows[hover.i])}</b>
          {parts.map((p) => <div key={p.k}><i style={{ background: p.c }} />{p.name}: <b>{rows[hover.i][p.k]}</b></div>)}
        </Tip>
      )}
      <TableToggle head={head} rows={rows.map((r) => [label(r), ...parts.map((p) => r[p.k])])} />
    </div>
  );
}

export function AttackTypeBars({ data }: { data: any[] }) {
  return <HBars rows={data} label={(r) => TYPE_VI[r.type] || r.type} aria="Số cảnh báo theo loại tấn công trong 7 ngày"
    parts={[{ k: "open", name: "Đang mở", c: "var(--series-1)" }, { k: "dismissed", name: "Đánh giá là bình thường", c: "var(--series-2)" }]}
    head={["Loại", "Đang mở", "Đánh giá là bình thường"]} />;
}

export function SeverityBars({ data }: { data: any[] }) {
  const rows = data.map((d) => ({ ...d, other: d.total - d.kev }));
  return <HBars rows={rows} label={(r) => SEV_VI[r.severity] || r.severity} aria="Số lỗ hổng đánh trúng tài sản theo mức độ"
    parts={[{ k: "kev", name: "Đang bị khai thác (KEV)", c: "var(--series-2)" }, { k: "other", name: "Khác", c: "var(--series-1)" }]}
    head={["Mức độ", "Đang bị khai thác (KEV)", "Khác"]} />;
}
