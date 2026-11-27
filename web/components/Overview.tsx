"use client";
import { useState } from "react";
import { ClipboardCheck, Cpu, Radar, ShieldAlert, Siren } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { isLead } from "@/lib/session";
import { AiStatus, Err, riskColor, useLoad } from "./ui";
import { AttackTypeBars, EventsLine, SeverityBars } from "./Charts";

const RANGE_VI: Record<string, string> = { hour: "1 giờ qua", day: "24 giờ qua", month: "30 ngày qua", year: "12 tháng qua", "3y": "3 năm qua" };
const RANGE_BTN: Record<string, string> = { hour: "1 giờ", day: "24 giờ", month: "30 ngày", year: "12 tháng", "3y": "3 năm" };

export default function Overview({ tick, go, openIncident }: any) {
  const { data: o, err } = useLoad<any>("/api/overview", [tick]);
  const [rng, setRng] = useState<string>(() => { try { return localStorage.getItem("ev_range") || "hour"; } catch { return "hour"; } });
  const { data: ch } = useLoad<any>(`/api/charts?range=${rng}`, [tick, rng]);
  const pick = (r: string) => { setRng(r); try { localStorage.setItem("ev_range", r); } catch {} };

  if (!o) return <Err msg={err} />;
  const stats = [
    { v: o.exposure_findings, l: <>Lỗ hổng đánh trúng tài sản, <b style={{ color: "var(--crit)" }}>{o.exposure_kev} trong CISA KEV</b></>, ic: ShieldAlert, to: "vulns" },
    { v: o.open_incidents, l: "Sự cố đang mở", ic: Siren, to: "incidents" },
    { v: o.pending_proposals, l: isLead() ? "Đề xuất chờ bạn duyệt" : "Đề xuất chờ bạn xác minh", ic: ClipboardCheck, to: "approvals", hot: o.pending_proposals > 0 },
    { v: o.coverage.ratio === null ? "–" : Math.round(o.coverage.ratio * 100) + "%", l: `Phủ rule: ${o.coverage.covered}/${o.coverage.total} kỹ thuật tuần này`, ic: Radar, to: "incidents" },
  ];
  return (
    <div className="ov">
      <div className="grid g4">
        {stats.map((s, i) => (
          <div key={i} className={`card stat click${s.hot ? " hot" : ""}`} onClick={() => go(s.to)}>
            <s.ic size={18} className="ic" />
            <div className="v">{s.v}</div>
            <div className="l">{s.l}</div>
          </div>
        ))}
      </div>

      <div className="ov-strip mt">
        <span><b>{o.events_10m}</b> sự kiện log trong 10 phút</span>
        <span><b>{o.anomalies_open}</b> phát hiện đang mở</span>
        <span><b>{o.anomalies_dismissed}</b> tín hiệu đánh giá là bình thường</span>
        <span><Cpu size={14} /> {o.llm.mode === "fake" ? "Chế độ thử nghiệm" : o.llm.mode === "nvidia" ? "NVIDIA NIM" : o.llm.mode} · {o.llm.model}{o.llm.busy ? " · đang bị giới hạn" : ""}</span>
      </div>

      <div className="ov-grid mt">
        <div className="card span2">
          <div className="card-h">
            <h2>Hoạt động an ninh {RANGE_VI[rng]}</h2>
            <div className="seg" role="tablist" aria-label="Khoảng thời gian">
              {(["3y", "year", "month", "day", "hour"] as const).map((r) => (
                <button key={r} role="tab" aria-selected={rng === r} className={rng === r ? "on" : ""} onClick={() => pick(r)}>{RANGE_BTN[r]}</button>
              ))}
            </div>
          </div>
          {ch && ch.range === rng ? <EventsLine data={ch.events} range={rng} unit={ch.unit} /> : <p className="muted">Đang tải…</p>}
        </div>
        <div className="card ov-incidents ov-tall">
          <div className="card-h"><h2>Sự cố gần đây</h2><a href="#" onClick={(e) => { e.preventDefault(); go("incidents"); }} style={{ fontSize: 13 }}>Xem tất cả</a></div>
          {!o.recent_incidents.length && <p className="muted">Chưa có sự cố. Hệ thống đang giám sát log của ví.</p>}
          <div className="ov-list">
            {o.recent_incidents.map((i: any) => (
              <button key={i.id} className={`ov-inc click${Date.now() - new Date(i.created_at).getTime() < 60000 ? " fresh" : ""}`} onClick={() => openIncident(i.id)}>
                <span className="r" style={{ color: riskColor(i.risk) }}>{i.risk}</span>
                <span className="b">
                  <span className="t">{i.title}</span>
                  <span className="muted">{[...(i.entities.users || []).slice(0, 2), ...(i.entities.merchants || []).slice(0, 1), ...(i.entities.ips || []).slice(0, 1)].join(" · ")}</span>
                  <span className="muted s">{fmtTime(i.updated_at)} · {i.techniques.join(", ")}</span>
                </span>
                <AiStatus s={i.ai_status} />
              </button>
            ))}
          </div>
        </div>

        <div className="span2 ov-stack">
          <div className="card">
            <div className="card-h"><h2>Cảnh báo theo loại</h2><span className="muted" style={{ fontSize: 12.5 }}>7 ngày</span></div>
            {ch && <AttackTypeBars data={ch.attack_types} />}
          </div>
          <div className="card">
            <div className="card-h"><h2>Lỗ hổng theo mức độ</h2><span className="muted" style={{ fontSize: 12.5 }}>đang mở</span></div>
            {ch && <SeverityBars data={ch.severity} />}
          </div>
        </div>
      </div>
      <p className="muted mt" style={{ fontSize: 12.5 }}>Nguồn lỗ hổng: KEV {o.intel.kev_source || "-"} · OSV {o.intel.osv_source || "-"} · đồng bộ lần cuối {fmtTime(o.intel.last_sync)}</p>
    </div>
  );
}
