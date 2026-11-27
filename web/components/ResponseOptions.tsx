"use client";
// So sánh phương án ứng phó của một sự cố theo 4 tiêu chí. Chỉ hiển thị; duyệt đề xuất vẫn ở màn sự cố.
import { Fragment, useState } from "react";
import { Err, useLoad } from "./ui";

type Opt = { key: string; label: string; targets: string[]; source: string; in_playbook: boolean; executable: boolean; manual: boolean;
  already_active: boolean; recommended: boolean; overall: number; scores: Record<string, number>; reasons: Record<string, string>;
  notes: string[]; proposals: { id: number; target: string; status: string }[] };
type Res = { options: Opt[]; formula_vi: string; recommended: string; recommended_reason_vi: string; decision_vi: string;
  incident: { id: number; attack_types: string[]; needs_validation: boolean } };

const CRIT: [string, string][] = [["containment", "Ngăn chặn"], ["customer_impact", "Ít ảnh hưởng khách"],
  ["operational_cost", "Chi phí thấp"], ["reversibility", "Dễ hoàn tác"]];

function Score({ v, why }: { v: number; why?: string }) {
  const c = v >= 75 ? "var(--low)" : v >= 50 ? "var(--med)" : "var(--crit)";
  return (
    <div title={why} style={{ minWidth: 70 }}>
      <b style={{ color: c }}>{v}</b>
      <div style={{ height: 4, borderRadius: 2, background: "var(--border)", marginTop: 3 }}>
        <div style={{ width: `${v}%`, height: 4, borderRadius: 2, background: c }} />
      </div>
    </div>
  );
}

export default function ResponseOptions({ incidentId }: { incidentId: number }) {
  const { data: d, err, loading } = useLoad<Res>(incidentId ? `/api/incidents/${incidentId}/options` : null, [incidentId]);
  const [open, setOpen] = useState<string | null>(null);
  return (
    <div className="card">
      <div className="card-h"><h2>So sánh phương án ứng phó</h2>{loading && <span className="muted" style={{ fontSize: 12.5 }}>Đang tính…</span>}</div>
      <Err msg={err} />
      {d && (
        <>
          <p className="muted" style={{ fontSize: 12.5, margin: "0 0 10px" }}>{d.formula_vi}</p>
          <div className="tablewrap">
            <table>
              <thead>
                <tr><th>Phương án</th>{CRIT.map(([k, l]) => <th key={k}>{l}</th>)}<th>Tổng</th></tr>
              </thead>
              <tbody>
                {d.options.map((o) => (
                  <Fragment key={o.key}>
                    <tr className="click" onClick={() => setOpen(open === o.key ? null : o.key)}
                      style={o.recommended ? { background: "var(--brand-50)", boxShadow: "inset 3px 0 0 var(--brand)" } : undefined}>
                      <td style={{ minWidth: 220 }}>
                        <div className="row" style={{ gap: 6 }}>
                          <b>{o.label}</b>
                          {o.recommended && <span className="badge b-accent">Khuyến nghị</span>}
                        </div>
                        <div className="row" style={{ gap: 4, marginTop: 4 }}>
                          {o.source === "playbook" ? <span className="badge b-brand">Playbook đã đề xuất</span>
                            : o.in_playbook ? <span className="badge b-gray">Playbook cho phép</span> : <span className="badge b-high">Ngoài playbook</span>}
                          {o.manual && <span className="badge b-medium">Làm tay</span>}
                          {o.already_active && <span className="badge b-low">Đang bật</span>}
                          {o.targets.slice(0, 3).map((t) => <span key={t} className="chip mono" style={{ fontSize: 11.5 }}>{t}</span>)}
                          {o.targets.length > 3 && <span className="muted" style={{ fontSize: 12 }}>+{o.targets.length - 3}</span>}
                        </div>
                      </td>
                      {CRIT.map(([k]) => <td key={k}><Score v={o.scores[k]} why={o.reasons[k]} /></td>)}
                      <td><b style={{ fontSize: 15 }}>{o.overall}</b></td>
                    </tr>
                    {open === o.key && (
                      <tr>
                        <td colSpan={6} style={{ background: "var(--panel-2)", fontSize: 12.5 }}>
                          {CRIT.map(([k, l]) => <div key={k}><b>{l} ({o.scores[k]}):</b> {o.reasons[k]}</div>)}
                          {o.notes.map((n) => <div key={n} className="muted">{n}</div>)}
                          {o.proposals.length > 0 && <div className="muted">Đề xuất đang có: {o.proposals.map((p) => `#${p.id} ${p.target} (${p.status})`).join(", ")}</div>}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
          <div className="note mt">
            <div><b>Khuyến nghị:</b> {d.options.find((o) => o.recommended)?.label}. {d.recommended_reason_vi}</div>
            <div className="muted" style={{ marginTop: 4 }}>{d.decision_vi} Bấm vào một dòng để xem lý do từng tiêu chí.</div>
          </div>
        </>
      )}
    </div>
  );
}
