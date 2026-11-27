"use client";
import Investigation from "./Investigation";
import EvidenceGraph from "./EvidenceGraph";
import ResponseOptions from "./ResponseOptions";
import { useState } from "react";
import { api, API_BASE, fmtMoney, fmtTime, getToken } from "@/lib/api";
import { isLead, STAGE_VI, TEAM_VI, tier } from "@/lib/session";
import { AiStatus, Err, riskColor, Sev, TYPE_VI, useLoad } from "./ui";
import { DraftCard } from "./Rules";
import { CustomerBlock } from "./Data";

// Mở báo cáo ở tab mới. Tải bằng header Authorization rồi mở dạng blob, để token không nằm trên thanh địa chỉ.
async function openReport(path: string) {
  const r = await fetch(`${API_BASE}${path}`, { headers: { Authorization: `Bearer ${getToken()}` } });
  if (!r.ok) return;
  const url = URL.createObjectURL(new Blob([await r.text()], { type: "text/html;charset=utf-8" }));
  window.open(url, "_blank");
}

export function IncidentList({ tick, openIncident }: any) {
  const { data, err } = useLoad<any[]>("/api/incidents", [tick]);
  return (
    <div className="card">
      <div className="row between">
        <h2>Sự cố ({data?.length ?? 0})</h2>
        <span className="row" style={{ gap: 8 }}>
          <span className="muted" style={{ fontSize: 13 }}>Báo cáo tổng hợp:</span>
          {[[1, "24 giờ"], [7, "7 ngày"], [30, "30 ngày"]].map(([d, label]) => (
            <button key={d} onClick={() => openReport(`/api/reports/incidents?days=${d}`)}>{label}</button>
          ))}
        </span>
      </div>
      <p className="muted">Các cảnh báo cùng IP, tài khoản hoặc merchant trong vòng 10 phút được gộp thành một sự cố.</p>
      <Err msg={err} />
      <table>
        <thead><tr><th>Rủi ro</th><th>Sự cố</th><th>Đối tượng</th><th>Cập nhật</th><th></th></tr></thead>
        <tbody>
          {(data || []).map((i) => (
            <tr key={i.id} className="click" onClick={() => openIncident(i.id)}>
              <td><b style={{ color: riskColor(i.risk), fontSize: 20 }}>{i.risk}</b></td>
              <td><b>#{i.id} {i.title}</b> {i.status === "dismissed" && <span className="badge b-ai">Đã loại trừ: hành vi bình thường</span>}<div className="muted" style={{ fontSize: 12.5 }}>{i.attack_chain} {i.source === "upload" && <span className="badge b-gray">từ file tải lên</span>}</div></td>
              <td style={{ fontSize: 12.5 }}>
                {(i.entities.ips || []).length > 0 && <div>IP: {i.entities.ips.slice(0, 3).join(", ")}{i.entities.ips.length > 3 ? ` (+${i.entities.ips.length - 3})` : ""}</div>}
                {(i.entities.users || []).length > 0 && <div>TK: {i.entities.users.slice(0, 3).join(", ")}{i.entities.users.length > 3 ? ` (+${i.entities.users.length - 3})` : ""}</div>}
                {(i.entities.merchants || []).length > 0 && <div>Merchant: {i.entities.merchants.slice(0, 2).join(", ")}</div>}
              </td>
              <td style={{ fontSize: 12.5 }}>{fmtTime(i.updated_at)}</td>
              <td><AiStatus s={i.ai_status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ProposalRow({ p, onDone, openIncident }: { p: any; onDone: () => void; openIncident?: (id: number) => void }) {
  const [rej, setRej] = useState(false);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  async function approve() {
    setBusy(true);
    try {
      const r = await api(`/api/proposals/${p.id}/approve`, { method: "POST" });
      setMsg(r.result);
      onDone();
    } catch (e: any) { setMsg(e.message); } finally { setBusy(false); }
  }
  async function reject() {
    setBusy(true);
    try {
      // trưởng nhóm từ chối; chuyên viên loại ở bước xác minh (báo nhầm), không chuyển lên trưởng nhóm
      await api(`/api/proposals/${p.id}/${lead ? "reject" : "dismiss"}`, { method: "POST", json: { reason } });
      onDone();
    } catch (e: any) { setMsg(e.message); } finally { setBusy(false); }
  }
  async function escalate() {
    setBusy(true);
    try { await api(`/api/proposals/${p.id}/escalate`, { method: "POST", json: { note: "" } }); onDone(); }
    catch (e: any) { setMsg(e.message); } finally { setBusy(false); }
  }
  const lead = isLead();
  const escalated = p.stage === "escalated";
  // Đội giám sát chỉ xử lý đề xuất mới; Đội điều tra xử lý đề xuất mới và đề xuất Đội giám sát đã xác nhận
  const canAct = !escalated && (p.stage !== "triaged" || tier() >= 2);
  // việc trong thẩm quyền thì tự duyệt: việc nhẹ ở sự cố rủi ro thấp (Đội giám sát), việc ảnh hưởng khách (Đội điều tra), hạ tầng (Quản lý ATTT)
  const need: number = p.approver_tier || 3;
  const canApprove = lead || (canAct && tier() >= need);
  return (
    <div className="card mt" style={{ borderColor: p.status === "pending" ? "var(--accent)" : undefined }}>
      <div className="row between">
        <div>
          <b>{p.action_vi}</b> {p.target !== "all" && <code>{p.target}</code>}{" "}
          {p.status === "pending" ? <span className={`badge ${escalated ? "b-accent" : "b-gray"}`}>{STAGE_VI[p.stage] || STAGE_VI.new}</span> : p.status === "dismissed" ? <span className="badge b-gray">Đã loại ở bước xác minh</span> : p.status === "approved" ? <span className="badge b-low">Đã duyệt</span> : p.status === "rejected" ? <span className="badge b-gray">Đã từ chối</span> : p.status === "cancelled" ? <span className="badge b-gray">Đã hủy (hành vi bình thường)</span> : <span className="badge b-critical">Lỗi</span>}
          {p.incident && (openIncident
            ? <a href="#" onClick={(e) => { e.preventDefault(); openIncident(p.incident.id); }} style={{ marginLeft: 6 }}>Xem sự cố #{p.incident.id}: {p.incident.title} (rủi ro {p.incident.risk}) →</a>
            : <span className="muted"> · sự cố #{p.incident.id} {p.incident.title} (rủi ro {p.incident.risk})</span>)}
        </div>
        {p.status === "pending" && (
          <div className="row">
            {canApprove && <button className="primary" onClick={approve} disabled={busy}>Duyệt</button>}
            {lead && <button onClick={() => setRej(!rej)} disabled={busy}>Từ chối</button>}
            {!lead && canAct && !canApprove && <button className="primary" onClick={escalate} disabled={busy}>{tier() === 1 && need >= 2 ? "True positive, chuyển Đội điều tra" : "True positive, chuyển Quản lý ATTT"}</button>}
            {!lead && canAct && <button onClick={() => setRej(!rej)} disabled={busy}>False positive</button>}
          </div>
        )}
      </div>
      <div className="mt"><span className="ai-label">Lý do: </span>{p.reason}</div>
      {p.status === "pending" && <div className="muted" style={{ fontSize: 12.5 }}>Thẩm quyền duyệt: {TEAM_VI[need]}{need === 1 ? " (việc nhẹ, sự cố rủi ro thấp)" : need === 2 ? " (ảnh hưởng khách hàng hoặc rủi ro cao)" : " (tác động hạ tầng)"}</div>}
      <div className="muted" style={{ fontSize: 12.5 }}>Bằng chứng: dòng log {p.evidence_ids.slice(0, 12).join(", ")}{p.evidence_ids.length > 12 ? "…" : ""}</div>
      {p.triaged_by && <div className="muted" style={{ fontSize: 12.5 }}>Đội giám sát xác nhận: {p.triaged_by} · {fmtTime(p.triaged_at)}</div>}
      {escalated && p.escalated_by && <div className="muted" style={{ fontSize: 12.5 }}>Chuyển Quản lý ATTT: {p.escalated_by} · {fmtTime(p.escalated_at)}</div>}
      {p.triage_note && <div className="muted" style={{ fontSize: 12.5 }}>Ghi chú xác minh: {p.triage_note}</div>}
      {p.decided_at && <div className="muted" style={{ fontSize: 12.5 }}>{p.decided_by} · {fmtTime(p.decided_at)} {p.reject_reason && `· Lý do từ chối: ${p.reject_reason}`}</div>}
      {rej && (
        <div className="row mt">
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder={lead ? "Lý do từ chối (bắt buộc)" : "Vì sao đây là false positive (bắt buộc)"} style={{ maxWidth: 420 }} />
          <button onClick={reject} disabled={reason.trim().length < 3 || busy}>{lead ? "Xác nhận từ chối" : "Đóng là false positive"}</button>
        </div>
      )}
      {msg && <div className="note mt">{msg}</div>}
    </div>
  );
}

export function IncidentDetail({ id, tick, back, traceOf, openIncident }: any) {
  const { data: d, err, reload } = useLoad<any>(`/api/incidents/${id}`, [tick]);
  const [showAll, setShowAll] = useState(false);
  async function downloadIoc(iid: number) {
    const r = await fetch(`${API_BASE}/api/incidents/${iid}/ioc?fmt=csv`, { headers: { Authorization: `Bearer ${getToken()}` } });
    const url = URL.createObjectURL(await r.blob());
    const a = document.createElement("a");
    a.href = url; a.download = `ioc-incident-${iid}.csv`; a.click();
    URL.revokeObjectURL(url);
  }
  async function report() {
    const r = await fetch(`${API_BASE}/api/incidents/${id}/report.md`, { headers: { Authorization: `Bearer ${getToken()}` } });
    const blob = new Blob([await r.text()], { type: "text/markdown" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `bao-cao-su-co-${id}.md`;
    a.click();
  }
  if (!d) return <Err msg={err} />;
  const ev = showAll ? d.evidence : d.evidence.slice(0, 15);
  return (
    <div>
      <div className="row between">
        <button onClick={back}>← Danh sách sự cố</button>
        <span className="row" style={{ gap: 8 }}>
          <button className="primary" onClick={() => openReport(`/api/incidents/${id}/report.html`)}>Xuất báo cáo (in / PDF)</button>
          <button onClick={report}>Tải Markdown</button>
        </span>
      </div>
      <div className="card mt">
        <div className="row" style={{ alignItems: "flex-start", gap: 18 }}>
          <div style={{ textAlign: "center" }}>
            <div className="risk" style={{ color: riskColor(d.risk) }}>{d.risk}</div>
            <div className="muted" style={{ fontSize: 12 }}>điểm rủi ro</div>
          </div>
          <div style={{ flex: 1, minWidth: 260 }}>
            <h1>#{d.id} {d.title}</h1>
            <div className="row">{d.techniques.map((t: string) => <span key={t} className="badge b-gray">{t}</span>)}<AiStatus s={d.ai_status} /></div>
            {d.attack_chain && <div className="mt"><b>Chuỗi tấn công:</b> {d.attack_chain}</div>}
          </div>
        </div>
        <div className="card ai mt">
          <div className="ai-label">Tóm tắt sự cố</div>
          {d.summary}
        </div>
        {!!d.risk_breakdown?.length && (
          <details className="card mt risk-bd">
            <summary><b>Cách tính điểm rủi ro {d.risk}/100</b> <span className="muted" style={{ fontSize: 13 }}>· công thức cố định trong code, tác tử chỉ được chỉnh từ −5 đến +10</span></summary>
            <table className="mt">
              <tbody>
                {d.risk_breakdown.map((x: any, k: number) => (
                  <tr key={k}><td>{x.label}</td><td className="mono" style={{ textAlign: "right", whiteSpace: "nowrap" }}>{x.points > 0 && k > 0 ? "+" : ""}{x.points}</td></tr>
                ))}
                <tr><td><b>Tổng</b></td><td className="mono" style={{ textAlign: "right" }}><b>{d.risk}</b></td></tr>
              </tbody>
            </table>
            <p className="muted" style={{ fontSize: 12.5, marginTop: 8 }}>Ngưỡng của từng rule phát hiện xem ở tab Luật phát hiện; công thức chi tiết trong docs/architecture.md.</p>
          </details>
        )}
        {d.impact && (() => {
          const im = d.impact;
          const cards: [any, string, boolean][] = [
            [<span style={{ color: im.money_out ? "var(--crit)" : undefined }}>{fmtMoney(im.money_out)}</span>, `Tiền đã chuyển ra khỏi ví (${im.transfers} giao dịch)`, im.transfers > 0],
            [im.accounts_targeted, "Tài khoản ví bị nhắm tới", im.accounts_targeted > 0],
            [fmtMoney(im.goods_value_at_risk), `Giá trị giao dịch bị gửi IPN giả tới merchant (${im.ipn_orders_targeted} mã orderId)`, im.ipn_orders_targeted > 0],
            [im.order_views_denied, `Lượt xem giao dịch của người khác bị chặn (${im.order_views_allowed} lượt được phép)`, im.order_views_denied + im.order_views_allowed > 0],
          ];
          const shown = cards.filter((c) => c[2]);
          if (!shown.length) return null;
          return (
            <div className={`grid g${Math.max(2, shown.length)} mt`}>
              {shown.map(([v, l], k) => <div key={k} className="card stat"><div className="v" style={{ fontSize: 22 }}>{v}</div><div className="l">{l}</div></div>)}
            </div>
          );
        })()}
        <div className="grid g2 mt">
          <div>
            <h3>Đối tượng liên quan <span className="muted" style={{ fontSize: 12, fontWeight: 400 }}>· bấm để truy vết</span></h3>
            {[["users", "Tài khoản ví"], ["accounts", "Tài khoản nhận tiền"], ["merchants", "Merchant"], ["ips", "IP"]].map(([k, label]) => (
              (d.entities[k] || []).length > 0 && (
                <div key={k} className="row" style={{ gap: 6, flexWrap: "wrap", marginBottom: 6 }}>
                  <span className="muted" style={{ fontSize: 13, minWidth: 120 }}>{label}</span>
                  {d.entities[k].map((v: string) => <button key={v} className="chip mono" onClick={() => traceOf?.(v)}>{v}</button>)}
                </div>
              )
            ))}
            <div className="row mt" style={{ gap: 8 }}>
              <button className="small" onClick={() => downloadIoc(d.id)}>Xuất IOC (CSV)</button>
              <button className="small" onClick={() => traceOf?.((d.entities.ips || d.entities.users || [])[0])} disabled={!(d.entities.ips || d.entities.users || []).length}>Truy vết từ sự cố này</button>
            </div>
            {!!d.related_incidents?.length && (
              <div className="mt">
                <h3>Sự cố khác cùng đối tượng</h3>
                {d.related_incidents.map((r: any) => (
                  <button key={r.id} className="ov-inc click" onClick={() => openIncident?.(r.id)} style={{ width: "100%", marginBottom: 6 }}>
                    <span className="r" style={{ color: riskColor(r.risk) }}>{r.risk}</span>
                    <span className="b"><b>#{r.id} {r.title}</b><span className="muted" style={{ fontSize: 12 }}>{fmtTime(r.first_seen)} · chung: {r.shared.join(", ")}</span></span>
                  </button>
                ))}
              </div>
            )}
          </div>
          <div>
            <h3>Dòng thời gian</h3>
            <div className="timeline">
              {d.timeline.map((t: any, i: number) => (
                <div className="it" key={i}><span className="muted mono">{fmtTime(t.ts)}</span><br />{t.text}</div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="mt2"><Investigation incidentId={id} /></div>

      <div className="row between mt2">
        <h2 style={{ margin: 0 }}>Đề xuất xử lý (mỗi đội duyệt việc trong thẩm quyền, việc vượt quyền thì chuyển lên)</h2>
        {!isLead() && d.proposals.some((p: any) => p.status === "pending" && (p.approver_tier || 3) > tier() && (p.stage === "new" || (p.stage === "triaged" && tier() >= 2))) && (
          <button className="primary" onClick={async () => { await api(`/api/incidents/${id}/escalate`, { method: "POST", json: { note: "" } }); reload(); }}>
            {tier() === 1 ? "True positive, chuyển các việc vượt quyền lên Đội điều tra" : "True positive, chuyển các việc vượt quyền lên Quản lý ATTT"}</button>
        )}
      </div>
      {d.proposals.length === 0 && <p className="muted">Không có đề xuất.</p>}
      {d.proposals.map((p: any) => <ProposalRow key={p.id} p={p} onDone={reload} />)}

      <div className="mt2"><ResponseOptions incidentId={id} /></div>

      <h2 className="mt2">Phía khách hàng</h2>
      <div className="card"><CustomerBlock c={d.customer} /></div>

      <h2 className="mt2">Phát hiện</h2>
      {d.findings.map((f: any) => (
        <div className="card mt" key={f.id}>
          <div className="row"><Sev s={f.severity} /><b>{f.title}</b><span className="badge b-gray">{TYPE_VI[f.attack_type] || f.attack_type}</span>
            <span className="badge b-gray">{f.technique} {f.technique_name}</span><span className="muted">rule {f.rule_id} · độ tin cậy {Math.round(f.confidence * 100)}%</span></div>
          {f.verdict === "needs_validation" && (
            <div className="note mt" style={{ borderLeft: "4px solid var(--high)" }}>
              <b>Cần xác minh.</b> Hai tác tử chưa thống nhất nên hệ thống chưa kết luận và chưa đề xuất hành động.
              {f.open_question && <div style={{ marginTop: 4 }}>Câu hỏi cần làm rõ: <b>{f.open_question}</b></div>}
            </div>
          )}
          <div className="mt"><span className="ai-label">Phân tích: </span>{f.explanation}</div>
          {f.features && (
            <details className="mt"><summary className="muted" style={{ fontSize: 12.5, cursor: "pointer" }}>Chi tiết kỹ thuật (đặc trưng thống kê)</summary>
              <div className="muted mono mt" style={{ fontSize: 12 }}>{JSON.stringify(f.features)}</div></details>
          )}
          {d.coverage.filter((c: any) => c.technique === f.technique).map((c: any) => (
            <div key={c.technique} style={{ fontSize: 12.5 }} className="mt">Rule Coverage: {c.rules.length ? <span className="badge b-low">đã có rule: {c.rules[0]}</span> : <span className="badge b-critical">chưa có rule</span>}</div>
          ))}
        </div>
      ))}

      <div className="mt2" />
      <EvidenceGraph incidentId={id} onOpenIncident={openIncident} />

      {d.vulns.length > 0 && (
        <>
          <h2 className="mt2">Lỗ hổng đang tồn tại trên tài sản thanh toán</h2>
          <p className="muted" style={{ fontSize: 13 }}>Chưa có bằng chứng các lỗ hổng này bị khai thác trong sự cố. Hiển thị để ưu tiên vá.</p>
          <div className="card">
            {d.vulns.map((v: any) => (
              <div key={v.id} className="mt"><b className="mono">{v.id}</b> {v.kev && <span className="badge b-kev">KEV</span>} CVSS {v.cvss} · {v.summary_vi || v.title}</div>
            ))}
          </div>
        </>
      )}

      <h2 className="mt2">Bằng chứng: {d.evidence_total} dòng log</h2>
      <div className="card tablewrap">
        <table>
          <thead><tr><th>ID</th><th>Thời gian</th><th>IP</th><th>Người dùng</th><th>Thiết bị</th><th>Endpoint</th><th>KQ</th><th>Chi tiết</th></tr></thead>
          <tbody>
            {ev.map((e: any) => (
              <tr key={e.id}>
                <td className="mono">{e.id}</td><td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(e.ts)}</td><td className="mono">{e.ip}</td><td>{e.user}</td>
                <td style={{ fontSize: 12 }}>{e.device}</td><td className="mono">{e.method} {e.endpoint}</td>
                <td><span className={`badge ${e.result === "fail" ? "b-critical" : "b-low"}`}>{e.status}</span></td>
                <td className="mono" style={{ fontSize: 11.5 }}>{Object.keys(e.extra || {}).length ? JSON.stringify(e.extra) : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {d.evidence.length > 15 && <button className="small mt" onClick={() => setShowAll(!showAll)}>{showAll ? "Thu gọn" : `Xem tất cả ${d.evidence.length} dòng`}</button>}
      </div>
    </div>
  );
}

function TuningCard({ t, onDone }: { t: any; onDone: () => void }) {
  const [msg, setMsg] = useState("");
  async function apply() {
    try { await api("/api/rules/tuning", { method: "POST", json: { rule: t.rule, value: t.suggested } }); onDone(); }
    catch (e: any) { setMsg(e.message); }
  }
  const bt = t.backtest || {};
  return (
    <div className="card mt" style={{ borderColor: "var(--brand)" }}>
      <div className="row between">
        <div><b>Tăng ngưỡng {t.rule}</b> <span className="muted">({t.description}): {t.current} → <b>{t.suggested}</b></span> <span className="badge b-accent">Chờ duyệt</span></div>
        <button className="primary lead-only" onClick={apply}>Duyệt</button>
      </div>
      <div className="mt" style={{ fontSize: 13.5 }}>
        <span className="ai-label">Lý do: </span>7 ngày qua rule lọc ra {t.signals_7d} tín hiệu, {t.dismissed_7d} tín hiệu ({Math.round(t.ratio * 100)}%) được đánh giá là bình thường.
      </div>
      <div className="muted" style={{ fontSize: 12.5 }}>
        Chạy thử trên log {bt.hours} giờ: {bt.signals_now} tín hiệu → {bt.signals_after} tín hiệu; bỏ {bt.dropped} tín hiệu, trong đó <b style={{ color: bt.dropped_attacks ? "var(--crit)" : undefined }}>{bt.dropped_attacks} từng là tấn công</b>.
      </div>
      {msg && <div className="err mt">{msg}</div>}
    </div>
  );
}

export function Approvals({ tick, go, openIncident }: any) {
  const lead = isLead();
  // mỗi tier thấy hàng đợi của mình: Đội giám sát đề xuất mới, Đội điều tra đề xuất Đội giám sát đã xác nhận, Quản lý ATTT đề xuất Đội điều tra đã xác minh
  const t = tier();
  const myStage = t === 3 ? "escalated" : t === 2 ? "triaged" : "new";
  const [st, setSt] = useState("mine");
  const query = st === "mine" ? `status=pending&stage=${myStage}` : ["new", "triaged", "escalated"].includes(st) ? `status=pending&stage=${st}` : `status=${st}`;
  const { data, reload, err } = useLoad<any[]>(`/api/proposals?${query}`, [tick, st]);
  const { data: ov } = useLoad<any>("/api/overview", [tick, st]);
  const { data: drafts, reload: rd } = useLoad<any[]>("/api/rules/drafts", [tick]);
  const { data: tuning, reload: rt } = useLoad<any[]>("/api/rules/tuning", [tick]);
  const { data: overdue } = useLoad<any[]>("/api/findings?kind=exposure&status=open", [tick]);
  const pendDrafts = (drafts || []).filter((d) => d.status === "draft");
  const tunes = (tuning || []).filter((t) => t.suggested);
  const kevOverdue = (overdue || []).filter((f) => f.kev && f.days_left !== null && f.days_left < 0).slice(0, 5);
  // lỗ hổng không vá được và không có biện pháp tạm: bắt buộc Quản lý ATTT quyết (Đội giám sát không xem được hàng này)
  const { data: mm } = useLoad<any>(t >= 2 ? "/api/vulns/escalations" : null, [tick]);
  const mmItems: any[] = Array.isArray(mm) ? mm : mm?.items || [];
  return (
    <div>
      <div className="grid g4">
        <div className="card stat"><div className="v" style={{ color: "var(--brand)" }}>{ov ? (t === 3 ? ov.to_approve : t === 2 ? ov.to_investigate : ov.to_triage) : "–"}</div><div className="l">Đề xuất xử lý đang chờ bạn</div></div>
        <div className="card stat"><div className="v">{pendDrafts.length}</div><div className="l">Rule mới chờ duyệt</div></div>
        <div className="card stat"><div className="v">{tunes.length}</div><div className="l">Đề xuất chỉnh ngưỡng rule</div></div>
        <div className="card stat"><div className="v" style={{ color: kevOverdue.length ? "var(--crit)" : undefined }}>{kevOverdue.length}</div><div className="l">Lỗ hổng KEV quá hạn cần quyết định</div></div>
      </div>

      <h2 className="mt2">Xử lý sự cố</h2>
      <div className="tabs">
        {([["mine", `Chờ bạn (${ov ? (t === 3 ? ov.to_approve : t === 2 ? ov.to_investigate : ov.to_triage) : 0})`],
           ...([["new", `Chờ Đội giám sát (${ov?.to_triage ?? 0})`], ["triaged", `Chờ Đội điều tra (${ov?.to_investigate ?? 0})`], ["escalated", `Chờ Quản lý ATTT (${ov?.to_approve ?? 0})`]]
             .filter(([k]) => k !== myStage)),
           ["approved", "Đã duyệt"], ["rejected", "Đã từ chối"], ["dismissed", "False positive"]] as [string, string][]
        ).map(([k, v]) => (
          <button key={k} className={st === k ? "active" : ""} onClick={() => setSt(k)}>{v}</button>
        ))}
      </div>
      <Err msg={err} />
      <p className="muted" style={{ fontSize: 13, margin: "6px 0" }}>{t === 3
        ? "Ở đây chỉ có việc tác động hạ tầng (AD, cô lập máy) đã qua Đội giám sát và Đội điều tra. Việc nhẹ và việc ảnh hưởng khách hàng do Đội giám sát, Đội điều tra tự duyệt trong thẩm quyền."
        : t === 2
        ? "Ca Đội giám sát chuyển lên. Việc ảnh hưởng khách hàng (khóa tài khoản, chặn nhận tiền, vá ảo) bạn tự duyệt; việc tác động hạ tầng thì chuyển Quản lý ATTT; báo nhầm thì đóng là false positive."
        : "Xem bằng chứng. Việc nhẹ ở sự cố rủi ro thấp (cảnh báo khách, chặn IP, vô hiệu phiên) bạn tự duyệt; việc nặng hơn thì xác định true positive để chuyển Đội điều tra; báo nhầm thì đóng kèm lý do."}</p>
      {data && data.length === 0 && <div className="card muted">Không có đề xuất.</div>}
      {(data || []).map((p) => <ProposalRow key={p.id} p={p} onDone={reload} openIncident={openIncident} />)}

      <h2 className="mt2">Rule mới do tác tử soạn</h2>
      {!pendDrafts.length && <div className="card muted">Không có rule nháp chờ duyệt. Có thể soạn rule ở tab Luật phát hiện.</div>}
      {pendDrafts.map((d) => <DraftCard key={d.id} d={d} onDone={rd} />)}

      <h2 className="mt2">Chỉnh ngưỡng rule</h2>
      {!tunes.length && <div className="card muted">Chưa có rule nào báo nhầm đủ nhiều để đề xuất chỉnh ngưỡng (cần từ 5 tín hiệu bị đánh giá là bình thường và tỷ lệ từ 60% trong 7 ngày).</div>}
      {tunes.map((t) => <TuningCard key={t.rule} t={t} onDone={rt} />)}

      <h2 className="mt2">Lỗ hổng đang bị khai thác đã quá hạn vá</h2>
      {!kevOverdue.length && <div className="card muted">Không có.</div>}
      {kevOverdue.length > 0 && (
        <div className="card">
          <table><tbody>
            {kevOverdue.map((f) => (
              <tr key={f.id} className="click" onClick={() => go && go("vulns")}><td className="mono"><b>{f.vuln_id}</b></td><td className="mono">{f.package} {f.version}</td><td><span className="badge b-critical">Quá hạn {-f.days_left} ngày</span></td></tr>
            ))}
          </tbody></table>
          <button className="small mt" onClick={() => go && go("vulns")}>Mở tab Lỗ hổng để giao vá hoặc chấp nhận rủi ro</button>
        </div>
      )}
      {t >= 2 && (
        <>
          <h2 className="mt2">Lỗ hổng chờ quản lý quyết ({mmItems.length})</h2>
          <p className="muted" style={{ fontSize: 12.5 }}>Không vá được và không có biện pháp giảm thiểu tạm thời nào. Quản lý ATTT phải chọn: chấp nhận rủi ro có thời hạn, hoặc buộc vá.</p>
          {!mmItems.length && <div className="card muted">Không có.</div>}
          {mmItems.length > 0 && (
            <div className="card">
              <table><tbody>
                {mmItems.map((f: any) => (
                  <tr key={f.id} className="click" onClick={() => go && go("vulns")}>
                    <td className="mono"><b>{f.vuln_id}</b></td><td className="mono">{f.package} {f.version}</td>
                    <td>{f.patch?.cannot_patch?.reason || ""}</td>
                    <td><span className="badge b-critical">Chờ quản lý quyết</span></td>
                  </tr>
                ))}
              </tbody></table>
              <button className="small mt" onClick={() => go && go("vulns")}>Mở tab Lỗ hổng để quyết định</button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

export function Audit({ tick }: any) {
  const { data, err } = useLoad<any[]>("/api/audit", [tick]);
  const { data: notes } = useLoad<any[]>("/api/notifications", [tick]);
  return (
    <div>
      <div className="card">
        <h2>Nhật ký kiểm toán</h2>
        <p className="muted">Chỉ thêm, không sửa, không xóa được qua giao diện hay API.</p>
        <Err msg={err} />
        <table>
          <thead><tr><th>Thời gian</th><th>Người thực hiện</th><th>Hành động</th><th>Chi tiết</th></tr></thead>
          <tbody>
            {(data || []).map((a) => (
              <tr key={a.id}><td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(a.ts)}</td><td>{a.actor}</td><td><span className="badge b-gray">{a.action}</span></td>
                <td>{a.detail}{a.evidence_ids.length > 0 && <div className="muted" style={{ fontSize: 12 }}>Bằng chứng: {a.evidence_ids.slice(0, 10).join(", ")}</div>}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="card mt">
        <h2>Thông báo đã gửi</h2>
        <table><tbody>
          {(notes || []).map((n) => <tr key={n.id}><td className="mono" style={{ whiteSpace: "nowrap" }}>{fmtTime(n.created_at)}</td><td>{n.target_type === "merchant" ? "Merchant" : "Người dùng"} <b>{n.target}</b></td><td>{n.message}</td></tr>)}
        </tbody></table>
      </div>
    </div>
  );
}
