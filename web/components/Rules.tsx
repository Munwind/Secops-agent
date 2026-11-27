"use client";
import { useState } from "react";
import { FilePlus2 } from "lucide-react";
import { api, fmtTime } from "@/lib/api";
import { Err, useLoad } from "./ui";

export function DraftCard({ d, onDone }: { d: any; onDone: () => void }) {
  const [rej, setRej] = useState(false);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");
  const bt = d.backtest || {};
  async function decide(kind: "approve" | "reject") {
    try {
      await api(`/api/rules/drafts/${d.id}/${kind}`, { method: "POST", json: { reason } });
      onDone();
    } catch (e: any) { setMsg(e.message); }
  }
  return (
    <div className="card mt" style={{ borderColor: d.status === "draft" ? "var(--brand)" : undefined }}>
      <div className="row between">
        <div>
          <b>#{d.id} {d.title}</b>{" "}
          <span className="badge b-gray">{d.cve || d.technique}</span>{" "}
          {d.status === "draft" ? <span className="badge b-accent">Chờ duyệt</span> : d.status === "approved" ? <span className="badge b-low">Đã duyệt</span> : <span className="badge b-gray">Đã từ chối</span>}
        </div>
        {d.status === "draft" && (
          <div className="row">
            <button className="primary lead-only" onClick={() => decide("approve")}>Duyệt đưa vào kho</button>
            <button className="lead-only" onClick={() => setRej(!rej)}>Từ chối</button>
          </div>
        )}
      </div>
      <div className="grid g4 mt">
        <div className="card stat"><div className="v" style={{ fontSize: 22 }}>{bt.scanned ?? 0}</div><div className="l">dòng log đã quét ({bt.hours} giờ)</div></div>
        <div className="card stat"><div className="v" style={{ fontSize: 22 }}>{bt.matched ?? 0}</div><div className="l">dòng khớp rule</div></div>
        <div className="card stat"><div className="v" style={{ fontSize: 22 }}>{bt.in_known_incidents ?? 0}</div><div className="l">khớp nằm trong sự cố đã biết</div></div>
        <div className="card stat"><div className="v" style={{ fontSize: 22, color: bt.outside_incidents ? "var(--high)" : undefined }}>{bt.outside_incidents ?? 0}</div><div className="l">khớp ngoài sự cố (có thể báo nhầm)</div></div>
      </div>
      <details className="mt" open={d.status === "draft"}><summary className="muted" style={{ cursor: "pointer", fontSize: 13 }}>Nội dung rule Sigma (YAML)</summary><pre className="mt">{d.yaml}</pre></details>
      {d.decided_at && <div className="muted" style={{ fontSize: 12.5 }}>{d.decided_by} · {fmtTime(d.decided_at)} {d.reject_reason && `· Lý do: ${d.reject_reason}`}</div>}
      {rej && (
        <div className="row mt">
          <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Lý do từ chối (bắt buộc)" style={{ maxWidth: 420 }} />
          <button onClick={() => decide("reject")} disabled={reason.trim().length < 3}>Xác nhận từ chối</button>
        </div>
      )}
      {msg && <div className="note mt">{msg}</div>}
    </div>
  );
}

const POLICY_VI: Record<string, [string, string]> = {
  virtual_patch: ["Vá ảo", "Chặn payload khai thác CVE ngay tại lớp API trong lúc chờ vá thật"],
  login_throttle: ["Siết đăng nhập theo IP", "IP sai mật khẩu quá nhiều lần trong 5 phút bị khóa đăng nhập tạm 15 phút"],
  beneficiary_cooldown: ["Thời gian chờ với người thụ hưởng mới", "Chặn chuyển trên 2 triệu đồng tới người thụ hưởng vừa thêm trong 30 phút"],
  recipient_block: ["Tạm chặn nhận tiền", "Không cho chuyển tiền vào tài khoản đang nhận tiền từ nhiều nạn nhân, chờ đối soát"],
};

function Prevention({ tick }: any) {
  const { data, reload } = useLoad<any[]>("/api/prevention", [tick]);
  async function off(id: number) {
    await api(`/api/prevention/${id}/disable`, { method: "POST" });
    reload();
  }
  return (
    <div className="card mt2">
      <h2>Biện pháp phòng ngừa</h2>
      <p className="muted" style={{ fontSize: 13 }}>Tác tử đề xuất kèm sự cố, trưởng nhóm ATTT duyệt thì bật. Sau khi bật, cùng kiểu tấn công bị chặn ngay từ đầu thay vì chỉ bị phát hiện.</p>
      {data && !data.length && <p className="muted">Chưa có biện pháp nào được bật.</p>}
      <table><tbody>
        {(data || []).map((x) => (
          <tr key={x.id}>
            <td><b>{(POLICY_VI[x.kind] || [x.kind])[0]}</b> {x.target !== "all" && <code>{x.target}</code>}
              <div className="muted" style={{ fontSize: 12.5 }}>{(POLICY_VI[x.kind] || ["", ""])[1]}</div></td>
            <td>{x.enabled ? <span className="badge b-low">Đang bật</span> : <span className="badge b-gray">Đã tắt</span>}</td>
            <td className="muted" style={{ fontSize: 12.5 }}>{x.approved_by} · {fmtTime(x.created_at)}</td>
            <td style={{ textAlign: "right" }}>{x.enabled && <button className="small lead-only" onClick={() => off(x.id)}>Tắt</button>}</td>
          </tr>
        ))}
      </tbody></table>
    </div>
  );
}

export default function Rules({ tick }: any) {
  const { data: cov, reload: rc } = useLoad<any>("/api/coverage", [tick]);
  const { data: drafts, reload: rd, err } = useLoad<any[]>("/api/rules/drafts", [tick]);
  const [busy, setBusy] = useState("");
  const [msg, setMsg] = useState("");
  async function author(key: string, kind: string) {
    setBusy(key); setMsg("");
    try {
      await api("/api/rules/drafts", { method: "POST", json: kind === "cve" ? { cve: key } : { technique: key } });
      rd(); rc();
    } catch (e: any) { setMsg(e.message); } finally { setBusy(""); }
  }
  const gaps = [...(cov?.items || []), ...(cov?.cve_items || [])].filter((i: any) => !i.rules.length);
  const pendingKeys = new Set((drafts || []).filter((d) => d.status === "draft").map((d) => d.cve || d.technique));
  return (
    <div>
      <div className="grid g4">
        <div className="card stat"><div className="v">{cov ? `${cov.techniques_covered}/${cov.techniques_total}` : "–"}</div><div className="l">kỹ thuật tấn công trong tuần đã có rule</div></div>
        <div className="card stat"><div className="v">{cov ? `${cov.cves_covered}/${cov.cves_total}` : "–"}</div><div className="l">CVE đánh trúng tài sản đã có rule phát hiện khai thác</div></div>
        <div className="card stat"><div className="v">{cov?.rules?.length ?? "–"}</div><div className="l">rule trong kho (gồm rule đã duyệt)</div></div>
        <div className="card stat"><div className="v" style={{ color: "var(--brand)" }}>{(drafts || []).filter((d) => d.status === "draft").length}</div><div className="l">rule nháp chờ duyệt</div></div>
      </div>

      <div className="card mt">
        <div className="card-h"><h2>Chỗ trống trong giám sát</h2></div>
        <p className="muted" style={{ fontSize: 13 }}>Kỹ thuật tấn công đã xuất hiện và CVE đang đánh trúng tài sản nhưng chưa có rule phát hiện. Tác tử soạn rule nháp, chạy thử trên log 24 giờ gần nhất; rule chỉ có hiệu lực khi được duyệt.</p>
        {!gaps.length && <p className="muted">Không có chỗ trống.</p>}
        <div className="tablewrap">
          <table>
            <thead><tr><th>Loại</th><th>Mã</th><th></th></tr></thead>
            <tbody>
              {gaps.slice(0, 25).map((g: any) => (
                <tr key={g.key}>
                  <td>{g.kind === "cve" ? "CVE" : "Kỹ thuật ATT&CK"}</td>
                  <td className="mono">{g.key}</td>
                  <td style={{ textAlign: "right" }}>
                    {pendingKeys.has(g.key) ? <span className="badge b-accent">Đã có bản nháp</span> : (
                      <button className="small" onClick={() => author(g.key, g.kind)} disabled={!!busy}><FilePlus2 size={13} /> {busy === g.key ? "Đang soạn…" : "Soạn rule"}</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {msg && <div className="note mt">{msg}</div>}
      </div>

      <h2 className="mt2">Rule nháp</h2>
      <Err msg={err} />
      {drafts && !drafts.length && <div className="card muted">Chưa có rule nháp.</div>}
      {(drafts || []).map((d) => <DraftCard key={d.id} d={d} onDone={() => { rd(); rc(); }} />)}

      <Prevention tick={tick} />

      <div className="card mt2">
        <h2>Kho rule</h2>
        <table>
          <thead><tr><th>Rule</th><th>Mức</th><th>Kỹ thuật / CVE</th><th>Nguồn</th></tr></thead>
          <tbody>
            {(cov?.rules || []).map((r: any) => (
              <tr key={r.id}><td>{r.title}</td><td><span className="badge b-gray">{r.level}</span></td><td className="mono">{[...r.techniques, ...r.cves].join(", ")}</td><td>{r.source === "draft" ? "Tác tử soạn, đã duyệt" : "Kho có sẵn"}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
