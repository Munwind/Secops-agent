"use client";
import { useEffect, useRef, useState } from "react";
import { Activity, Bot, Crosshair, BookOpen, Footprints, Users, FileCode2, ClipboardCheck, KeyRound, LayoutDashboard, Settings as SettingsIcon, UserCircle, UserCog, LogOut, Server, ShieldAlert, Siren, Upload } from "lucide-react";
import { api, API_BASE, getToken, setToken } from "@/lib/api";
import { BRAND } from "@/lib/brand";
import { asRole, session } from "@/lib/session";
import Logo from "@/components/Logo";
import Overview from "@/components/Overview";
import Vulns from "@/components/Vulns";
import { Approvals, Audit, IncidentDetail, IncidentList } from "@/components/Incidents";
import { ApiKeys, Assets, Customers, Uploads } from "@/components/Data";
import Rules from "@/components/Rules";
import Trace from "@/components/Trace";
import AgentOps from "@/components/AgentOps";
import Ioc from "@/components/Ioc";
import { Accounts, Profile, Settings } from "@/components/Admin";

const NAV: { group: string; items: [string, string, any][] }[] = [
  { group: "Giám sát", items: [["overview", "Tổng quan", LayoutDashboard], ["incidents", "Sự cố", Siren], ["approvals", "Chờ duyệt", ClipboardCheck], ["trace", "Truy vết", Footprints],
    ["customers", "Khách hàng & merchant", Users], ["agents", "Hoạt động tác tử", Bot], ["audit", "Nhật ký", Activity]] },
  { group: "Lỗ hổng và luật phát hiện", items: [["vulns", "Lỗ hổng", ShieldAlert], ["assets", "Tài sản", Server], ["rules", "Luật phát hiện", FileCode2], ["ioc", "Danh sách IOC", Crosshair]] },
  { group: "Dữ liệu và API", items: [["uploads", "Dữ liệu của bạn", Upload], ["api", "API", KeyRound]] },
  { group: "Quản trị", items: [["profile", "Hồ sơ cá nhân", UserCircle], ["accounts", "Người dùng và phân quyền", UserCog], ["settings", "Cài đặt", SettingsIcon]] },
];
const TABS: [string, string][] = NAV.flatMap((g) => g.items.map(([k, v]) => [k, v] as [string, string]));


export default function Dashboard() {
  const [me, setMe] = useState<any>(null);
  const [tab, setTab] = useState("overview");
  const [incident, setIncident] = useState<number | null>(null);
  const [traceQ, setTraceQ] = useState("");
  const [tick, setTick] = useState(0);
  const [toast, setToast] = useState("");
  const [showMe, setShowMe] = useState(false);
  const meRef = useRef<HTMLDivElement>(null);
  // thẻ tài khoản tự đóng khi bấm ra ngoài hoặc nhấn Esc
  useEffect(() => {
    if (!showMe) return;
    const out = (e: MouseEvent) => { if (meRef.current && !meRef.current.contains(e.target as Node)) setShowMe(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setShowMe(false); };
    document.addEventListener("mousedown", out);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("mousedown", out); document.removeEventListener("keydown", esc); };
  }, [showMe]);
  const [pending, setPending] = useState(0);
  const [alerts, setAlerts] = useState<any[]>([]);     // sự cố mới chưa xem
  const [openCount, setOpenCount] = useState(0);
  const seen = useRef<Set<number> | null>(null);
  const timer = useRef<any>(null);

  useEffect(() => {
    if (!getToken()) { window.location.href = "../"; return; }
    api("/api/auth/me").then((m) => { session.role = asRole(m.role); setMe(m); }).catch(() => { setToken(""); window.location.href = "../"; });
  }, []);

  useEffect(() => {
    api("/api/overview").then((o) => { setPending(o.pending_proposals); setOpenCount(o.open_incidents); }).catch(() => {});
    // phát hiện sự cố MỚI (lần tải đầu chỉ ghi nhận, không báo)
    api<any[]>("/api/incidents?status=open").then((list) => {
      // Đội giám sát được báo khi có sự cố mới; Đội điều tra khi Đội giám sát đã xác nhận chuyển lên; Quản lý ATTT khi Đội điều tra đã xác minh chuyển lên.
      const lead = session.role === "lead";
      const mine = (i: any) => (lead ? i.escalated_pending > 0 : session.role === "investigator" ? i.triaged_pending > 0 : true);
      if (seen.current === null) { seen.current = new Set(list.filter(mine).map((i) => i.id)); return; }
      const fresh = list.filter((i) => mine(i) && !seen.current!.has(i.id));
      fresh.forEach((i) => seen.current!.add(i.id));
      // popup chỉ cho sự cố rủi ro từ ngưỡng cài đặt (mặc định 60); sự cố thấp hơn vẫn nằm trong danh sách Sự cố
      const loud = session.role !== "analyst" ? fresh : fresh.filter((i) => i.risk >= (me?.alert_risk_threshold ?? 60) && i.source === "live");  // log tải lên đã có kết quả ở tab Dữ liệu
      if (loud.length) setAlerts((a) => [...loud, ...a].slice(0, 3));
    }).catch(() => {});
  }, [tick]);

  // tiêu đề tab trình duyệt báo sự cố mới chưa xem
  useEffect(() => {
    const base = "Hệ thống đa tác tử SecOps";
    document.title = alerts.length ? `(${alerts.length}) Sự cố mới · ${base}` : base;
  }, [alerts]);

  // Cập nhật trực tiếp qua SSE
  useEffect(() => {
    if (!me) return;
    let es: EventSource | null = null;
    let stop = false;
    const connect = () => {
      es = new EventSource(`${API_BASE}/api/stream?token=${encodeURIComponent(getToken())}`);
      es.onmessage = () => {
        clearTimeout(timer.current);
        timer.current = setTimeout(() => setTick((t) => t + 1), 400);
      };
      es.onerror = () => { es?.close(); if (!stop) setTimeout(connect, 5000); };
    };
    connect();
    return () => { stop = true; es?.close(); };
  }, [me]);

  function show(t: string) {
    setToast(t);
    setTimeout(() => setToast(""), 5000);
  }
  function go(t: string) { setTab(t); setIncident(null); }
  function openIncident(id: number) { setTab("incidents"); setIncident(id); setAlerts((a) => a.filter((x) => x.id !== id)); window.scrollTo(0, 0); }
  function traceOf(v: string) { setTraceQ(v); setTab("trace"); setIncident(null); window.scrollTo(0, 0); }
  function reloadMe() { api("/api/auth/me").then((m) => { session.role = asRole(m.role); setMe(m); }).catch(() => {}); }
  function logout() { setToken(""); window.location.href = "../"; }

  if (!me) return <div className="hero muted">Đang tải…</div>;
  const initials = (me.display_name || me.username).trim().split(/\s+/).slice(-2).map((w: string) => w[0]).join("").toUpperCase();
  return (
    <div className={`layout${me.role === "lead" ? "" : " role-analyst"}`}>
      <aside className="side">
        <div className="brand"><Logo size={34} /><div><b>{BRAND}</b></div></div>
        {NAV.map((g) => (
          <div key={g.group}>
            <div className="group">{g.group}</div>
            {g.items.map(([k, v, Icon]) => (
              <button key={k} className={tab === k ? "active" : ""} onClick={() => go(k)}>
                <Icon size={16} /> {v} {k === "approvals" && pending > 0 && <span className="count">{pending}</span>}
                {k === "incidents" && openCount > 0 && <span className={`count${alerts.length ? " pulse" : ""}`}>{openCount}</span>}
              </button>
            ))}
          </div>
        ))}
        <div className="foot" ref={meRef}>
          {showMe && (
            <div className="me-card" role="dialog" aria-label="Tài khoản">
              <div className="me-top">
                <span className="avatar lg">{initials}</span>
                <div><b>{me.display_name}</b><span className="mono">{me.username}</span></div>
              </div>
              <div className="me-role">{me.role === "lead" ? "Quản lý ATTT · được duyệt" : me.role === "investigator" ? "Đội điều tra" : "Đội giám sát"}</div>
              <div className="me-ws">{me.workspace?.name}</div>
              <button onClick={() => { setShowMe(false); go("profile"); }}><UserCircle size={15} /> Hồ sơ cá nhân</button>
              <a href={`${API_BASE}/docs`} target="_blank" rel="noreferrer"><BookOpen size={15} /> Tài liệu API</a>
              <button onClick={logout}><LogOut size={15} /> Đăng xuất</button>
            </div>
          )}
          <button className="avatar-btn" onClick={() => setShowMe((v) => !v)} aria-expanded={showMe} aria-label={`Tài khoản ${me.display_name}`} title={me.display_name}>
            <span className="avatar">{initials}</span>
          </button>
        </div>
      </aside>
      <main className="main">
        {me.role === "analyst" && <div className="role-note">Bạn đang đăng nhập với vai <b>Đội giám sát</b>: theo dõi cảnh báo, tự xử lý việc nhẹ ở sự cố rủi ro thấp (cảnh báo khách, chặn IP, vô hiệu phiên), đóng false positive; ca nặng hơn chuyển <b>Đội điều tra</b>. Việc tác động hạ tầng do <b>Quản lý ATTT</b> duyệt.</div>}
        {me.role === "investigator" && <div className="role-note">Bạn đang đăng nhập với vai <b>Đội điều tra</b>: điều tra các ca Đội giám sát chuyển lên (truy vết, điều tra thêm, đồ thị bằng chứng, IOC), tự duyệt việc ảnh hưởng khách hàng (khóa tài khoản, chặn nhận tiền, vá ảo); việc tác động hạ tầng thì chuyển <b>Quản lý ATTT</b>.</div>}
        {alerts.length > 0 && (
          <div className="alert-stack" role="region" aria-label="Thông báo sự cố mới" aria-live="assertive">
            {alerts.map((i) => (
              <div key={i.id} className={`inc-alert ${i.risk >= 80 ? "crit" : i.risk >= 60 ? "high" : "med"}`}>
                <span className="dot" />
                <div className="body">
                  <div className="lbl">{me.role === "lead" ? `Chờ bạn duyệt · ${i.escalated_by || "chuyên viên"} đã xác minh · rủi ro ${i.risk}/100` : `Sự cố mới · rủi ro ${i.risk}/100`}</div>
                  <div className="ttl">#{i.id} {i.title}</div>
                  <div className="ent">{[...(i.entities.users || []).slice(0, 2), ...(i.entities.merchants || []).slice(0, 1), ...(i.entities.ips || []).slice(0, 1)].join(" · ")}</div>
                </div>
                <button className="ghost x" aria-label="Đóng" onClick={() => setAlerts((a) => a.filter((x) => x.id !== i.id))}>×</button>
                <div className="acts">
                  <button className="primary small" onClick={() => openIncident(i.id)}>Xem ngay</button>
                  <button className="ghost small" onClick={() => setAlerts((a) => a.filter((x) => x.id !== i.id))}>Để sau</button>
                </div>
              </div>
            ))}
          </div>
        )}
        <div className="topbar">
          <h1>{TABS.find((t) => t[0] === tab)?.[1]}</h1>
          <span className="sub"><span className="status-dot" />Đang giám sát · Đội giám sát phân loại, Đội điều tra xác minh, Quản lý ATTT duyệt</span>
        </div>
        {tab === "overview" && <Overview tick={tick} go={go} openIncident={openIncident} />}
        {tab === "vulns" && <Vulns tick={tick} />}
        {tab === "assets" && <Assets tick={tick} />}
        {tab === "rules" && <Rules tick={tick} />}
        {tab === "incidents" && (incident ? <IncidentDetail id={incident} tick={tick} back={() => setIncident(null)} traceOf={traceOf} openIncident={openIncident} /> : <IncidentList tick={tick} openIncident={openIncident} />)}
        {tab === "approvals" && <Approvals tick={tick} go={go} openIncident={openIncident} />}
        {tab === "audit" && <Audit tick={tick} />}
        {tab === "agents" && <AgentOps tick={tick} />}
        {tab === "ioc" && <Ioc tick={tick} />}
        {tab === "trace" && <Trace key={traceQ} q0={traceQ} openIncident={openIncident} />}
        {tab === "uploads" && <Uploads tick={tick} openIncident={openIncident} />}
        {tab === "api" && <ApiKeys />}
        {tab === "customers" && <Customers tick={tick} />}
        {tab === "profile" && <Profile onChanged={reloadMe} />}
        {tab === "accounts" && <Accounts />}
        {tab === "settings" && <Settings onChanged={reloadMe} />}
      </main>
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
