"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

export const SEV_VI: Record<string, string> = { critical: "Nghiêm trọng", high: "Cao", medium: "Trung bình", low: "Thấp" };
export const TYPE_VI: Record<string, string> = {
  brute_force: "Dò mật khẩu",
  ipn_forgery: "Giả mạo IPN",
  idor_enumeration: "Dò mã giao dịch",
  account_takeover: "Chiếm tài khoản",
  exploit_attempt: "Dò khai thác lỗ hổng",
  money_mule: "Tài khoản nhận tiền đáng ngờ",
  session_hijack: "Phiên đăng nhập bị đánh cắp",
  otp_abuse: "Dò hoặc dội mã OTP",
  api_abuse: "Lạm dụng tần suất API",
  admin_abuse: "Truy cập bất thường trang quản trị",
  suspicious: "Đáng ngờ",
  benign: "Bình thường",
};

export function Sev({ s }: { s: string }) {
  return <span className={`badge b-${s}`}>{SEV_VI[s] || s}</span>;
}

export function AiStatus({ s }: { s: string }) {
  if (s === "done") return <span className="badge b-ai">Đã phân tích</span>;
  if (s === "pending") return <span className="badge b-gray" title="Đang hiển thị kết quả sơ bộ, bản phân tích đầy đủ sẽ cập nhật sau">Đang phân tích</span>;
  return <span className="badge b-gray">Rule</span>;
}

export function riskColor(r: number) {
  return r >= 80 ? "var(--crit)" : r >= 60 ? "var(--high)" : r >= 40 ? "var(--med)" : "var(--low)";
}

export function useLoad<T = any>(path: string | null, deps: any[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);
  const reload = async () => {
    if (!path) return;
    setLoading(true);
    try {
      setData(await api<T>(path));
      setErr("");
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setLoading(false);
    }
  };
  useEffect(() => {
    reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps]);
  return { data, err, loading, reload, setData };
}

export function Err({ msg }: { msg?: string }) {
  return msg ? <div className="err mt">{msg}</div> : null;
}

export function Days({ d }: { d: number | null | undefined }) {
  if (d === null || d === undefined) return <span className="muted">-</span>;
  if (d < 0) return <span className="badge b-critical">Quá hạn {-d} ngày</span>;
  if (d <= 7) return <span className="badge b-high">Còn {d} ngày</span>;
  return <span className="badge b-low">Còn {d} ngày</span>;
}
