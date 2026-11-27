// Gọi backend FastAPI. Trình duyệt KHÔNG gọi LLM trực tiếp; mọi phân tích AI chạy ở backend.
// Mở file HTML trực tiếp (file://) thì vẫn gọi được server local
const FILE_FALLBACK = typeof window !== "undefined" && window.location.protocol === "file:" ? "http://127.0.0.1:8000" : "";
export const API_BASE: string = (process.env.NEXT_PUBLIC_API_URL || FILE_FALLBACK).replace(/\/$/, "");

const KEY = "secops_token";

export function getToken(): string {
  try {
    return localStorage.getItem(KEY) || "";
  } catch {
    return "";
  }
}

export function setToken(t: string) {
  try {
    if (t) localStorage.setItem(KEY, t);
    else localStorage.removeItem(KEY);
  } catch {
    /* trình duyệt chặn storage: vẫn chạy, chỉ không nhớ phiên */
  }
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function detailText(d: any): string {
  if (!d) return "Lỗi không xác định";
  if (typeof d === "string") return d;
  if (Array.isArray(d)) return d.map((x) => x.msg || JSON.stringify(x)).join("; ");
  if (d.message) return d.message;
  return JSON.stringify(d);
}

export async function api<T = any>(path: string, opts: RequestInit & { json?: any } = {}): Promise<T> {
  const headers: Record<string, string> = { ...(opts.headers as any) };
  const tok = getToken();
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  let body = opts.body;
  if (opts.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.json);
  }
  let r: Response;
  try {
    r = await fetch(API_BASE + path, { ...opts, headers, body });
  } catch {
    throw new ApiError(0, "Không kết nối được máy chủ. Hãy kiểm tra cửa sổ CHAY-DEMO còn đang chạy rồi thử lại.");
  }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("application/json") ? await r.json().catch(() => null) : await r.text();
  if (r.status >= 500) throw new ApiError(r.status, "Máy chủ đang gặp sự cố, vui lòng thử lại sau ít phút.");
  if (!r.ok) throw new ApiError(r.status, detailText(data && (data as any).detail !== undefined ? (data as any).detail : data));
  return data as T;
}

export function fmtTime(s?: string | null): string {
  if (!s) return "-";
  try {
    return new Date(s).toLocaleString("vi-VN", { hour12: false });
  } catch {
    return s;
  }
}

export function fmtMoney(n?: number | null): string {
  if (n === null || n === undefined) return "-";
  return n.toLocaleString("vi-VN") + " đ";
}
