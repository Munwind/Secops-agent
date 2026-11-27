"use client";
import { useEffect, useState } from "react";
import { Check, LogIn, ShieldCheck } from "lucide-react";
import { api, API_BASE, setToken } from "@/lib/api";
import { BRAND } from "@/lib/brand";
import Logo from "@/components/Logo";

const BLOCKS = [
  {
    t: "Xem lỗ hổng nào có thể ảnh hưởng hệ thống",
    items: [
      "Lấy danh sách lỗ hổng đã công bố từ CISA KEV và OSV.dev",
      "Đối chiếu theo tên thư viện và phiên bản khai báo trong SBOM hoặc file phụ thuộc",
      "Gợi ý thứ tự ưu tiên và hạn vá cho từng lỗ hổng",
    ],
  },
  {
    t: "Phát hiện một số kiểu tấn công thường gặp",
    items: [
      "10 kiểu, gồm dò mật khẩu, chiếm tài khoản, giả mạo IPN, khai thác lỗ hổng web, lừa chuyển tiền, đánh cắp phiên, dò mã OTP",
      "Mỗi cảnh báo dẫn về các dòng log liên quan để kiểm tra lại",
      "Giảm báo nhầm ở các ca thường gặp như người dùng quên mật khẩu; vẫn có thể sai",
    ],
  },
  {
    t: "Đội ATTT quyết định",
    items: [
      "Chặn IP, khóa tài khoản, gửi cảnh báo chỉ thực hiện khi được duyệt",
      "Lưu nhật ký duyệt, không có chức năng sửa hay xóa",
      "Xuất báo cáo sự cố để lưu hồ sơ",
    ],
  },
];

// [số để đếm (null = hiển thị nguyên văn), hậu tố hoặc chữ, nhãn]
// [x %, y %, kích thước px, độ trễ s]
const SPARKS: [number, number, number, number][] = [
  [8, 22, 18, 0], [22, 74, 12, 1.2], [46, 12, 10, 2.1], [62, 84, 16, 0.6], [78, 30, 22, 1.7], [88, 62, 12, 2.6], [34, 48, 9, 3.1], [70, 8, 11, 0.9],
];

function useReveal() {
  useEffect(() => {
    const els = document.querySelectorAll(".reveal");
    if (!("IntersectionObserver" in window)) {
      els.forEach((e) => e.classList.add("in"));
      return;
    }
    const io = new IntersectionObserver((ents) => ents.forEach((en) => {
      if (en.isIntersecting) {
        en.target.classList.add("in");
        io.unobserve(en.target);
      }
    }), { threshold: 0.15 });
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);
}

export default function Home() {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useReveal();

  async function login(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    // đọc trực tiếp từ form để không lỡ giá trị do trình duyệt tự điền
    const fd = new FormData(e.currentTarget);
    const username = String(fd.get("username") || "").trim();
    const password = String(fd.get("password") || "");
    if (!username || !password) {
      setErr("Vui lòng nhập tên đăng nhập và mật khẩu.");
      return;
    }
    setBusy(true);
    setErr("");
    try {
      const r = await api("/api/auth/login", { method: "POST", json: { username, password } });
      setToken(r.token);
      window.location.href = "dashboard/";
    } catch (ex: any) {
      setErr(ex.message);
      setBusy(false);
    }
  }

  return (
    <div className="lp">
      <section className="lp-hero">
        <div className="lp-rings" aria-hidden="true">{[0, 1, 2, 3, 4, 5, 6].map((i) => <i key={i} style={{ ["--i" as any]: i }} />)}</div>
        <div className="lp-sparks" aria-hidden="true">
          {SPARKS.map(([x, y, s, d], i) => <i key={i} style={{ left: `${x}%`, top: `${y}%`, width: s, height: s, animationDelay: `${d}s` }} />)}
        </div>

        <nav className="lp-nav">
          <div className="brand"><Logo size={38} light />{BRAND}</div>
          <a href={`${API_BASE}/docs`}>Tài liệu API</a>
        </nav>

        <div className="lp-hero-in">
          <div className="lp-copy">
            <span className="lp-eyebrow">MoMo Tech Contest 2026 · An ninh hệ thống</span>
            <h1>
              <span className="g1">Hệ thống</span> <span className="g2">đa tác tử</span><br />
              giám sát an ninh<br />cho đội ATTT
            </h1>
            <p className="lp-lead">
              Bốn tác tử chuyên trách cùng một tác tử điều phối: đối chiếu lỗ hổng đã công bố với thư viện đang dùng, phân tích log để
              phát hiện một số kiểu tấn công thường gặp và đề xuất cách xử lý kèm các dòng log liên quan.
            </p>
          </div>

          <div className="lp-login-wrap">
          <div className="lp-tiles" aria-hidden="true">
            <div className="tile t1"><ShieldCheck size={56} strokeWidth={1.6} /></div>
            <div className="tile t2"><span>✓</span></div>
          </div>
          <form className="lp-login" onSubmit={login} noValidate>
            <div className="lp-login-h"><Logo size={44} /><div><h2>Đăng nhập</h2><span>{BRAND}</span></div></div>
            <p>Nhập tài khoản được cấp trong tài liệu hướng dẫn.</p>
            <label htmlFor="u">Tên đăng nhập</label>
            <input id="u" name="username" autoComplete="username" autoFocus />
            <label htmlFor="p">Mật khẩu</label>
            <input id="p" name="password" type="password" autoComplete="current-password" />
            <button className="primary" type="submit" disabled={busy}>
              <LogIn size={16} /> {busy ? "Đang đăng nhập…" : "Đăng nhập"}
            </button>
            {err && <div className="err" role="alert">{err}</div>}
          </form>
          </div>
        </div>
      </section>

      <main className="lp-body">

        <section className="lp-blocks reveal">
          {BLOCKS.map((b) => (
            <div key={b.t}>
              <h3>{b.t}</h3>
              <ul>{b.items.map((i) => <li key={i}><Check size={16} />{i}</li>)}</ul>
            </div>
          ))}
        </section>

      </main>

      <footer className="lp-foot">
        <span>© 2026 {BRAND}</span><span>Môi trường minh họa, dữ liệu giả lập</span><a href={`${API_BASE}/docs`}>Tài liệu API</a>
      </footer>
    </div>
  );
}
