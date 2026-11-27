import "./globals.css";
import "./landing.css";
import "./dashboard.css";
import type { ReactNode } from "react";
import { Be_Vietnam_Pro } from "next/font/google";

// Font được tải lúc build và đóng gói cùng trang (không cần mạng khi chạy)
const bvp = Be_Vietnam_Pro({ subsets: ["latin", "vietnamese"], weight: ["400", "500", "600", "700", "800"], variable: "--font-bvp", display: "swap" });

export const metadata = {
  title: "Hệ thống đa tác tử SecOps",
  description: "Công cụ hỗ trợ đội ATTT: đối chiếu lỗ hổng, phân tích log, đề xuất xử lý để người duyệt quyết định.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="vi" className={bvp.variable}>
      <body>{children}</body>
    </html>
  );
}
