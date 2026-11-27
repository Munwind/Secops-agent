# Checklist bảo mật (R9 · Security Reviewer) — mốc M1

| # | Hạng mục | Trạng thái | Bằng chứng |
|---|---|---|---|
| 1 | Không secret trong repo | Đạt (cần chạy gitleaks trong CI khi có repo GitHub) | `.env` trong `.gitignore`; `SECRET_KEY`, `NVIDIA_API_KEY`, `DEMO_PASSWORD` chỉ đọc từ biến môi trường; `.env.example` không chứa giá trị thật |
| 2 | Mật khẩu lưu dạng hash | Đạt | PBKDF2-SHA256 120.000 vòng cho tài khoản dashboard (`security.py`); người dùng ví giả dùng 20.000 vòng để seed nhanh |
| 3 | Khóa đăng nhập sau 5 lần sai (US-0.4) | Đạt | `test_login_lockout` |
| 4 | Tách workspace (NFR-8) | Đạt | `test_workspace_isolation`: sự cố, đề xuất, log bằng chứng, API key của A không truy cập được từ B |
| 5 | API key chỉ lưu hash, thu hồi được, 401/429 | Đạt | `test_public_api`, `test_api_rate_limit` |
| 6 | Bộ mô phỏng không bắn ra ngoài (US-2.2) | Đạt | Không có tham số mục tiêu; `test_simulator_never_uses_network` chặn mọi transport mạng của httpx |
| 7 | Giới hạn lạm dụng | Đạt | 5 workspace/IP/ngày, 10 lần mô phỏng/giờ/tài khoản, 30 lần tải file/giờ, 20 lần phân tích advisory/giờ, file ≤ 1 MB / 5 MB |
| 8 | Agent không tự hành động | Đạt | Chỉ `POST /api/proposals/{id}/approve` gọi `actions.execute`; chỉ vai trò `lead` duyệt được; hành động ngoài tập cố định bị schema từ chối |
| 9 | Nhật ký kiểm toán không sửa/xóa | Đạt | Không có endpoint PUT/DELETE cho `audit`; `test_account_takeover_full_flow` kiểm 405 |
| 10 | Nhãn `attack_id` không lộ cho agent | Đạt | `pipeline.row_to_event` và `serial.log` bỏ trường này; chỉ nhận header `x-sim-attack` từ client ASGI nội bộ |
| 11 | Dashboard không gọi LLM | Đạt | Không có key LLM ở `web/`; mọi lời gọi qua backend |
| 12 | Next.js không dính lỗ hổng đã biết | Đạt | Dùng 14.2.35 (bản vá bảo mật 12/2025) |

**Rủi ro còn mở (Medium/Low)**
- IP client lấy theo `CF-Connecting-IP` → `True-Client-IP` → phần tử đầu `X-Forwarded-For`. Nếu request không đi qua Cloudflare, kẻ xấu có thể giả IP để vượt giới hạn tạo workspace. Tác động thấp (PO quyết định 23/11: workspace không hết hạn; có thể bật lại bằng WORKSPACE_TTL_DAYS); kiểm lại header thực tế khi lên Render.
- Token dashboard lưu ở `localStorage` (có thể bị đọc nếu có XSS). React tự escape nội dung; không dùng `dangerouslySetInnerHTML`.
- SSE truyền token qua query string (EventSource không gửi header); token có hạn 7 ngày.
- CORS mặc định `*` khi chạy local; trên Render phải đặt `CORS_ORIGINS` = URL Vercel.
