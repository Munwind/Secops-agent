# Runbook triển khai (free tier)

Các bước tạo tài khoản là việc của PO (plan mục 2b). Không dán API key vào chat hay commit vào repo.

## 1. GitHub
1. Tạo repo trống, push mã nguồn lên nhánh `main`.
2. Settings → Secrets and variables → Actions:
   - Secrets: `RENDER_DEPLOY_HOOK`, `VERCEL_TOKEN`, `VERCEL_ORG_ID`, `VERCEL_PROJECT_ID`.
   - Variables: `BACKEND_URL` (vd `https://secops-agents.onrender.com`).

## 2. Render (backend + Postgres), khoảng 10 phút
1. Đăng nhập render.com bằng GitHub (không cần thẻ).
2. New → Blueprint → chọn repo → Render đọc `render.yaml`, tạo web service `secops-agents` và DB `secops-db`.
3. Điền biến `sync: false`: `NVIDIA_API_KEY`, `DEMO_PASSWORD`, `CORS_ORIGINS` (= URL Vercel, vd `https://secops-agents.vercel.app`).
4. Service → Settings → Deploy Hook → copy vào secret `RENDER_DEPLOY_HOOK` ở GitHub.
5. Kiểm tra: `curl https://<app>.onrender.com/health` trả `{"ok": true, "llm_mode": "nvidia", ...}`.

Postgres free hết hạn sau 30 ngày (+14 ngày ân hạn): tạo ngày 24/11 thì dùng được qua TechDay. Log cũ hơn 3 ngày tự xóa để dưới 1 GB.

## 3. Vercel (dashboard)
1. Đăng nhập vercel.com bằng GitHub → Add New Project → chọn repo, **Root Directory = `web`**.
2. Environment Variables: `NEXT_PUBLIC_API_URL = https://<app>.onrender.com`.
3. Deploy. Lấy token (Account Settings → Tokens), `orgId`/`projectId` (file `.vercel/project.json` sau `npx vercel link`) cho CI.

## 4. Giữ server thức và báo lỗi (NFR-1)
UptimeRobot (free): monitor HTTP(s) `https://<app>.onrender.com/health`, chu kỳ 5–10 phút, cảnh báo qua email/app điện thoại.

## 5. Kiểm tra sau deploy
```bash
make e2e WEB=https://<app>.vercel.app API=https://<app>.onrender.com
```
Báo cáo và ảnh chụp ghi vào `tests/reports/e2e/`.

## 6. Diễn tập dựng lại (NFR-6)
Xóa service + DB trên một tài khoản Render thử, làm lại bước 2–3, bấm giờ; mục tiêu dưới 15 phút.

## Sự cố thường gặp
| Hiện tượng | Xử lý |
|---|---|
| Dashboard báo "Failed to fetch" | Kiểm `CORS_ORIGINS` trên Render có đúng URL Vercel; backend có đang ngủ (mở `/health`) |
| Phát hiện hiện "AI đang bận" | NVIDIA trả 429 hoặc hết lượt 30 req/phút; hệ thống vẫn chạy tầng rule, job nền sẽ bổ sung |
| `/health` có `"llm_mode": "fake"` | Chưa đặt `NVIDIA_API_KEY` |
| DB đầy | Giảm `LOG_RETENTION_DAYS`, hoặc tắt traffic nền `TRAFFIC_ENABLED=false` |
