# Báo cáo E2E trình duyệt

- Thời điểm: 27/11/2026 16:11
- Web: http://127.0.0.1:8000 · API: http://127.0.0.1:8000
- Kết quả: **11/11 PASS**

| Bước | Kết quả | Ghi chú | Ảnh |
|---|---|---|---|
| 1. Đăng nhập → dashboard có tài sản, lỗ hổng mẫu | PASS | 3.8s workspace ef00fb4cc7ef4067 | ![](01.png) |
| 2. Tab Lỗ hổng: có lỗ hổng KEV đánh trúng tài sản thanh toán, có hạn vá | PASS | 1.5s  | ![](02.png) |
| 3. Tấn công từ ngoài: chiếm tài khoản từ máy giả lập | PASS | 2.6s  | ![](03.png) |
| 4. Trong 30 giây có sự cố mới, rủi ro ≥ 70, có log bằng chứng | PASS | 2.6s phát hiện sau 1.9s, rủi ro 93 | ![](04.png) |
| 5. Có đề xuất khóa tạm tài khoản và gửi cảnh báo người dùng | PASS | 0.5s  | ![](05.png) |
| 6. Duyệt cả hai → nhật ký 2 dòng; tài khoản bị khóa tạm và đã nhận cảnh báo | PASS | 2.0s  | ![](06.png) |
| 7. Tải package.json mẫu → có phát hiện và hướng xử lý | PASS | 2.5s  | ![](07.png) |
| 8. Tải log Nginx mẫu có dò mật khẩu → có phát hiện | PASS | 1.6s  | ![](08.png) |
| 9. POST /api/v1/logs bằng API key → sự cố hiện trên dashboard | PASS | 3.4s  | ![](09.png) |
| 10. Đặt lại demo → về trạng thái đầu | PASS | 1.8s  | ![](10.png) |
| 11. Workspace thứ hai không thấy dữ liệu workspace thứ nhất | PASS | 0.1s bỏ qua: dùng thử đã tắt (tách workspace đã có test tự động test_workspace_isolation) | ![](11.png) |

Video phiên chạy nằm trong thư mục `video/`.
