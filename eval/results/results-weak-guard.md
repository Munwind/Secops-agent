# Chốt chặn bằng chứng mỏng: tính lại nhóm "xác nhận" từ kết luận đã lưu

Tính bằng `python eval/recompute_weak_guard.py` từ kết luận mô hình thật đã lưu (không gọi lại mô hình). Ca bị hạ vẫn là cảnh báo nên precision, recall của hệ thống không đổi.

| Bộ | Xác nhận: tấn công / bình thường (trước) | Xác nhận: tấn công / bình thường (sau) | Ca chuyển sang cần xác minh: tấn công / bình thường |
|---|---|---|---|
| Bộ phát triển | 106 / 0 | 106 / 0 | 0 / 0 |
| Bộ kiểm định | 98 / 2 | 98 / 0 | 0 / 2 |
| Bộ kiểm tra | 90 / 2 | 90 / 2 | 0 / 0 |
| Bộ AD | 48 / 5 | 48 / 5 | 0 / 0 |
