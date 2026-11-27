# Báo cáo kiểm thử

Sinh tự động bởi `tests/gen_test_docs.py` lúc 27/11/2026 21:28.

| Loại | Kịch bản | Số ca | PASS | Chưa PASS |
|---|---|---|---|---|
| Test tự động (pytest, LLM giả) | `backend/tests/` | 234 | 234 | 0 |
| E2E trình duyệt, luồng chính | `tests/e2e_browser.py` | 11 | 11 | 0 |
| E2E trình duyệt, điều hướng và quản trị | `tests/e2e_admin.py` | 13 | 13 | 0 |
| **Tổng** | | **258** | **258** | **0** |

- Lượt chạy pytest: 238 lượt (một số ca tham số hóa chạy nhiều biến thể).
- E2E luồng chính chạy lúc 27/11/2026 16:11; E2E quản trị chạy lúc 27/11/2026 16:11. Cả hai chạy với LLM giả.
- Tiêu chí nghiệm thu: 46/46 đạt. User story: 37/37 đạt.

## Ca chưa PASS

Không có.

## Ngoài phạm vi của bộ test này

- Độ chính xác của phát hiện (precision, recall) đo riêng bằng `make eval` với mô hình thật; kết quả ở `eval/results/results-nvidia.md`. Precision hiện 0,75, chưa đạt mục tiêu 0,80.
- Kiểm tải: `tests/load_test.py`, chạy tay khi cần, không nằm trong lượt chạy tự động.
- Chưa kiểm thử trên log thật của một ví điện tử.
