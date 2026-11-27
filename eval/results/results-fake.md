# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 23/11/2026 13:11 · LLM: **fake** (mặc định)
- Dữ liệu: 47.413 dòng. 51 vụ tấn công. 110 ca khó hợp lệ
- Rule lọc ra 122 tín hiệu (0.35s); agent gọi LLM 25 lần, trung bình 0.00s/lần; 0 tín hiệu LLM không trả lời (giữ kết quả rule)

> **CẢNH BÁO: đây là LLM GIẢ (tầng T1).** Số liệu chỉ dùng kiểm luồng code, KHÔNG đưa vào slide. Chạy lại với NVIDIA_API_KEY để có số thật.

| Cấu hình | Precision | Recall | TP | FP | Độ trễ phát hiện TB (s, theo log) |
|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.42 | 1.00 | 51 | 71 | 34.3 |
| Rule + agent | 0.88 | 1.00 | 51 | 7 | 34.3 |

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| account_takeover | Chỉ rule thống kê | 0.33 | 1.00 | 15/15 |
| account_takeover | Rule + agent | 1.00 | 1.00 | 15/15 |
| brute_force | Chỉ rule thống kê | 0.29 | 1.00 | 16/16 |
| brute_force | Rule + agent | 0.70 | 1.00 | 16/16 |
| idor_enumeration | Chỉ rule thống kê | 1.00 | 1.00 | 10/10 |
| idor_enumeration | Rule + agent | 1.00 | 1.00 | 10/10 |
| ipn_forgery | Chỉ rule thống kê | 0.91 | 1.00 | 10/10 |
| ipn_forgery | Rule + agent | 1.00 | 1.00 | 10/10 |

## Báo sai theo nguồn (ca khó là chỗ agent tạo khác biệt)

| Nguồn báo sai | Chỉ rule | Rule + agent |
|---|---|---|
| hard-forgot | 40 | 7 |
| hard-ipnretry | 1 | 0 |
| hard-newphone | 30 | 0 |

Mục tiêu precision ≥ 0,90 và recall ≥ 0,85: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
