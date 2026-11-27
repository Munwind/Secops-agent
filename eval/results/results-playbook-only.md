# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 23/11/2026 19:45 · LLM: **off** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 47.413 dòng, 51 vụ tấn công, 110 ca khó hợp lệ
- Rule lọc ra 122 tín hiệu (0.20s); agent gọi LLM 1 lần, trung bình 0.01s/lần; 122 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 58/122 tín hiệu; 64 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision | Recall | TP | FP | Độ trễ phát hiện TB (s, theo log) |
|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.42 | 1.00 | 51 | 71 | 34.3 |
| Rule + playbook (không LLM) | 0.80 | 1.00 | 51 | 13 | 34.3 |
| Rule + agent | 0.80 | 1.00 | 51 | 13 | 34.3 |

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| account_takeover | Chỉ rule thống kê | 0.33 | 1.00 | 15/15 |
| account_takeover | Rule + playbook (không LLM) | 0.71 | 1.00 | 15/15 |
| account_takeover | Rule + agent | 0.71 | 1.00 | 15/15 |
| brute_force | Chỉ rule thống kê | 0.29 | 1.00 | 16/16 |
| brute_force | Rule + playbook (không LLM) | 0.70 | 1.00 | 16/16 |
| brute_force | Rule + agent | 0.70 | 1.00 | 16/16 |
| idor_enumeration | Chỉ rule thống kê | 1.00 | 1.00 | 10/10 |
| idor_enumeration | Rule + playbook (không LLM) | 1.00 | 1.00 | 10/10 |
| idor_enumeration | Rule + agent | 1.00 | 1.00 | 10/10 |
| ipn_forgery | Chỉ rule thống kê | 0.91 | 1.00 | 10/10 |
| ipn_forgery | Rule + playbook (không LLM) | 1.00 | 1.00 | 10/10 |
| ipn_forgery | Rule + agent | 1.00 | 1.00 | 10/10 |

## Báo sai theo nguồn (ca khó là chỗ agent tạo khác biệt)

| Nguồn báo sai | Chỉ rule | Rule + agent |
|---|---|---|
| hard-forgot | 40 | 7 |
| hard-ipnretry | 1 | 0 |
| hard-newphone | 30 | 6 |

Mục tiêu precision ≥ 0,90 và recall ≥ 0,85: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
