# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 26/11/2026 12:10 · LLM: **off** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 44.122 dòng, 56 vụ tấn công, 32 ca khó hợp lệ
- Rule lọc ra 84 tín hiệu (7.90s); agent gọi LLM 1 lần, trung bình 1.14s/lần; 84 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 0/84 tín hiệu; 84 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.62 (0.51–0.72) | 0.93 (0.83–0.97) | 0.74 | 1.00 (32/32) | 52 | 32 | 84/84 (giảm 0%) |
| Rule + playbook (không LLM) | 0.62 (0.51–0.72) | 0.93 (0.83–0.97) | 0.74 | 1.00 (32/32) | 52 | 32 | 84/84 (giảm 0%) |
| Rule + agent | 0.62 (0.51–0.72) | 0.93 (0.83–0.97) | 0.74 | 1.00 (32/32) | 52 | 32 | 84/84 (giảm 0%) |

- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB 83.3s · P50 0.0s · P95 280.0s. Chưa gồm thời gian gọi LLM (TB 1.1s/lần).
- Ai quyết định ở cấu hình Rule + agent: rule: 84 (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| dcsync | Chỉ rule thống kê | 0.52 | 1.00 | 13/13 |
| dcsync | Rule + playbook (không LLM) | 0.52 | 1.00 | 13/13 |
| dcsync | Rule + agent | 0.52 | 1.00 | 13/13 |
| kerberoasting | Chỉ rule thống kê | 0.64 | 0.82 | 14/17 |
| kerberoasting | Rule + playbook (không LLM) | 0.64 | 0.82 | 14/17 |
| kerberoasting | Rule + agent | 0.64 | 0.82 | 14/17 |
| ransomware | Chỉ rule thống kê | 0.59 | 1.00 | 13/13 |
| ransomware | Rule + playbook (không LLM) | 0.59 | 1.00 | 13/13 |
| ransomware | Rule + agent | 0.59 | 1.00 | 13/13 |
| ticket_forgery | Chỉ rule thống kê | 0.80 | 0.92 | 12/13 |
| ticket_forgery | Rule + playbook (không LLM) | 0.80 | 0.92 | 12/13 |
| ticket_forgery | Rule + agent | 0.80 | 0.92 | 12/13 |

## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)

| Ca khó | Số ca | Chỉ rule thống kê | Rule + playbook (không LLM) | Rule + agent |
|---|---|---|---|---|
| hard-aadsync | 12 | 12 (100%) | 12 (100%) | 12 (100%) |
| hard-backup | 4 | 4 (100%) | 4 (100%) | 4 (100%) |
| hard-deploy | 3 | 3 (100%) | 3 (100%) | 3 (100%) |
| hard-legacyrc4 | 3 | 3 (100%) | 3 (100%) | 3 (100%) |
| hard-logrotate | 2 | 2 (100%) | 2 (100%) | 2 (100%) |
| hard-maintenance | 5 | 5 (100%) | 5 (100%) | 5 (100%) |
| hard-ticketpolicy | 3 | 3 (100%) | 3 (100%) | 3 (100%) |

Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **CHƯA ĐẠT**.

## Tác tử phản biện (ba trạng thái)

- Phản biện được hỏi 0 lượt, trả lời 0 lượt.

| Kết luận | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có mức độ, có đề xuất) | 52 | 32 |
| Cần xác minh (giữ cảnh báo, không đề xuất) | 0 | 0 |
| Loại | 0 | 0 |

Precision trên cảnh báo đã xác nhận: **0.62** (52/84).
