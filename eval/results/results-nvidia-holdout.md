# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 26/11/2026 18:30 · LLM: **nvidia** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 26.554 dòng, 76 vụ tấn công, 70 ca khó hợp lệ
- Rule lọc ra 160 tín hiệu (1.07s); agent gọi LLM 60 lần, trung bình 10.54s/lần; 0 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 7/160 tín hiệu; 153 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.70 (0.62–0.77) | 1.00 (0.95–1.00) | 0.82 | 1.00 (48/48) | 112 | 48 | 160/160 (giảm 0%) |
| Rule + playbook (không LLM) | 0.73 (0.66–0.80) | 1.00 (0.95–1.00) | 0.85 | 0.85 (41/48) | 112 | 41 | 153/160 (giảm 4%) |
| Rule + agent | 0.73 (0.66–0.80) | 1.00 (0.95–1.00) | 0.85 | 0.85 (41/48) | 112 | 41 | 153/160 (giảm 4%) |

- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB 786.7s · P50 25.5s · P95 3296.8s. Chưa gồm thời gian gọi LLM (TB 10.5s/lần).
- Ai quyết định ở cấu hình Rule + agent: llm: 147, playbook: 13 (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| account_takeover | Chỉ rule thống kê | 0.67 | 1.00 | 8/8 |
| account_takeover | Rule + playbook (không LLM) | 0.67 | 1.00 | 8/8 |
| account_takeover | Rule + agent | 0.67 | 1.00 | 8/8 |
| admin_abuse | Chỉ rule thống kê | 1.00 | 1.00 | 6/6 |
| admin_abuse | Rule + playbook (không LLM) | 1.00 | 1.00 | 6/6 |
| admin_abuse | Rule + agent | 1.00 | 1.00 | 6/6 |
| api_abuse | Chỉ rule thống kê | 0.29 | 1.00 | 6/6 |
| api_abuse | Rule + playbook (không LLM) | 0.29 | 1.00 | 6/6 |
| api_abuse | Rule + agent | 0.29 | 1.00 | 6/6 |
| brute_force | Chỉ rule thống kê | 0.53 | 1.00 | 8/8 |
| brute_force | Rule + playbook (không LLM) | 0.68 | 1.00 | 8/8 |
| brute_force | Rule + agent | 0.68 | 1.00 | 8/8 |
| exploit_attempt | Chỉ rule thống kê | 0.80 | 1.00 | 8/8 |
| exploit_attempt | Rule + playbook (không LLM) | 0.80 | 1.00 | 8/8 |
| exploit_attempt | Rule + agent | 0.80 | 1.00 | 8/8 |
| idor_enumeration | Chỉ rule thống kê | 1.00 | 1.00 | 8/8 |
| idor_enumeration | Rule + playbook (không LLM) | 1.00 | 1.00 | 8/8 |
| idor_enumeration | Rule + agent | 1.00 | 1.00 | 8/8 |
| ipn_forgery | Chỉ rule thống kê | 1.00 | 1.00 | 8/8 |
| ipn_forgery | Rule + playbook (không LLM) | 1.00 | 1.00 | 8/8 |
| ipn_forgery | Rule + agent | 1.00 | 1.00 | 8/8 |
| money_mule | Chỉ rule thống kê | 0.50 | 1.00 | 8/8 |
| money_mule | Rule + playbook (không LLM) | 0.50 | 1.00 | 8/8 |
| money_mule | Rule + agent | 0.50 | 1.00 | 8/8 |
| otp_abuse | Chỉ rule thống kê | 0.67 | 1.00 | 8/8 |
| otp_abuse | Rule + playbook (không LLM) | 0.67 | 1.00 | 8/8 |
| otp_abuse | Rule + agent | 0.67 | 1.00 | 8/8 |
| session_hijack | Chỉ rule thống kê | 0.44 | 1.00 | 8/8 |
| session_hijack | Rule + playbook (không LLM) | 0.44 | 1.00 | 8/8 |
| session_hijack | Rule + agent | 0.44 | 1.00 | 8/8 |

## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)

| Ca khó | Số ca | Chỉ rule thống kê | Rule + playbook (không LLM) | Rule + agent |
|---|---|---|---|---|
| hard-adminlate | 4 | 0 (0%) | 0 (0%) | 0 (0%) |
| hard-benignquery | 6 | 2 (33%) | 2 (33%) | 2 (33%) |
| hard-forgot | 15 | 15 (100%) | 8 (53%) | 8 (53%) |
| hard-netswitch | 10 | 10 (100%) | 10 (100%) | 10 (100%) |
| hard-officenat | 5 | 5 (100%) | 5 (100%) | 5 (100%) |
| hard-otptypo | 10 | 4 (40%) | 4 (40%) | 4 (40%) |
| hard-rent | 8 | 8 (100%) | 8 (100%) | 8 (100%) |
| hard-travel | 12 | 4 (33%) | 4 (33%) | 4 (33%) |

Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **CHƯA ĐẠT**.

## Tác tử phản biện (ba trạng thái)

- Phản biện được hỏi 63 lượt, trả lời 53 lượt.

| Kết luận | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có mức độ, có đề xuất) | 98 | 2 |
| Cần xác minh (giữ cảnh báo, không đề xuất) | 14 | 39 |
| Loại | 0 | 7 |

Precision trên cảnh báo đã xác nhận: **0.98** (98/100).
