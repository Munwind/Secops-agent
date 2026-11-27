# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 24/11/2026 10:05 · LLM: **nvidia** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 49.122 dòng, 107 vụ tấn công, 144 ca khó hợp lệ
- Rule lọc ra 198 tín hiệu (1.30s); agent gọi LLM 127 lần, trung bình 13.92s/lần; 2 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 58/198 tín hiệu; 140 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.54 (0.47–0.61) | 1.00 (0.97–1.00) | 0.70 | 1.00 (91/91) | 107 | 91 | 198/198 (giảm 0%) |
| Rule + playbook (không LLM) | 0.76 (0.69–0.83) | 1.00 (0.97–1.00) | 0.87 | 0.36 (33/91) | 107 | 33 | 140/198 (giảm 29%) |
| Rule + agent | 0.79 (0.71–0.85) | 1.00 (0.97–1.00) | 0.88 | 0.32 (29/91) | 107 | 29 | 136/198 (giảm 31%) |

- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB 154.1s · P50 24.8s · P95 1480.0s. Chưa gồm thời gian gọi LLM (TB 13.9s/lần).
- Ai quyết định ở cấu hình Rule + agent: llm: 185, playbook: 11, rule: 2 (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| account_takeover | Chỉ rule thống kê | 0.39 | 1.00 | 19/19 |
| account_takeover | Rule + playbook (không LLM) | 0.76 | 1.00 | 19/19 |
| account_takeover | Rule + agent | 0.76 | 1.00 | 19/19 |
| admin_abuse | Chỉ rule thống kê | 1.00 | 1.00 | 4/4 |
| admin_abuse | Rule + playbook (không LLM) | 1.00 | 1.00 | 4/4 |
| admin_abuse | Rule + agent | 1.00 | 1.00 | 4/4 |
| api_abuse | Chỉ rule thống kê | 0.50 | 1.00 | 4/4 |
| api_abuse | Rule + playbook (không LLM) | 0.50 | 1.00 | 4/4 |
| api_abuse | Rule + agent | 0.80 | 1.00 | 4/4 |
| brute_force | Chỉ rule thống kê | 0.39 | 1.00 | 26/26 |
| brute_force | Rule + playbook (không LLM) | 0.79 | 1.00 | 26/26 |
| brute_force | Rule + agent | 0.79 | 1.00 | 26/26 |
| exploit_attempt | Chỉ rule thống kê | 1.00 | 1.00 | 12/12 |
| exploit_attempt | Rule + playbook (không LLM) | 1.00 | 1.00 | 12/12 |
| exploit_attempt | Rule + agent | 1.00 | 1.00 | 12/12 |
| idor_enumeration | Chỉ rule thống kê | 1.00 | 1.00 | 14/14 |
| idor_enumeration | Rule + playbook (không LLM) | 1.00 | 1.00 | 14/14 |
| idor_enumeration | Rule + agent | 1.00 | 1.00 | 14/14 |
| ipn_forgery | Chỉ rule thống kê | 0.91 | 1.00 | 10/10 |
| ipn_forgery | Rule + playbook (không LLM) | 1.00 | 1.00 | 10/10 |
| ipn_forgery | Rule + agent | 1.00 | 1.00 | 10/10 |
| money_mule | Chỉ rule thống kê | 0.43 | 1.00 | 6/6 |
| money_mule | Rule + playbook (không LLM) | 0.43 | 1.00 | 6/6 |
| money_mule | Rule + agent | 0.43 | 1.00 | 6/6 |
| otp_abuse | Chỉ rule thống kê | 1.00 | 1.00 | 6/6 |
| otp_abuse | Rule + playbook (không LLM) | 1.00 | 1.00 | 6/6 |
| otp_abuse | Rule + agent | 1.00 | 1.00 | 6/6 |
| session_hijack | Chỉ rule thống kê | 0.43 | 1.00 | 6/6 |
| session_hijack | Rule + playbook (không LLM) | 0.43 | 1.00 | 6/6 |
| session_hijack | Rule + agent | 0.46 | 1.00 | 6/6 |

## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)

| Ca khó | Số ca | Chỉ rule thống kê | Rule + playbook (không LLM) | Rule + agent |
|---|---|---|---|---|
| hard-adminwork | 4 | 0 (0%) | 0 (0%) | 0 (0%) |
| hard-forgot | 40 | 40 (100%) | 7 (18%) | 7 (18%) |
| hard-ipnretry | 40 | 1 (2%) | 0 (0%) | 0 (0%) |
| hard-netswitch | 8 | 8 (100%) | 8 (100%) | 7 (88%) |
| hard-newphone | 30 | 30 (100%) | 6 (20%) | 6 (20%) |
| hard-officenat | 4 | 4 (100%) | 4 (100%) | 1 (25%) |
| hard-otptypo | 12 | 1 (8%) | 1 (8%) | 1 (8%) |
| hard-sharedfund | 6 | 6 (100%) | 6 (100%) | 6 (100%) |

Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **ĐẠT**.

## Tác tử phản biện (ba trạng thái)

- Phản biện được hỏi 93 lượt, trả lời 34 lượt.

| Kết luận | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có mức độ, có đề xuất) | 108 | 0 |
| Cần xác minh (giữ cảnh báo, không đề xuất) | 0 | 28 |
| Loại | 0 | 62 |

Precision trên cảnh báo đã xác nhận: **1.00** (108/108).
