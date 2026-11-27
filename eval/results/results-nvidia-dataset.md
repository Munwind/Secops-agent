# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 26/11/2026 16:58 · LLM: **nvidia** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 49.122 dòng, 107 vụ tấn công, 144 ca khó hợp lệ
- Rule lọc ra 204 tín hiệu (1.86s); agent gọi LLM 52 lần, trung bình 6.62s/lần; 0 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 58/204 tín hiệu; 146 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.52 (0.46–0.59) | 1.00 (0.97–1.00) | 0.69 | 1.00 (97/97) | 107 | 97 | 204/204 (giảm 0%) |
| Rule + playbook (không LLM) | 0.73 (0.66–0.80) | 1.00 (0.97–1.00) | 0.85 | 0.40 (39/97) | 107 | 39 | 146/204 (giảm 28%) |
| Rule + agent | 0.73 (0.66–0.80) | 1.00 (0.97–1.00) | 0.85 | 0.40 (39/97) | 107 | 39 | 146/204 (giảm 28%) |

- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB 111.5s · P50 24.8s · P95 760.0s. Chưa gồm thời gian gọi LLM (TB 6.6s/lần).
- Ai quyết định ở cấu hình Rule + agent: llm: 192, playbook: 12 (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)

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
| api_abuse | Rule + agent | 0.50 | 1.00 | 4/4 |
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
| otp_abuse | Chỉ rule thống kê | 0.50 | 1.00 | 6/6 |
| otp_abuse | Rule + playbook (không LLM) | 0.50 | 1.00 | 6/6 |
| otp_abuse | Rule + agent | 0.50 | 1.00 | 6/6 |
| session_hijack | Chỉ rule thống kê | 0.43 | 1.00 | 6/6 |
| session_hijack | Rule + playbook (không LLM) | 0.43 | 1.00 | 6/6 |
| session_hijack | Rule + agent | 0.43 | 1.00 | 6/6 |

## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)

| Ca khó | Số ca | Chỉ rule thống kê | Rule + playbook (không LLM) | Rule + agent |
|---|---|---|---|---|
| hard-adminwork | 4 | 0 (0%) | 0 (0%) | 0 (0%) |
| hard-forgot | 40 | 40 (100%) | 7 (18%) | 7 (18%) |
| hard-ipnretry | 40 | 1 (2%) | 0 (0%) | 0 (0%) |
| hard-netswitch | 8 | 8 (100%) | 8 (100%) | 8 (100%) |
| hard-newphone | 30 | 30 (100%) | 6 (20%) | 6 (20%) |
| hard-officenat | 4 | 4 (100%) | 4 (100%) | 4 (100%) |
| hard-otptypo | 12 | 7 (58%) | 7 (58%) | 7 (58%) |
| hard-sharedfund | 6 | 6 (100%) | 6 (100%) | 6 (100%) |

Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **CHƯA ĐẠT**.

## Tác tử phản biện (ba trạng thái)

- Phản biện được hỏi 40 lượt, trả lời 30 lượt.

| Kết luận | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có mức độ, có đề xuất) | 106 | 0 |
| Cần xác minh (giữ cảnh báo, không đề xuất) | 2 | 38 |
| Loại | 0 | 58 |

Precision trên cảnh báo đã xác nhận: **1.00** (106/106).
