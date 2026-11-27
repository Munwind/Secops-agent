# Kết quả đánh giá Log Anomaly Agent

- Thời điểm: 24/11/2026 15:02 · LLM: **off** (nvidia/nemotron-3.5-lightning-30b-a3b)
- Dữ liệu: 26.554 dòng, 76 vụ tấn công, 70 ca khó hợp lệ
- Rule lọc ra 137 tín hiệu (1.00s); agent gọi LLM 1 lần, trung bình 0.05s/lần; 137 tín hiệu LLM không trả lời (dùng playbook hoặc giữ kết quả rule)
- Playbook tất định tự quyết được 7/137 tín hiệu; 130 tín hiệu thuộc vùng xám cần LLM
- Lưu ý: bộ log và ngưỡng playbook đều do đội thiết kế, nên kết quả trên bộ này có thể cao hơn trên log thật.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR trên tín hiệu bình thường | TP | FP | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|---|---|
| Chỉ rule thống kê | 0.71 (0.63–0.78) | 0.80 (0.70–0.88) | 0.75 | 1.00 (40/40) | 97 | 40 | 137/137 (giảm 0%) |
| Rule + playbook (không LLM) | 0.75 (0.67–0.81) | 0.80 (0.70–0.88) | 0.77 | 0.82 (33/40) | 97 | 33 | 130/137 (giảm 5%) |
| Rule + agent | 0.75 (0.67–0.81) | 0.80 (0.70–0.88) | 0.77 | 0.82 (33/40) | 97 | 33 | 130/137 (giảm 5%) |

- Độ trễ phát hiện theo thời gian log (từ sự kiện tấn công đầu tiên tới lúc rule đủ ngưỡng): TB 1614.5s · P50 20.0s · P95 4338.3s. Chưa gồm thời gian gọi LLM (TB 0.0s/lần).
- Ai quyết định ở cấu hình Rule + agent: playbook: 7, rule: 130 (llm = LLM trả lời; playbook = luật tất định thắng; rule = LLM không trả lời, giữ kết quả rule)

## Theo loại tấn công

| Loại | Cấu hình | Precision | Recall | Phát hiện / tổng |
|---|---|---|---|---|
| account_takeover | Chỉ rule thống kê | 1.00 | 0.88 | 7/8 |
| account_takeover | Rule + playbook (không LLM) | 1.00 | 0.88 | 7/8 |
| account_takeover | Rule + agent | 1.00 | 0.88 | 7/8 |
| admin_abuse | Chỉ rule thống kê | 1.00 | 0.50 | 3/6 |
| admin_abuse | Rule + playbook (không LLM) | 1.00 | 0.50 | 3/6 |
| admin_abuse | Rule + agent | 1.00 | 0.50 | 3/6 |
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
| money_mule | Chỉ rule thống kê | 0.43 | 0.75 | 6/8 |
| money_mule | Rule + playbook (không LLM) | 0.43 | 0.75 | 6/8 |
| money_mule | Rule + agent | 0.43 | 0.75 | 6/8 |
| otp_abuse | Chỉ rule thống kê | 1.00 | 0.62 | 5/8 |
| otp_abuse | Rule + playbook (không LLM) | 1.00 | 0.62 | 5/8 |
| otp_abuse | Rule + agent | 1.00 | 0.62 | 5/8 |
| session_hijack | Chỉ rule thống kê | 0.17 | 0.25 | 2/8 |
| session_hijack | Rule + playbook (không LLM) | 0.17 | 0.25 | 2/8 |
| session_hijack | Rule + agent | 0.17 | 0.25 | 2/8 |

## Báo nhầm trên ca khó (tỷ lệ = số báo nhầm / số ca khó loại đó)

| Ca khó | Số ca | Chỉ rule thống kê | Rule + playbook (không LLM) | Rule + agent |
|---|---|---|---|---|
| hard-adminlate | 4 | 0 (0%) | 0 (0%) | 0 (0%) |
| hard-benignquery | 6 | 2 (33%) | 2 (33%) | 2 (33%) |
| hard-forgot | 15 | 15 (100%) | 8 (53%) | 8 (53%) |
| hard-netswitch | 10 | 10 (100%) | 10 (100%) | 10 (100%) |
| hard-officenat | 5 | 5 (100%) | 5 (100%) | 5 (100%) |
| hard-otptypo | 10 | 0 (0%) | 0 (0%) | 0 (0%) |
| hard-rent | 8 | 8 (100%) | 8 (100%) | 8 (100%) |
| hard-travel | 12 | 0 (0%) | 0 (0%) | 0 (0%) |

Mục tiêu (ưu tiên không bỏ sót): recall ≥ 0,95 và precision ≥ 0,80: **CHƯA ĐẠT, báo PO trước khi chỉnh**.
Mục tiêu chặt (cận dưới KTC 95%: recall ≥ 0,90, precision ≥ 0,70): **CHƯA ĐẠT**.

## Tác tử phản biện (ba trạng thái)

- Phản biện được hỏi 0 lượt, trả lời 0 lượt.

| Kết luận | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có mức độ, có đề xuất) | 97 | 33 |
| Cần xác minh (giữ cảnh báo, không đề xuất) | 0 | 0 |
| Loại | 0 | 7 |

Precision trên cảnh báo đã xác nhận: **0.75** (97/130).
