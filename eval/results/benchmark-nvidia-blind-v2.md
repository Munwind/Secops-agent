# So sánh cấu hình tác tử

- Thời điểm: 27/11/2026 08:43 · LLM: **nvidia** (mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b; mô hình lớn nvidia/nemotron-3.5-lightning-30b-a3b)
- Bộ log: `..\eval\blind-v2\blind-v2.jsonl` (SHA-256 `686b5ff9666cdfd7…`): 34077 dòng, 71 vụ tấn công, 88 ca khó; rule lọc ra 158 tín hiệu trong 1.99s
- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.
- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.
- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ rule | 0.66 (0.58–0.73) | 1.00 (0.95–1.00) | 0.79 | 1.00 (0.93–1.00) | 104 / 54 | 0/158 (0%) | 0 | 0.000 / 0.002 | 0 (0) | 0 / 0 | – / – |
| Rule + playbook (không LLM) | 0.72 (0.64–0.79) | 1.00 (0.95–1.00) | 0.84 | 0.74 (0.61–0.84) | 104 / 40 | 0/158 (0%) | 0 | 0.000 / 0.000 | 0 (0) | 0 / 0 | – / – |
| Một tác tử (không phản biện) | 0.88 (0.81–0.93) | 0.90 (0.81–0.95) | 0.89 | 0.24 (0.15–0.37) | 97 / 13 | 1/158 (1%) | 0 | 5.580 / 10.725 | 32 (32) | 199.164 / 30.425 | 5.57 / 8.88 |
| Đa tác tử (phân loại + phản biện) | 0.72 (0.64–0.79) | 1.00 (0.95–1.00) | 0.84 | 0.74 (0.61–0.84) | 104 / 40 | 52/158 (33%) | 0 | 8.546 / 16.606 | 51 (54) | 257.162 / 43.274 | 5.29 / 13.93 |
| Đa tác tử + Supervisor điều tra cho ca cần xác minh | 0.73 (0.65–0.79) | 1.00 (0.95–1.00) | 0.84 | 0.72 (0.59–0.82) | 104 / 39 | 47/158 (30%) | 0 | 10.469 / 41.991 | 63 (66) | 331.707 / 53.204 | 5.27 / 12.09 |
| Đa tác tử, phản biện trên mô hình lớn | bỏ qua: LLM_MODEL_LARGE chưa cấu hình (đang trùng mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b) | | | | | | | | | | |

- Adaptive: điều tra 52 tín hiệu cần xác minh; kết luận tấn công 4, bình thường 1, chưa kết luận 47. Số gọi LLM của adaptive gồm cả phần đa tác tử.

### Supervisor điều tra trên các ca cần xác minh

Chỉ kết luận đã chốt với độ tin cậy từ 0,6 mới đổi kết quả; còn lại giữ ở trạng thái cần chuyên viên xác minh.

| Kết luận của supervisor | Đúng | Sai |
|---|---|---|
| Tấn công | 1 | 3 (thật ra bình thường) |
| Bình thường | 1 | 0 (thật ra là tấn công, bị loại nhầm) |
| Chưa kết luận (vẫn chuyển chuyên viên) | 47 ca: 13 tấn công, 34 bình thường | |

- Mã bằng chứng bịa bị loại: 11 mã trên 4 ca. Số đếm không kiểm được bị gắn cờ: 13 trên 8 ca.
- Thời gian mỗi ca: trung vị 23.2 s, lớn nhất 42.0 s.

| Rule | Thật | Mô hình kết luận | Trạng thái | Độ tin cậy | Số lượng / chất lượng / nhất quán / độ phủ | Dừng vì | Ghi chú |
|---|---|---|---|---|---|---|---|
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.59 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.62 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.62 / 1.0 | rounds |  |
| R-BRUTE | bình thường | attack | concluded | 0.88 | 0.83 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-BRUTE | bình thường | attack | concluded | 0.93 | 1.0 / 1.0 / 0.7 / 1.0 | done |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.6 / 1.0 | rounds |  |
| R-BRUTE | tấn công | attack | concluded | 0.93 | 1.0 / 1.0 / 0.7 / 1.0 | done |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-ATO | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.38 / 1.0 | rounds |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.4 / 1.0 | rounds |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-ATO | tấn công | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.4 / 1.0 | rounds |  |
| R-EXPLOIT | bình thường | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-EXPLOIT | bình thường | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | tấn công | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-MULE | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.7 / 1.0 | tokens |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | bình thường | attack | concluded | 0.88 | 0.83 / 1.0 / 0.7 / 1.0 | done |  |
| R-MULE | bình thường | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-MULE | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | benign | concluded | 0.66 | 0.33 / 1.0 / 0.3 / 1.0 | done |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-HIJACK | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-OTP | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-OTP | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-OTP | tấn công | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.3 / 1.0 | rounds | Kết luận không khớp với giả thuyết dẫn đầu, nên chưa kết luận. |
| R-OTP | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-OTP | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RATE | bình thường | undetermined | needs_analyst | 0.28 | 0.0 / 0.0 / 0.3 / 1.0 | rounds |  |
| R-RATE | bình thường | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RATE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RATE | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.5 / 1.0 | rounds |  |
| R-ADMIN | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-ADMIN | tấn công | undetermined | needs_analyst | 0.59 | 0.17 / 1.0 / 0.3 / 1.0 | rounds |  |

## Recall theo loại tấn công (phát hiện / tổng)

| Loại | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|
| account_takeover | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| admin_abuse | 5/5 | 5/5 | 3/5 | 5/5 | 5/5 |
| api_abuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| brute_force | 11/11 | 11/11 | 11/11 | 11/11 | 11/11 |
| exploit_attempt | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| idor_enumeration | 7/7 | 7/7 | 7/7 | 7/7 | 7/7 |
| ipn_forgery | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| money_mule | 7/7 | 7/7 | 4/7 | 7/7 | 7/7 |
| otp_abuse | 7/7 | 7/7 | 6/7 | 7/7 | 7/7 |
| session_hijack | 7/7 | 7/7 | 6/7 | 7/7 | 7/7 |

## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)

| Ca khó | Số ca | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|---|
| hard-adminnight | 4 | 0 | 0 | 0 | 0 | 0 |
| hard-benignquery | 6 | 2 | 2 | 2 | 2 | 2 |
| hard-campusnat | 4 | 4 | 4 | 1 | 4 | 4 |
| hard-familyfund | 8 | 8 | 8 | 0 | 8 | 8 |
| hard-forgot | 20 | 16 | 11 | 8 | 11 | 11 |
| hard-ipnretry | 12 | 1 | 0 | 0 | 0 | 0 |
| hard-newphone | 14 | 9 | 1 | 0 | 1 | 1 |
| hard-otptypo | 10 | 4 | 4 | 2 | 4 | 4 |
| hard-vpn | 10 | 10 | 10 | 0 | 10 | 9 |

## Số lần gọi LLM theo tác vụ

- Một tác tử (không phản biện): triage: 32; lỗi/không sẵn sàng 0, sai schema 1; tổng thời gian 265s
- Đa tác tử (phân loại + phản biện): review: 19, triage: 32; lỗi/không sẵn sàng 0, sai schema 1; tổng thời gian 381s
- Đa tác tử + Supervisor điều tra cho ca cần xác minh: investigate: 10, review: 20, triage: 33; lỗi/không sẵn sàng 0, sai schema 1; tổng thời gian 1245s

Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác.
