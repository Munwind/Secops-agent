# So sánh cấu hình tác tử

- Thời điểm: 25/11/2026 18:40 · LLM: **nvidia** (mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b; mô hình lớn nvidia/nemotron-3.5-lightning-30b-a3b)
- Bộ log: `..\eval\dev2\dev2.jsonl` (SHA-256 `e8bcaf36ff692764…`): 33003 dòng, 71 vụ tấn công, 88 ca khó; rule lọc ra 60 tín hiệu trong 1.60s
- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.
- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.
- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Đa tác tử (phân loại + phản biện) | 0.87 (0.75–0.93) | 0.39 (0.29–0.51) | 0.54 | 0.47 (0.25–0.70) | 45 / 7 | 6/60 (10%) | 0 | 13.432 / 37.309 | 19 (23) | 113.644 / 16.376 | 6.30 / 13.88 |
| Đa tác tử + Supervisor điều tra cho ca cần xác minh | 0.87 (0.75–0.93) | 0.39 (0.29–0.51) | 0.54 | 0.47 (0.25–0.70) | 45 / 7 | 5/60 (8%) | 0 | 13.432 / 40.323 | 20 (24) | 121.429 / 17.303 | 6.37 / 13.88 |

- Adaptive: điều tra 6 tín hiệu cần xác minh; kết luận tấn công 1, bình thường 0, chưa kết luận 5. Số gọi LLM của adaptive gồm cả phần đa tác tử.

### Supervisor điều tra trên các ca cần xác minh

Chỉ kết luận đã chốt với độ tin cậy từ 0,6 mới đổi kết quả; còn lại giữ ở trạng thái cần chuyên viên xác minh.

| Kết luận của supervisor | Đúng | Sai |
|---|---|---|
| Tấn công | 0 | 1 (thật ra bình thường) |
| Bình thường | 0 | 0 (thật ra là tấn công, bị loại nhầm) |
| Chưa kết luận (vẫn chuyển chuyên viên) | 5 ca: 0 tấn công, 5 bình thường | |

- Mã bằng chứng bịa bị loại: 0 mã trên 0 ca. Số đếm không kiểm được bị gắn cờ: 2 trên 1 ca.
- Thời gian mỗi ca: trung vị 25.9 s, lớn nhất 27.3 s.

| Rule | Thật | Mô hình kết luận | Trạng thái | Độ tin cậy | Số lượng / chất lượng / nhất quán / độ phủ | Dừng vì | Ghi chú |
|---|---|---|---|---|---|---|---|
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.55 / 1.0 | rounds |  |
| R-BRUTE | bình thường | attack | concluded | 0.93 | 1.0 / 1.0 / 0.7 / 1.0 | done |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.55 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.62 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-BRUTE | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.62 / 1.0 | rounds |  |

## Recall theo loại tấn công (phát hiện / tổng)

| Loại | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|
| account_takeover | 0/10 | 0/10 |
| admin_abuse | 0/5 | 0/5 |
| api_abuse | 5/5 | 5/5 |
| brute_force | 10/11 | 10/11 |
| exploit_attempt | 0/6 | 0/6 |
| idor_enumeration | 7/7 | 7/7 |
| ipn_forgery | 6/6 | 6/6 |
| money_mule | 0/7 | 0/7 |
| otp_abuse | 0/7 | 0/7 |
| session_hijack | 0/7 | 0/7 |

## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)

| Ca khó | Số ca | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|
| hard-adminnight | 4 | 0 | 0 |
| hard-benignquery | 6 | 0 | 0 |
| hard-campusnat | 4 | 0 | 0 |
| hard-familyfund | 8 | 0 | 0 |
| hard-forgot | 20 | 7 | 7 |
| hard-ipnretry | 12 | 0 | 0 |
| hard-newphone | 14 | 0 | 0 |
| hard-otptypo | 10 | 0 | 0 |
| hard-vpn | 10 | 0 | 0 |

## Số lần gọi LLM theo tác vụ

- Đa tác tử (phân loại + phản biện): review: 3, triage: 16; lỗi/không sẵn sàng 0, sai schema 5; tổng thời gian 362s
- Đa tác tử + Supervisor điều tra cho ca cần xác minh: review: 3, triage: 17; lỗi/không sẵn sàng 0, sai schema 5; tổng thời gian 142s

Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác.
