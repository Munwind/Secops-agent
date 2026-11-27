# So sánh cấu hình tác tử

- Thời điểm: 25/11/2026 15:36 · LLM: **fake** (mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b; mô hình lớn nvidia/nemotron-3.5-lightning-30b-a3b)
- Bộ log: `eval\blind\blind.jsonl` (SHA-256 `6f3ce92e86caab31…`): 33622 dòng, 71 vụ tấn công, 88 ca khó; rule lọc ra 153 tín hiệu trong 1.00s
- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.
- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.
- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.

> **CẢNH BÁO: LLM GIẢ.** Bảng này chỉ để kiểm luồng của bộ đánh giá. KHÔNG dùng số này trong README, slide hay báo cáo.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ rule | 0.64 (0.56–0.71) | 0.90 (0.81–0.95) | 0.75 | 1.00 (0.93–1.00) | 98 / 55 | 0/153 (0%) | 0 | 0.000 / 0.001 | 0 (0) | 0 / 0 | – / – |
| Rule + playbook (không LLM) | 0.72 (0.63–0.78) | 0.90 (0.81–0.95) | 0.80 | 0.71 (0.58–0.81) | 98 / 39 | 0/153 (0%) | 0 | 0.000 / 0.001 | 0 (0) | 0 / 0 | – / – |
| Một tác tử (không phản biện) | 0.88 (0.81–0.93) | 0.83 (0.73–0.90) | 0.86 | 0.22 (0.13–0.34) | 91 / 12 | 4/153 (3%) | 0 | 0.002 / 0.007 | 31 (31) | 101.967 / 10.848 (ước lượng 31/31) | 0.00 / 0.00 |
| Đa tác tử (phân loại + phản biện) | 0.75 (0.67–0.82) | 0.83 (0.73–0.90) | 0.79 | 0.55 (0.42–0.67) | 91 / 30 | 22/153 (14%) | 0 | 0.003 / 0.007 | 52 (52) | 134.764 / 13.484 (ước lượng 52/52) | 0.00 / 0.00 |
| Đa tác tử + Supervisor điều tra cho ca cần xác minh | 0.75 (0.67–0.82) | 0.83 (0.73–0.90) | 0.79 | 0.55 (0.42–0.67) | 91 / 30 | 22/153 (14%) | 0 | 0.003 / 0.107 | 90 (90) | 222.847 / 22.519 (ước lượng 90/90) | 0.00 / 0.00 |
| Đa tác tử, phản biện trên mô hình lớn | bỏ qua: LLM_MODEL_LARGE chưa cấu hình (đang trùng mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b) | | | | | | | | | | |

- Adaptive: điều tra 22 tín hiệu cần xác minh; kết luận tấn công 0, bình thường 0, chưa kết luận 22. Số gọi LLM của adaptive gồm cả phần đa tác tử.

## Recall theo loại tấn công (phát hiện / tổng)

| Loại | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|
| account_takeover | 8/10 | 8/10 | 8/10 | 5/10 | 5/10 |
| admin_abuse | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| api_abuse | 5/5 | 5/5 | 5/5 | 4/5 | 4/5 |
| brute_force | 7/11 | 7/11 | 7/11 | 7/11 | 7/11 |
| exploit_attempt | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| idor_enumeration | 6/7 | 6/7 | 6/7 | 6/7 | 6/7 |
| ipn_forgery | 6/6 | 6/6 | 6/6 | 6/6 | 6/6 |
| money_mule | 7/7 | 7/7 | 5/7 | 7/7 | 7/7 |
| otp_abuse | 7/7 | 7/7 | 6/7 | 6/7 | 6/7 |
| session_hijack | 7/7 | 7/7 | 5/7 | 7/7 | 7/7 |

## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)

| Ca khó | Số ca | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|---|
| hard-adminnight | 4 | 0 | 0 | 0 | 0 | 0 |
| hard-benignquery | 6 | 0 | 0 | 0 | 0 | 0 |
| hard-campusnat | 4 | 4 | 4 | 0 | 0 | 0 |
| hard-familyfund | 8 | 8 | 8 | 0 | 8 | 8 |
| hard-forgot | 20 | 16 | 9 | 9 | 9 | 9 |
| hard-ipnretry | 12 | 1 | 0 | 0 | 0 | 0 |
| hard-newphone | 14 | 8 | 0 | 0 | 0 | 0 |
| hard-otptypo | 10 | 8 | 8 | 3 | 3 | 3 |
| hard-vpn | 10 | 10 | 10 | 0 | 10 | 10 |

## Số lần gọi LLM theo tác vụ

- Một tác tử (không phản biện): triage: 31; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 0s
- Đa tác tử (phân loại + phản biện): review: 21, triage: 31; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 0s
- Đa tác tử + Supervisor điều tra cho ca cần xác minh: investigate: 38, review: 21, triage: 31; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 3s

Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác.
