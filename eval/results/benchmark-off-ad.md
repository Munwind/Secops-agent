# So sánh cấu hình tác tử

- Thời điểm: 26/11/2026 12:10 · LLM: **off** (mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b; mô hình lớn nvidia/nemotron-3.5-lightning-30b-a3b)
- Bộ log: `..\eval\ad\ad.jsonl` (SHA-256 `c643aed916a71a67…`): 44122 dòng, 56 vụ tấn công, 32 ca khó; rule lọc ra 84 tín hiệu trong 7.28s
- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.
- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.
- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ rule | 0.62 (0.51–0.72) | 0.93 (0.83–0.97) | 0.74 | 1.00 (0.89–1.00) | 52 / 32 | 0/84 (0%) | 0 | 0.000 / 0.000 | 0 (0) | 0 / 0 | – / – |
| Rule + playbook (không LLM) | 0.62 (0.51–0.72) | 0.93 (0.83–0.97) | 0.74 | 1.00 (0.89–1.00) | 52 / 32 | 0/84 (0%) | 0 | 0.000 / 0.000 | 0 (0) | 0 / 0 | – / – |

## Recall theo loại tấn công (phát hiện / tổng)

| Loại | Chỉ rule | Rule + playbook (không LLM) |
|---|---|---|
| dcsync | 13/13 | 13/13 |
| kerberoasting | 14/17 | 14/17 |
| ransomware | 13/13 | 13/13 |
| ticket_forgery | 12/13 | 12/13 |

## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)

| Ca khó | Số ca | Chỉ rule | Rule + playbook (không LLM) |
|---|---|---|---|
| hard-aadsync | 12 | 12 | 12 |
| hard-backup | 4 | 4 | 4 |
| hard-deploy | 3 | 3 | 3 |
| hard-legacyrc4 | 3 | 3 | 3 |
| hard-logrotate | 2 | 2 | 2 |
| hard-maintenance | 5 | 5 | 5 |
| hard-ticketpolicy | 3 | 3 | 3 |

## Số lần gọi LLM theo tác vụ


Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác.
