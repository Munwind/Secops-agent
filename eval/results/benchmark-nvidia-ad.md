# So sánh cấu hình tác tử

- Thời điểm: 26/11/2026 18:19 · LLM: **nvidia** (mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b; mô hình lớn nvidia/nemotron-3.5-lightning-30b-a3b)
- Bộ log: `..\eval\ad\ad.jsonl` (SHA-256 `c643aed916a71a67…`): 44122 dòng, 56 vụ tấn công, 32 ca khó; rule lọc ra 89 tín hiệu trong 4.47s
- Precision tính trên cảnh báo (tín hiệu được giữ, kể cả 'cần xác minh'); recall tính theo vụ tấn công; FPR = số tín hiệu bình thường bị giữ / số tín hiệu bình thường.
- Thời gian ra kết luận: đồng hồ thật cho mỗi tín hiệu (lô 5 tín hiệu), gồm thời gian chờ LLM và hàng đợi RPM; không gồm thời gian chờ 65s khi gửi lại.
- Gọi LLM và token: đọc từ bảng agent_runs (telemetry), cache LLM tắt. 'Cần xác minh' = tín hiệu kết thúc ở trạng thái needs_validation.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR (KTC 95%) | TP / FP | Cần xác minh | LLM chưa trả lời | Kết luận/tín hiệu P50 / P95 (s) | Gọi LLM (request) | Token vào / ra | LLM P50 / P95 (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Chỉ rule | 0.63 (0.53–0.72) | 1.00 (0.94–1.00) | 0.77 | 1.00 (0.90–1.00) | 56 / 33 | 0/89 (0%) | 0 | 0.000 / 0.001 | 0 (0) | 0 / 0 | – / – |
| Rule + playbook (không LLM) | 0.63 (0.53–0.72) | 1.00 (0.94–1.00) | 0.77 | 1.00 (0.90–1.00) | 56 / 33 | 0/89 (0%) | 0 | 0.000 / 0.001 | 0 (0) | 0 / 0 | – / – |
| Một tác tử (không phản biện) | 0.68 (0.57–0.78) | 0.96 (0.88–0.99) | 0.80 | 0.76 (0.59–0.87) | 54 / 25 | 0/89 (0%) | 0 | 5.854 / 12.133 | 18 (19) | 185.117 / 18.087 | 5.85 / 10.61 |
| Đa tác tử (phân loại + phản biện) | 0.63 (0.53–0.72) | 1.00 (0.94–1.00) | 0.77 | 1.00 (0.90–1.00) | 56 / 33 | 36/89 (40%) | 0 | 10.260 / 31.146 | 34 (39) | 254.483 / 24.566 | 5.45 / 17.79 |
| Đa tác tử + Supervisor điều tra cho ca cần xác minh | 0.63 (0.53–0.72) | 1.00 (0.94–1.00) | 0.77 | 1.00 (0.90–1.00) | 56 / 33 | 33/89 (37%) | 0 | 18.169 / 49.183 | 34 (39) | 254.483 / 24.566 | 5.45 / 17.79 |
| Đa tác tử, phản biện trên mô hình lớn | bỏ qua: LLM_MODEL_LARGE chưa cấu hình (đang trùng mô hình thường nvidia/nemotron-3.5-lightning-30b-a3b) | | | | | | | | | | |

- Adaptive: điều tra 36 tín hiệu cần xác minh; kết luận tấn công 3, bình thường 0, chưa kết luận 33. Số gọi LLM của adaptive gồm cả phần đa tác tử.

### Supervisor điều tra trên các ca cần xác minh

Chỉ kết luận đã chốt với độ tin cậy từ 0,6 mới đổi kết quả; còn lại giữ ở trạng thái cần chuyên viên xác minh.

| Kết luận của supervisor | Đúng | Sai |
|---|---|---|
| Tấn công | 1 | 2 (thật ra bình thường) |
| Bình thường | 0 | 0 (thật ra là tấn công, bị loại nhầm) |
| Chưa kết luận (vẫn chuyển chuyên viên) | 33 ca: 7 tấn công, 26 bình thường | |

- Mã bằng chứng bịa bị loại: 22 mã trên 7 ca. Số đếm không kiểm được bị gắn cờ: 46 trên 13 ca.
- Thời gian mỗi ca: trung vị 23.5 s, lớn nhất 59.8 s.

| Rule | Thật | Mô hình kết luận | Trạng thái | Độ tin cậy | Số lượng / chất lượng / nhất quán / độ phủ | Dừng vì | Ghi chú |
|---|---|---|---|---|---|---|---|
| R-KERBEROAST | tấn công | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-KERBEROAST | tấn công | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 0.67 | rounds |  |
| R-KERBEROAST | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.38 / 1.0 | rounds |  |
| R-KERBEROAST | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.36 / 1.0 | rounds |  |
| R-KERBEROAST | tấn công | attack | concluded | 0.82 | 1.0 / 1.0 / 0.3 / 1.0 | done |  |
| R-KERBEROAST | tấn công | undetermined | needs_analyst | 0.28 | 0.0 / 0.0 / 0.3 / 1.0 | rounds |  |
| R-KERBEROAST | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-KERBEROAST | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-KERBEROAST | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | attack | concluded | 0.69 | 0.33 / 1.0 / 0.43 / 1.0 | done |  |
| R-DCSYNC | bình thường | attack | concluded | 0.69 | 0.33 / 1.0 / 0.43 / 1.0 | done |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.43 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.7 / 1.0 | rounds |  |
| R-DCSYNC | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-TICKET | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-TICKET | bình thường | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-TICKET | bình thường | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 0.67 | rounds |  |
| R-TICKET | tấn công | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.43 / 0.67 | rounds |  |
| R-TICKET | tấn công | undetermined | needs_analyst | 0.59 | 0.5 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-TICKET | tấn công | undetermined | needs_analyst | 0.59 | 0.33 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 0.67 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.63 / 0.67 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 0.83 / 1.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.34 / 1.0 | rounds |  |
| R-RANSOM | tấn công | undetermined | needs_analyst | 0.28 | 0.0 / 0.0 / 0.3 / 1.0 | rounds |  |
| R-RANSOM | bình thường | undetermined | needs_analyst | 0.59 | 1.0 / 1.0 / 0.3 / 1.0 | rounds |  |

## Recall theo loại tấn công (phát hiện / tổng)

| Loại | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|
| dcsync | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 |
| kerberoasting | 17/17 | 17/17 | 17/17 | 17/17 | 17/17 |
| ransomware | 13/13 | 13/13 | 13/13 | 13/13 | 13/13 |
| ticket_forgery | 13/13 | 13/13 | 11/13 | 13/13 | 13/13 |

## Báo nhầm trên ca khó (số bị giữ thành cảnh báo / số ca)

| Ca khó | Số ca | Chỉ rule | Rule + playbook (không LLM) | Một tác tử (không phản biện) | Đa tác tử (phân loại + phản biện) | Đa tác tử + Supervisor điều tra cho ca cần xác minh |
|---|---|---|---|---|---|---|
| hard-aadsync | 12 | 12 | 12 | 12 | 12 | 12 |
| hard-backup | 4 | 4 | 4 | 2 | 4 | 4 |
| hard-deploy | 3 | 3 | 3 | 3 | 3 | 3 |
| hard-legacyrc4 | 3 | 3 | 3 | 3 | 3 | 3 |
| hard-logrotate | 2 | 2 | 2 | 2 | 2 | 2 |
| hard-maintenance | 5 | 5 | 5 | 2 | 5 | 5 |
| hard-ticketpolicy | 3 | 3 | 3 | 0 | 3 | 3 |

## Số lần gọi LLM theo tác vụ

- Một tác tử (không phản biện): triage: 18; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 116s
- Đa tác tử (phân loại + phản biện): review: 16, triage: 18; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 242s
- Đa tác tử + Supervisor điều tra cho ca cần xác minh: review: 16, triage: 18; lỗi/không sẵn sàng 0, sai schema 0; tổng thời gian 931s

Giới hạn: bộ log do nhóm sinh bằng bộ sinh của nhóm (xem eval/blind/README.md). Kết quả trên log thật có thể khác.
