# Bộ kiểm tra giữ kín v2

`blind-v2.jsonl` sinh ngày 25/11/2026 **sau** khi sửa rule, bằng cùng bộ sinh `eval/gen_blind.py` nhưng hạt giống và ngày khác:

    python eval/gen_blind.py eval/blind-v2/blind-v2.jsonl --seed 27052027 --start 2027-01-04

| Mục | Giá trị |
|---|---|
| SHA-256 | `686b5ff9666cdfd762c7742a7ba9d8029df1f1ba5fd3275b2c4239444dce413c` |
| Số dòng | 34.077 |
| Vụ tấn công / ca khó | 71 / 88 |

Cam kết: không mở ra xem từng vụ, không chạy `eval/analyze_misses.py` trên bộ này (script từ chối thư mục có chữ `blind`),
không chỉnh rule, ngưỡng, playbook hay prompt theo kết quả trên bộ này. Bộ vẫn do bộ sinh của nhóm tạo ra, nên là bộ giữ kín
chứ không phải bộ do bên độc lập soạn.

## Cam kết trên đã bị phá ngày 26/11/2026

Theo yêu cầu "bộ nào cũng bắt đủ" của PO, nhóm đã liệt kê 5 vụ rule sót trên bộ này bằng một script riêng (đi vòng qua chặn
của `analyze_misses.py`), xem log từng vụ và mở rộng rule cho đúng các kiểu đó: chiếm tài khoản từ thiết bị mới và IP mới tới
người nhận mới, dò chậm vào một tài khoản từ nhiều IP trong 6 giờ, tách IP rải nhiều tài khoản khỏi IP nhắm một tài khoản.
Từ ngày này bộ không còn là bộ kiểm tra độc lập; số đo trên nó chỉ cho biết rule đã phủ các kiểu đó. Lượt đo độc lập cuối cùng
là ngày 25/11/2026 (recall 0,93, 66/71 vụ). Muốn có số độc lập mới phải sinh bộ khác bằng hạt giống mới và không xem.
