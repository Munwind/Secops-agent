# Tác tử không được loại hẳn tín hiệu: tính lại từ kết luận đã lưu

Tính bằng `python eval/recompute_no_dismiss.py` từ kết luận mô hình thật của các lượt đo đã ghi (không gọi lại mô hình). Dòng "trước" là phép kiểm: phải khớp số đã công bố.

| Bộ | Cách xử lý | TP / FP | Precision | Recall | F1 | FPR | Cần xác minh | Ca đổi từ loại sang cần xác minh |
|---|---|---|---|---|---|---|---|---|
| Bộ phát triển | trước (tác tử được loại) | 107 / 35 | 0.75 | 1.00 | 0.86 | 0.36 | 0 | 0 |
| Bộ phát triển | sau (tác tử không được loại) | 107 / 39 | 0.73 | 1.00 | 0.85 | 0.40 | 4 | 4 |
| Bộ kiểm định | trước (tác tử được loại) | 111 / 31 | 0.78 | 0.99 | 0.87 | 0.70 | 0 | 0 |
| Bộ kiểm định | sau (tác tử không được loại) | 112 / 37 | 0.75 | 1.00 | 0.86 | 0.84 | 7 | 7 |
| Bộ kiểm tra | trước (tác tử được loại) | 96 / 37 | 0.72 | 0.89 | 0.80 | 0.69 | 40 | 0 |
| Bộ kiểm tra | sau (tác tử không được loại) | 99 / 40 | 0.71 | 0.93 | 0.81 | 0.74 | 46 | 6 |
