# Bộ phát triển dev2

Sinh ngày 25/11/2026 bằng `python eval/gen_blind.py eval/dev2/dev2.jsonl --seed 41122026 --start 2026-12-21`
(SHA-256 `e8bcaf36ff6927643d681735a38e0cdce3c09dc3ee1fc92a8778a05dda64d4a1`). Cùng cấu trúc và dải tham số với bộ giữ kín,
khác hạt giống. Bộ này **được** dùng để tìm chỗ rule hở: `python eval/analyze_misses.py eval/dev2/dev2.jsonl`.

Kết quả tầng rule trên dev2: trước khi sửa bắt 60/71 vụ, sau khi sửa 67/71. Bốn rule thêm: rải mật khẩu chậm từ một IP (6 giờ),
dò chia qua nhiều IP chỉ toàn thất bại (5 phút / 1 giờ), dò mã đơn hàng rất chậm (3 giờ), một lần nhập sai OTP từ máy giả lập,
máy đã can thiệp hoặc công cụ script. Bốn rule này không tạo thêm tín hiệu nào trên bộ chính và holdout, và không gây báo nhầm
nào trên cả ba bộ.

Còn sót 4 vụ: 3 vụ chiếm tài khoản bằng mật khẩu đã lộ (đăng nhập đúng ngay lần đầu, cùng loại máy với chủ tài khoản, rồi chuyển tiền)
và 1 vụ dò mật khẩu. Ba vụ chiếm tài khoản không có dấu hiệu nào trong log để phân biệt với chủ tài khoản thật; nhóm không thêm rule
đoán mò cho loại này.
