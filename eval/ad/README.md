# Bộ đánh giá hạ tầng mẫu (AD mẫu + EDR mẫu)

`ad.jsonl` sinh ngày 26/11/2026 bằng `eval/gen_ad.py` (hàm sinh event dùng chung với log live trong `backend/app/target/ad.py`, `endpoint.py`):

    cd backend && python ../eval/gen_ad.py            # mặc định --seed 20261126, ghi eval/ad/ad.jsonl

| Mục | Giá trị |
|---|---|
| SHA-256 | `c643aed916a71a67cbdc71d8c22ea661024037f15deb91e68502161af770de20` |
| Số dòng | 44.122 (8 giờ traffic nền của miền `vimau.local`: 2 DC, 7 máy chủ, 60 máy trạm, 60 nhân viên, 2 quản trị viên, 7 tài khoản dịch vụ) |
| Vụ tấn công | 56: Kerberoasting 17, DCSync 13, vé Kerberos tự tạo 13, mã hóa dữ liệu 13 (gồm 3 chiến dịch nhiều bước, mỗi chiến dịch 4 vụ) |
| Ca khó hợp lệ | 32: đồng bộ danh tính định kỳ 12, quản trị viên bảo trì 5, ứng dụng cũ RC4 3, đổi chính sách vé 3, sao lưu hàng nghìn tệp 4 (2 ca có dọn bản sao bóng cũ), triển khai 3, xoay vòng log 2 |

Biến thể cố ý lách rule: Kerberoasting xin vé AES (3), Kerberoasting xin chậm (3), vé tự tạo thời hạn 24 giờ (2) và 10 giờ (1), mã hóa ghi đè không đổi tên (1),
mã hóa chỉ xóa bản sao bóng (2) hoặc chỉ đổi tên (2), DCSync bằng tài khoản máy của máy trạm (2) và bị từ chối (2).

Đo:

    cd backend && LLM_MODE=off python ../eval/run_eval.py ../eval/ad/ad.jsonl                          # -> results/results-off-ad.md
    cd backend && LLM_MODE=nvidia python ../eval/run_benchmark.py ../eval/ad/ad.jsonl --configs multi_agent  # -> results/benchmark-nvidia-ad.md

Lưu ý: đây là bộ phát triển, không phải bộ giữ kín. Trong lúc làm, cách gom cụm của R-RANSOM, mật độ traffic nền và việc tránh hai vụ
trùng tài khoản/máy trong ±15 phút được sửa sau khi xem kết quả trên các bản sinh trước; ngưỡng rule đặt trước và không đổi.
Bộ do bộ sinh của nhóm tạo ra; trên log Windows thật kết quả có thể thấp hơn nhiều.
