# Quy tắc nghiệp vụ

Ví mẫu là hệ thống giả lập. Quy tắc ở đây mô phỏng cách một ví điện tử tại Việt Nam vận hành, để log và kịch bản tấn công giống thực tế. Ngưỡng nào có văn bản tham chiếu thì ghi nguồn; còn lại là **giả định của đội**. Trước khi dùng cho hệ thống thật cần đối chiếu lại văn bản pháp lý hiện hành.

## 1. Giao dịch chuyển tiền (`backend/app/target/momo.py`)

| Quy tắc | Giá trị mặc định | Biến môi trường | Nguồn / ghi chú |
|---|---|---|---|
| Số tiền tối thiểu | 1.000 đ | `WALLET_MIN_TRANSFER` | Giả định của đội |
| Không chuyển quá số dư | | | Bắt buộc |
| Hạn mức tổng giao dịch của ví | 100.000.000 đ / 30 ngày | `WALLET_MONTHLY_LIMIT` | Tham chiếu Thông tư 23/2019/TT-NHNN (hạn mức 100 triệu đồng/tháng/ví) |
| Xác thực bổ sung khi chuyển lớn | > 10.000.000 đ / lần | `WALLET_STEPUP_PER_TXN` | Tham chiếu ngưỡng của Quyết định 2345/QĐ-NHNN |
| Xác thực bổ sung theo tổng ngày | tổng > 20.000.000 đ / ngày | `WALLET_STEPUP_PER_DAY` | Tham chiếu ngưỡng của Quyết định 2345/QĐ-NHNN |
| Xác thực bổ sung trên thiết bị mới | mọi giao dịch đầu tiên trên thiết bị chưa từng dùng | | Tham chiếu Quyết định 2345/QĐ-NHNN (giao dịch trên thiết bị mới) |
| Mã xác thực | OTP 6 số, hết hạn 5 phút, dùng một lần | | Ví thật dùng sinh trắc học hoặc Smart OTP. Bản demo không có SMS nên trả OTP trong phản hồi (`demo_otp`) |

**Hệ quả cho phát hiện:** OTP hợp lệ **không** chứng minh giao dịch do chủ tài khoản thực hiện. Lừa đảo qua điện thoại để nạn nhân đọc OTP là kiểu chiếm tài khoản phổ biến, nên kịch bản "Chiếm tài khoản" có bước kẻ gian lấy được OTP, và tác tử Log Anomaly được dặn không coi OTP là dấu hiệu an toàn.

## 2. Thông báo thanh toán IPN (`/momo/{ws}/merchant/ipn`)

| Quy tắc | Xử lý |
|---|---|
| Chữ ký HMAC-SHA256 trên chuỗi `accessKey=…&amount=…&…&transId=…` bằng secret key của merchant (cách ký của MoMo) | Sai chữ ký: từ chối (400), ghi lý do `bad_signature` |
| Số tiền phải khớp đơn hàng | Lệch: từ chối (400), `amount_mismatch` |
| Đơn đã thanh toán, cùng `requestId` | Gửi lại hợp lệ (retry): trả 204, không xử lý lần hai (idempotent) |
| Đơn đã thanh toán, `requestId` khác | Phát lại (replay): từ chối (409) |
| `responseTime` lệch quá 15 phút | Từ chối (400), `stale`. Giả định của đội |
| `resultCode` khác 0 | Đơn chuyển sang `failed` |

## 3. Lỗ hổng và hạn vá (`backend/app/agents/exposure.py`)

| Trường hợp | Hạn vá tính từ ngày công bố advisory | Nguồn |
|---|---|---|
| Có trong CISA KEV (đang bị khai thác) | 7 ngày, tính từ ngày muộn hơn giữa ngày công bố và ngày vào KEV | Giả định của đội |
| CVSS ≥ 9 (nghiêm trọng) | 30 ngày | Giả định của đội |
| CVSS 7–8,9 (cao) | 30 ngày | Giả định của đội |
| Còn lại | 90 ngày | Giả định của đội |

Các hạn vá trên là giá trị nhóm tự đặt cho bản demo. Nhóm không viện dẫn tiêu chuẩn tuân thủ (PCI DSS, quy định của NHNN) vì chưa đọc được văn bản gốc; xem `docs/security-review.md`.

OSV không có ngày phát hành bản vá, nên ngày công bố advisory được dùng làm mốc xấp xỉ.

## 4. Phản ứng sự cố

- Đội ATTT **không** có mật khẩu của khách và không đăng nhập vào tài khoản khách. Hệ thống chỉ áp biện pháp lên tài khoản (khóa tạm, hủy phiên) và gửi thông báo; đội ATTT xem trạng thái ở tab Khách hàng & merchant.

- Tác tử chỉ **đề xuất**. Chặn IP, khóa tài khoản, vô hiệu phiên, cảnh báo người dùng, báo merchant chỉ chạy khi vai trò trưởng nhóm ATTT (`lead`) bấm Duyệt.
- Bộ hành động tối thiểu theo loại tấn công là **tất định** (playbook trong code). Tác tử điều phối chỉ viết lý do và có thể bổ sung, không bỏ bớt được:
  - Chiếm tài khoản: khóa tạm tài khoản, cảnh báo chủ tài khoản, chặn IP.
  - Giả mạo IPN: chặn IP, báo merchant.
  - Dò mã giao dịch: vô hiệu phiên, chặn IP.
  - Dò mật khẩu: chặn IP.
- Từ chối phải nhập lý do. Mọi lần duyệt hoặc từ chối ghi vào nhật ký kiểm toán; nhật ký không có chức năng sửa hay xóa.
- Khóa tài khoản đồng thời vô hiệu mọi phiên đăng nhập đang mở.
- Cảnh báo gửi người dùng viết bằng ngôn ngữ phổ thông, không chứa chi tiết kỹ thuật.

## 5. Điểm rủi ro sự cố

Mức độ của sự cố không thấp hơn mức mặc định của rule (chiếm tài khoản và giả mạo IPN là "nghiêm trọng", vì gây mất tiền trực tiếp). Tác tử điều phối chỉ được chỉnh điểm trong khoảng −5 đến +10. Công thức đầy đủ ở `docs/architecture.md`.

## 6. Đối chiếu với MoMo thật (23/11/2026)

| Nội dung | Trong ví mẫu | Nguồn / mức kiểm chứng |
|---|---|---|
| Merchant tạo thanh toán `POST /v2/gateway/api/create`, `requestType` `captureWallet` hoặc `payWithMethod` | `/momo/{ws}/v2/gateway/api/create` | **Đã kiểm** theo mã mẫu chính thức github.com/momo-wallet/payment |
| Chữ ký tạo thanh toán: HMAC-SHA256 trên `accessKey, amount, extraData, ipnUrl, orderId, orderInfo, partnerCode, redirectUrl, requestId, requestType` | `create_signature` | **Đã kiểm** theo mã mẫu chính thức |
| Chữ ký IPN: `accessKey, amount, extraData, message, orderId, orderInfo, orderType, partnerCode, payType, requestId, responseTime, resultCode, transId`; merchant trả HTTP 204 | `ipn_signature`, `/merchant/ipn` | **Chưa kiểm** từ tài liệu chính thức (developers.momo.vn chặn truy cập tự động); theo hiểu biết của đội, cần đối chiếu lại |
| Phía người dùng ví là **giao dịch** (lịch sử, mã giao dịch); **đơn hàng** (`orderId`) là của merchant | Kịch bản "Dò mã giao dịch" trên `/api/payments/{mã}` | Theo cách MoMo trình bày sản phẩm ví và cổng thanh toán |
| Tính năng bảo mật MoMo công bố: cảnh báo tài khoản nhận tiền, phản ánh giao dịch rủi ro, chặn giao dịch bất thường trước khi xác nhận, sinh trắc học, phát hiện mã độc; chứng nhận PCI DSS level 1, ISO 27001:2022 | Chưa mô phỏng "cảnh báo tài khoản nhận tiền" | momo.vn/an-toan-bao-mat (đọc 23/11/2026) |

Việc tiếp theo nên làm để sát thực tế hơn: mô phỏng "tài khoản nhận tiền đáng ngờ" (một tài khoản nhận tiền từ nhiều nạn nhân trong thời gian ngắn, dấu hiệu tài khoản trung gian), và tra cứu trạng thái giao dịch trước khi merchant giao hàng.
