# Rà soát kịch bản, test và đánh giá theo bối cảnh ví điện tử MoMo

Ngày rà: 23/11/2026. Phạm vi: 5 kịch bản tấn công, bộ test tự động, bộ đánh giá, lớp phòng ngừa mới.

## 1. Nguyên tắc của đội

- **Báo thừa còn hơn bỏ sót.** Recall là mục tiêu chính. Ở vùng xám, LLM chỉ được loại một tín hiệu khi độ tin cậy ≥ 0,8. Dưới mức đó, tín hiệu vẫn được giữ thành cảnh báo mức thấp (`BENIGN_MIN_CONFIDENCE` trong `log_anomaly.py`).
- **Phát hiện chưa đủ, phải giảm được tấn công.** Mỗi sự cố có kèm biện pháp phòng ngừa để cùng kiểu tấn công lần sau bị chặn từ đầu.
- **Đội SOC không đăng nhập hay thao tác trực tiếp trên tài khoản khách hàng.** Đội chỉ chặn ở lớp hệ thống (IP, phiên, chính sách) và gửi cảnh báo.
- **Mọi hành động đều phải qua người duyệt và được ghi vào audit log.**

## 2. Nguồn đã đối chiếu

| Nguồn | Trạng thái | Dùng cho |
|---|---|---|
| momo.vn/hoi-dap (cập nhật 06/11/2026) | Đã đọc | Hạn mức chuyển ví-ví 100 triệu đ/ngày, số dư tối đa 200 triệu đ, Voice OTP khi đăng nhập thiết bị mới, tính năng "Cảnh báo tài khoản nhận tiền", "Chặn giao dịch bất thường" |
| github.com/momo-wallet/payment | Đã đọc | Thứ tự rawSignature HMAC-SHA256 khi tạo thanh toán |
| MITRE ATT&CK T1110, T1190, T1078, T1657, T1213 (mục Mitigations) | Đã đọc | Ánh xạ kỹ thuật tấn công, các biện pháp M1036, M1050, M1051, M1032, M1018, M1017 |
| OWASP API Security Top 10 2023 (API1, API2, API4, API6) | Đã đọc | Kiểm quyền theo đối tượng, chống dò mật khẩu, rate limit, bảo vệ luồng nghiệp vụ nhạy cảm |
| Sigma spec v2.1.0, NIST SP 800-61r3 | Đã đọc | Định dạng rule, quy trình xử lý sự cố |
| PCI DSS v4.0, QĐ 2345/QĐ-NHNN, TT 23/2019, TT 40/2024, NĐ 13/2023 | **CHƯA XÁC MINH** (trang bị chặn hoặc không đọc được) | Hạn vá và ngưỡng xác thực bổ sung chỉ ghi "tham chiếu", không khẳng định |
| developers.momo.vn | Bị chặn 403, không tìm cách vượt qua | Thay bằng repo GitHub chính thức của MoMo |

## 3. Kịch bản tấn công

| Kịch bản | ATT&CK | Đúng với bối cảnh ví? | Phát hiện | Phản ứng | Phòng ngừa |
|---|---|---|---|---|---|
| Dò mật khẩu nhiều tài khoản | T1110.001/.003/.004 | Có. Credential stuffing là kiểu tấn công phổ biến vào app ví | R-BRUTE | Chặn IP. Không khóa tài khoản nạn nhân (tránh khóa nhầm khách thật) | Siết đăng nhập theo IP (M1036, OWASP API2) |
| Giả mạo IPN tới merchant | T1657 | Có. Đây là luồng IPN thật của cổng thanh toán MoMo | R-IPN (kiểm chữ ký, lệch tiền) | Chặn IP, báo merchant | Merchant phải kiểm chữ ký. Ví mẫu đã kiểm |
| Dò mã giao dịch qua API | T1213, OWASP API1 BOLA | Có | R-ENUM | Vô hiệu phiên, chặn IP | Kiểm quyền theo đối tượng (đã có ở ví mẫu: trả 403) |
| Chiếm tài khoản từ máy giả lập | T1078 + T1657 | Có. Khớp với cảnh báo của MoMo về lừa lấy OTP | R-ATO | Khóa tạm tài khoản, cảnh báo khách, chặn IP | Thời gian chờ với người thụ hưởng mới (M1018, OWASP API6) |
| **Mới:** Dò khai thác lỗ hổng web | T1190 | Có. Log4Shell và Spring4Shell đều nằm trong KEV và trùng thư viện của tài sản mẫu | R-EXPLOIT (chữ ký payload) | Chặn IP. Lỗ hổng tương ứng được gắn cờ "Đang bị dò khai thác" (+15 rủi ro) | Vá ảo theo CVE (M1050), sau đó vá thật (M1051) |

Hệ thống chỉ ghi "đang bị dò khai thác", không ghi "đã bị khai thác". Các payload hiện tại không đủ để chứng minh khai thác thành công.

## 4. Kết quả đánh giá (LLM thật, 23/11/2026, trước khi thêm ca lách; số mới ở cuối file)

Bộ log gồm 47.461 dòng, 59 vụ tấn công thuộc 5 loại và 110 ca khó hợp lệ.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR | Cảnh báo / tín hiệu |
|---|---|---|---|---|---|
| Chỉ rule thống kê | 0,45 (0,37–0,54) | 1,00 (0,94–1,00) | 0,62 | 1,00 | 130/130 |
| Rule + playbook (không LLM) | 0,82 (0,72–0,89) | 1,00 (0,94–1,00) | 0,90 | 0,18 | 72/130 |
| Rule + agent | 0,87 (0,77–0,93) | 1,00 (0,94–1,00) | 0,93 | 0,13 | 68/130 |

Các metric mới thêm vào: khoảng tin cậy Wilson 95%, F1, FPR trên tín hiệu bình thường, tỷ lệ giảm cảnh báo, độ trễ P50/P95, ai ra quyết định (LLM, playbook hay rule), và tỷ lệ báo nhầm theo từng loại ca khó.

Mục tiêu mới theo nguyên tắc ưu tiên không bỏ sót: recall ≥ 0,95 và precision ≥ 0,80. Bản chặt hơn tính trên cận dưới KTC: recall ≥ 0,90 và precision ≥ 0,70. **Cả hai đều ĐẠT.**

Đánh đổi: precision giảm từ 0,98 (lần đo trước) xuống 0,87. Lý do là các ca LLM chưa chắc giờ được giữ lại thành cảnh báo mức thấp. Mất đi 8 cảnh báo nhầm/130 tín hiệu là chi phí chấp nhận được để không bỏ sót.

Giới hạn: bộ log và ngưỡng đều do đội tự thiết kế. Trên log thật, kết quả có thể thấp hơn.

## 5. Test

- Backend: 59/59 PASS. Có thêm test cho R-EXPLOIT, vá ảo, siết đăng nhập, thời gian chờ người thụ hưởng, và 9 cách lách rule.
- E2E trình duyệt: 11/11 PASS.
- Soak 30 phút để đếm báo nhầm nền: lần đo cũ bị dừng giữa chừng để đổi sang code mới. **Cần đo lại.**

## 6. Việc còn mở (theo ưu tiên)

1. Phát hiện tài khoản nhận tiền đáng ngờ (money mule): nhiều nạn nhân cùng chuyển tới một tài khoản. Tính năng này tương ứng "Cảnh báo tài khoản nhận tiền" của MoMo.
2. Phát hiện phiên bị đánh cắp: một token dùng từ hai IP hoặc thiết bị khác nhau.
3. Rate limit theo OWASP API4 cho endpoint OTP.
4. Xác minh văn bản pháp lý đang ghi CHƯA XÁC MINH trước khi đưa con số vào slide.
5. Thêm danh sách IP ngoại lệ cho máy quét bảo mật nội bộ, để R-EXPLOIT không báo nhầm.

## Chống lách rule (bổ sung 23/11/2026)

| Cách lách | Rule cũ | Đã vá |
|---|---|---|
| Botnet xoay IP, mỗi IP 1–2 lần sai vào cùng một tài khoản | R-BRUTE chỉ gom theo IP nên lọt | Gom thêm theo tài khoản: ≥ 5 lần sai từ ≥ 3 IP trong 15 phút |
| Dò chậm theo đợt, các đợt cách nhau > 5 phút | Cụm bị cắt nên lọt | ≥ 15 lần sai từ một IP trong 1 giờ |
| Một IPN giả cho mỗi IP | Cần ≥ 2 IPN sai từ một IP | 1 IPN sai chữ ký là đủ (cổng thật không gửi sai chữ ký) |
| BOLA thật, API trả 200 | Cần ≥ 30% bị từ chối | ≥ 25 mã khác nhau trong cụm thì báo dù không bị từ chối |
| Dò mã chậm, mỗi lần cách nhau > 2 phút | Lọt | ≥ 20 mã khác nhau trong 1 giờ |
| Chiếm tài khoản, rút về người thụ hưởng đã lưu | Cần có thêm người thụ hưởng mới | Thiết bị/IP mới và chuyển ≥ 80% số dư là đủ |
| Mã hóa URL kép, Log4Shell làm rối `${${lower:j}ndi:`, payload ở Referer/X-Api-Version/username | Lọt | Giải mã tới 3 lớp, gỡ lớp lồng, quét thêm header và tên đăng nhập |
| Command injection, SSRF tới metadata, template injection | Chưa có chữ ký | Đã thêm |
| Nới ngưỡng qua đề xuất chỉnh ngưỡng | Tối đa gấp 3 mặc định | Tối đa gấp 2 |

Test: `backend/tests/test_rule_evasion.py` (9 cách lách). Bộ đánh giá có thêm 22 vụ tấn công lách ngưỡng.

### Đánh giá sau khi vá (LLM thật): 47.725 dòng, 81 vụ tấn công (22 vụ lách ngưỡng), 110 ca khó

> Ghi chú 25/11/2026: bảng dưới là của lượt đo ngay sau khi vá, trên bộ log và ngưỡng lúc đó. File kết quả của lượt này đã bị các lượt đo sau ghi đè nên không còn trong `eval/results/`. Số hiện hành xem README mục 5.

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | FPR |
|---|---|---|---|---|
| Chỉ rule thống kê | 0,53 (0,45–0,61) | 1,00 (0,95–1,00) | 0,70 | 1,00 |
| Rule + playbook (không LLM) | 0,86 (0,78–0,92) | 1,00 (0,95–1,00) | 0,93 | 0,18 |
| Rule + agent | 0,91 (0,83–0,95) | 1,00 (0,95–1,00) | 0,95 | 0,11 |

Các rule mới không làm tăng báo nhầm trên traffic nền: số tín hiệu bình thường vẫn là 71.
