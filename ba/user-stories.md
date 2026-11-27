# User story

Sinh từ `tests/spec_data.py` bởi `tests/gen_test_docs.py` lúc 27/11/2026 21:28. Trạng thái lấy từ kết quả kiểm thử.

Vai trong hệ thống: **Đội giám sát**; **Đội điều tra**; **Quản lý ATTT**; **Đội vận hành**; **Đơn vị sử dụng hệ thống**.

| Mã | Vai | Ưu tiên | Tiêu chí nghiệm thu | Trạng thái |
|---|---|---|---|---|
| US-01 | Đội vận hành | Phải có | AC-01 | Đạt |
| US-02 | Quản lý ATTT | Phải có | AC-02 | Đạt |
| US-03 | Đội giám sát | Phải có | AC-03 | Đạt |
| US-04 | Đội giám sát | Phải có | AC-04, AC-07, AC-10, AC-11 | Đạt |
| US-05 | Đội giám sát | Phải có | AC-05, AC-06, AC-09 | Đạt |
| US-06 | Đội giám sát | Phải có | AC-08 | Đạt |
| US-07 | Quản lý ATTT | Phải có | AC-12 | Đạt |
| US-08 | Đội giám sát | Phải có | AC-13 | Đạt |
| US-09 | Quản lý ATTT | Phải có | AC-14 | Đạt |
| US-19 | Đội giám sát | Phải có | AC-25 | Đạt |
| US-20 | Đội giám sát | Nên có | AC-26 | Đạt |
| US-21 | Đội giám sát | Nên có | AC-27 | Đạt |
| US-22 | Quản lý ATTT | Nên có | AC-28 | Đạt |
| US-23 | Đội giám sát | Nên có | AC-29, AC-30 | Đạt |
| US-24 | Quản lý ATTT | Nên có | AC-30, AC-31 | Đạt |
| US-25 | Đội giám sát | Nên có | AC-32 | Đạt |
| US-26 | Đội giám sát | Nên có | AC-33 | Đạt |
| US-27 | Quản lý ATTT | Nên có | AC-34 | Đạt |
| US-28 | Quản lý ATTT | Phải có | AC-35 | Đạt |
| US-29 | Quản lý ATTT | Phải có | AC-36 | Đạt |
| US-30 | Quản lý ATTT | Phải có | AC-37, AC-38 | Đạt |
| US-31 | Đội giám sát | Nên có | AC-39 | Đạt |
| US-32 | Đội điều tra | Phải có | AC-40 | Đạt |
| US-33 | Đội vận hành | Phải có | AC-41 | Đạt |
| US-34 | Đội điều tra | Phải có | AC-42 | Đạt |
| US-35 | Đội điều tra | Nên có | AC-43 | Đạt |
| US-36 | Quản lý ATTT | Phải có | AC-44, AC-45 | Đạt |
| US-37 | Quản lý ATTT | Phải có | AC-46 | Đạt |
| US-10 | Quản lý ATTT | Nên có | AC-15 | Đạt |
| US-11 | Đội giám sát | Nên có | AC-16 | Đạt |
| US-12 | Quản lý ATTT | Nên có | AC-17 | Đạt |
| US-13 | Quản lý ATTT | Nên có | AC-18 | Đạt |
| US-14 | Quản lý ATTT | Phải có | AC-19 | Đạt |
| US-15 | Quản lý ATTT | Nên có | AC-20 | Đạt |
| US-16 | Đơn vị sử dụng hệ thống | Phải có | AC-21, AC-23 | Đạt |
| US-17 | Đơn vị sử dụng hệ thống | Nên có | AC-22 | Đạt |
| US-18 | Đội giám sát | Nên có | AC-24 | Đạt |

## US-01 · Đội vận hành

Là **đội vận hành**, tôi muốn biết lỗ hổng nào ảnh hưởng tới hệ thống của mình và thứ tự cần vá, để vá đúng cái nguy hiểm nhất trước, không phải đọc từng bản tin.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-01](../tests/acceptance-criteria.md) Quản lý lỗ hổng: Đối chiếu thư viện và xếp thứ tự vá: Đạt

## US-02 · Quản lý ATTT

Là **quản lý attt**, tôi muốn quyết định với từng lỗ hổng: xác nhận đã vá hoặc tạm chấp nhận rủi ro có thời hạn, để lỗ hổng quá hạn không bị bỏ quên và quyết định có người chịu trách nhiệm.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-02](../tests/acceptance-criteria.md) Quản lý lỗ hổng: Quyết định với lỗ hổng: Đạt

## US-03 · Đội giám sát

Là **đội giám sát**, tôi muốn tải file thư viện và file log của đơn vị mình lên để phân tích, để kiểm tra được trên dữ liệu thật mà không phải sửa hệ thống sẵn có.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-03](../tests/acceptance-criteria.md) Dữ liệu và API: Tải dữ liệu của đơn vị: Đạt

## US-04 · Đội giám sát

Là **đội giám sát**, tôi muốn được cảnh báo khi tài khoản khách hàng bị tấn công: dò mật khẩu, chiếm tài khoản, đánh cắp phiên, dò mã OTP, để can thiệp trước khi tiền bị chuyển đi.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-04](../tests/acceptance-criteria.md) Phát hiện: Dò mật khẩu: Đạt
  - [AC-07](../tests/acceptance-criteria.md) Phát hiện: Chiếm tài khoản: Đạt
  - [AC-10](../tests/acceptance-criteria.md) Phát hiện: Đánh cắp phiên đăng nhập: Đạt
  - [AC-11](../tests/acceptance-criteria.md) Phát hiện: OTP, tần suất API, trang quản trị: Đạt

## US-05 · Đội giám sát

Là **đội giám sát**, tôi muốn được cảnh báo khi có gian lận thanh toán: giả thông báo thanh toán, dò mã giao dịch, tài khoản nhận tiền lừa đảo, để bảo vệ merchant và người chuyển tiền.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-05](../tests/acceptance-criteria.md) Phát hiện: Giả mạo thông báo thanh toán (IPN): Đạt
  - [AC-06](../tests/acceptance-criteria.md) Phát hiện: Dò mã giao dịch: Đạt
  - [AC-09](../tests/acceptance-criteria.md) Phát hiện: Tài khoản nhận tiền lừa đảo: Đạt

## US-06 · Đội giám sát

Là **đội giám sát**, tôi muốn được cảnh báo khi có người dò khai thác lỗ hổng web, và biết hệ thống có đang dính lỗ hổng đó không, để ưu tiên xử lý vụ có khả năng thành công.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-08](../tests/acceptance-criteria.md) Phát hiện: Dò khai thác lỗ hổng web: Đạt

## US-07 · Quản lý ATTT

Là **quản lý attt**, tôi muốn kết luận của tác tử AI luôn nằm trong giới hạn kiểm soát được, để không bị AI trả lời sai hoặc bị kẻ tấn công điều khiển qua nội dung log.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-12](../tests/acceptance-criteria.md) Tác tử AI: AI được kiểm soát: Đạt

## US-08 · Đội giám sát

Là **đội giám sát**, tôi muốn thấy điểm rủi ro của sự cố được tính từ đâu, để giải thích được với trưởng nhóm vì sao vụ này cần xử lý trước.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-13](../tests/acceptance-criteria.md) Sự cố: Điểm rủi ro giải thích được: Đạt

## US-09 · Quản lý ATTT

Là **quản lý attt**, tôi muốn duyệt hoặc từ chối từng đề xuất xử lý, và chỉ khi tôi duyệt hệ thống mới tác động tới khách hàng, để không có tài khoản nào bị khóa nhầm do máy tự quyết.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-14](../tests/acceptance-criteria.md) Sự cố: Duyệt rồi mới thực hiện: Đạt

## US-19 · Đội giám sát

Là **đội giám sát**, tôi muốn xác minh từng đề xuất trước: xác nhận rồi chuyển trưởng nhóm, hoặc loại nếu là báo nhầm, để trưởng nhóm chỉ nhận những việc đã khá chắc chắn, không bị dội cảnh báo.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-25](../tests/acceptance-criteria.md) Sự cố: Chuyên viên xác minh trước, trưởng nhóm duyệt sau: Đạt

## US-20 · Đội giám sát

Là **đội giám sát**, tôi muốn hỏi log bằng câu tiếng Việt bình thường, xem và sửa được bộ lọc hệ thống đã hiểu, để tra cứu nhanh khi điều tra mà không phải nhớ cấu trúc log.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-26](../tests/acceptance-criteria.md) Truy vết: Hỏi log bằng ngôn ngữ tự nhiên: Đạt

## US-21 · Đội giám sát

Là **đội giám sát**, tôi muốn xem tác tử nào đang chạy, gọi mô hình hay công cụ gì, mất bao lâu, bao nhiêu token và lỗi ra sao, để biết khi nào kết luận của AI chậm hoặc không có để tự kiểm tra bằng rule.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-27](../tests/acceptance-criteria.md) Quan sát tác tử: Ghi và hiện hoạt động của tác tử: Đạt

## US-22 · Quản lý ATTT

Là **quản lý attt**, tôi muốn xem kết luận của tác tử khớp với quyết định của chuyên viên đến đâu, theo từng luật, để biết luật nào hay báo nhầm để xem lại ngưỡng hoặc playbook.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-28](../tests/acceptance-criteria.md) Quan sát tác tử: Phản hồi của chuyên viên: Đạt

## US-23 · Đội giám sát

Là **đội giám sát**, tôi muốn bấm Điều tra thêm để tác tử tự lấy thêm dữ liệu chỉ đọc, so các giả thuyết và cho biết còn thiếu gì, để quyết định xác nhận hay loại báo nhầm nhanh hơn và có căn cứ.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-29](../tests/acceptance-criteria.md) Điều tra: Điều tra nhiều vòng có giới hạn: Đạt
  - [AC-30](../tests/acceptance-criteria.md) Điều tra: Giả thuyết dựa trên bằng chứng có thật: Đạt

## US-24 · Quản lý ATTT

Là **quản lý attt**, tôi muốn thấy độ tin cậy được tính thế nào và mỗi khuyến nghị dựa trên tài liệu nào, để kiểm lại trước khi duyệt.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-30](../tests/acceptance-criteria.md) Điều tra: Giả thuyết dựa trên bằng chứng có thật: Đạt
  - [AC-31](../tests/acceptance-criteria.md) Điều tra: Kho tri thức và trích nguồn: Đạt

## US-25 · Đội giám sát

Là **đội giám sát**, tôi muốn hỏi trợ lý điều tra bằng tiếng Việt và nhận câu trả lời có bằng chứng, có nguồn, để không phải tự lọc log và tra tài liệu.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-32](../tests/acceptance-criteria.md) Điều tra: Trợ lý điều tra: Đạt

## US-26 · Đội giám sát

Là **đội giám sát**, tôi muốn xem đồ thị đối tượng quanh một sự cố và các chuỗi nối hai sự cố qua đối tượng trung gian, để thấy kẻ tấn công đã chạm tới những tài khoản, thiết bị, tài khoản nhận nào.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-33](../tests/acceptance-criteria.md) Điều tra: Đồ thị bằng chứng: Đạt

## US-27 · Quản lý ATTT

Là **quản lý attt**, tôi muốn so sánh các phương án ứng phó theo hiệu quả ngăn chặn, ảnh hưởng khách hàng, chi phí và khả năng hoàn tác, để chọn biện pháp ít gây hại cho khách thật nhất.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-34](../tests/acceptance-criteria.md) Điều tra: So sánh phương án ứng phó: Đạt

## US-28 · Quản lý ATTT

Là **quản lý attt**, tôi muốn hệ thống vẫn phát hiện và tạo sự cố bằng rule khi nhà cung cấp mô hình lỗi, và cho biết đang ở chế độ suy giảm, để không bỏ sót tấn công trong lúc AI gián đoạn.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-35](../tests/acceptance-criteria.md) Vận hành: Chế độ suy giảm khi mô hình lỗi: Đạt

## US-29 · Quản lý ATTT

Là **quản lý attt**, tôi muốn mỗi đề xuất chỉ có đúng một quyết định được ghi, kể cả khi hai người bấm cùng lúc, để nhật ký kiểm toán khớp với những gì hệ thống đã làm.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-36](../tests/acceptance-criteria.md) Vận hành: Một quyết định cho mỗi đề xuất, chạy đồng thời: Đạt

## US-30 · Quản lý ATTT

Là **quản lý attt**, tôi muốn sự cố vẫn hiện nhanh khi mô hình chậm, và các kiểu dò mật khẩu chậm hoặc chia nhỏ qua nhiều IP vẫn bị bắt, để không để kẻ tấn công lách ngưỡng bằng cách dò chậm hay xoay IP.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-37](../tests/acceptance-criteria.md) Phát hiện: Không chờ mô hình quá mốc: Đạt
  - [AC-38](../tests/acceptance-criteria.md) Phát hiện: Dò chậm và dò chia qua nhiều IP: Đạt

## US-31 · Đội giám sát

Là **đội giám sát**, tôi muốn soạn rule nháp, tải file log lạ và trích advisory vẫn dùng được khi mô hình không sẵn sàng, để không bị đứng việc trong lúc AI gián đoạn.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-39](../tests/acceptance-criteria.md) Vận hành: Dự phòng khi không có mô hình: Đạt

## US-32 · Đội điều tra

Là **đội điều tra**, tôi muốn công việc chia theo thẩm quyền: Đội giám sát theo dõi và tự xử lý việc nhẹ ở sự cố rủi ro thấp, Đội điều tra xử lý ca nặng và việc ảnh hưởng khách hàng, Quản lý ATTT (quản lý) chỉ duyệt việc tác động hạ tầng, để cân đối việc giữa ba tier: trưởng nhóm không bị dồn việc nhỏ, việc lớn vẫn qua người có thẩm quyền.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-40](../tests/acceptance-criteria.md) Ba đội: Chia việc theo thẩm quyền: Đạt

## US-33 · Đội vận hành

Là **đội vận hành**, tôi muốn theo dõi từng lỗ hổng qua vòng đời vá: giao vá, Dev/Test, change request, Production, quét lại rồi mới đóng; không vá được thì ghi biện pháp tạm hoặc chuyển quản lý quyết, để không lỗ hổng nào bị đóng khi chưa thật sự hết, và lỗ hổng không vá được vẫn có người chịu trách nhiệm.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-41](../tests/acceptance-criteria.md) Quản lý lỗ hổng: Vòng đời vá và không vá được: Đạt

## US-34 · Đội điều tra

Là **đội điều tra**, tôi muốn thấy điểm ưu tiên lỗ hổng tính từ đâu (CVSS, KEV, phơi nhiễm, đang bị dò, EPSS) và chấp nhận hoặc bác gợi ý chỉnh điểm của tác tử, để giải thích được thứ tự vá, và AI không tự đổi điểm khi chưa có người đồng ý.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-42](../tests/acceptance-criteria.md) Quản lý lỗ hổng: Điểm ưu tiên có bảng cách tính, EPSS và gợi ý của tác tử: Đạt

## US-35 · Đội điều tra

Là **đội điều tra**, tôi muốn có danh sách IOC từ nguồn công khai và IOC riêng của đội, log khớp IOC thì được báo, để bắt được máy chủ điều khiển mã độc đã biết ngay từ lần đầu.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-43](../tests/acceptance-criteria.md) Phát hiện: Danh sách IOC: Đạt

## US-36 · Quản lý ATTT

Là **quản lý attt**, tôi muốn được cảnh báo khi hạ tầng nội bộ bị tấn công (Kerberoasting, DCSync, vé Kerberos giả, mã hóa tệp) và khi nhiều bước tấn công nối thành một chiến dịch, để thấy được sự cố lớn đi từ ví sang AD và máy chủ, không chỉ từng cảnh báo rời.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-44](../tests/acceptance-criteria.md) Phát hiện: Tấn công AD và endpoint: Đạt
  - [AC-45](../tests/acceptance-criteria.md) Phát hiện: Chiến dịch nhiều bước và kịch bản đồng loạt: Đạt

## US-37 · Quản lý ATTT

Là **quản lý attt**, tôi muốn không bỏ sót vụ tấn công nào trên các bộ đo, nhưng ca bằng chứng mỏng không được tự xếp chắc chắn, để thà báo thừa còn hơn bỏ sót, mà người trực vẫn không nhận đề xuất xử lý vô căn cứ.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-46](../tests/acceptance-criteria.md) Phát hiện: Bắt đủ nhưng không tự xác nhận ca bằng chứng mỏng: Đạt

## US-10 · Quản lý ATTT

Là **quản lý attt**, tôi muốn bật biện pháp phòng ngừa sau khi xử lý một vụ, để kiểu tấn công đó bị chặn từ lần sau.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-15](../tests/acceptance-criteria.md) Ngăn chặn: Biện pháp phòng ngừa: Đạt

## US-11 · Đội giám sát

Là **đội giám sát**, tôi muốn tra một IP, tài khoản hoặc phiên để xem nó đã làm gì và dính tới những sự cố nào, để nắm đủ diễn biến và chia sẻ dấu hiệu xâm nhập cho đội khác.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-16](../tests/acceptance-criteria.md) Truy vết: Truy vết và xuất dấu hiệu: Đạt

## US-12 · Quản lý ATTT

Là **quản lý attt**, tôi muốn duyệt luật phát hiện do tác tử soạn và đề nghị chỉnh ngưỡng, để mở rộng phạm vi giám sát mà vẫn kiểm soát được báo nhầm.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-17](../tests/acceptance-criteria.md) Luật phát hiện: Luật nháp và chỉnh ngưỡng: Đạt

## US-13 · Quản lý ATTT

Là **quản lý attt**, tôi muốn xuất báo cáo từng sự cố và báo cáo tổng hợp theo kỳ, để báo cáo lên cấp trên và lưu hồ sơ.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-18](../tests/acceptance-criteria.md) Báo cáo: Xuất báo cáo sự cố: Đạt

## US-14 · Quản lý ATTT

Là **quản lý attt**, tôi muốn phân quyền: mỗi vai chỉ duyệt được việc trong thẩm quyền của mình, để đúng người mới được ra quyết định ảnh hưởng tới khách hàng.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-19](../tests/acceptance-criteria.md) Quản trị: Phân quyền: Đạt

## US-15 · Quản lý ATTT

Là **quản lý attt**, tôi muốn thêm người dùng bằng email công ty, xem hồ sơ của mình và chỉnh ngưỡng thông báo, để tự quản lý đội của mình mà không cần nhờ quản trị hệ thống.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-20](../tests/acceptance-criteria.md) Quản trị: Người dùng, hồ sơ, cài đặt: Đạt

## US-16 · Đơn vị sử dụng hệ thống

Là **đơn vị sử dụng hệ thống**, tôi muốn dữ liệu của đơn vị tôi tách biệt với đơn vị khác và tài khoản được bảo vệ, để yên tâm đưa dữ liệu vào hệ thống.

- Ưu tiên: Phải có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-21](../tests/acceptance-criteria.md) Nền tảng: Tài khoản, phiên và tách dữ liệu: Đạt
  - [AC-23](../tests/acceptance-criteria.md) An toàn: Hệ thống tự bảo vệ: Đạt

## US-17 · Đơn vị sử dụng hệ thống

Là **đơn vị sử dụng hệ thống**, tôi muốn gửi log và danh sách thư viện qua API, để tích hợp với hệ thống sẵn có thay vì tải file bằng tay.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-22](../tests/acceptance-criteria.md) Dữ liệu và API: API công khai và giới hạn tần suất: Đạt

## US-18 · Đội giám sát

Là **đội giám sát**, tôi muốn một màn Tổng quan rõ ràng và thanh điều hướng chia nhóm theo công việc, để nắm tình hình trong vài giây đầu ca trực.

- Ưu tiên: Nên có
- Trạng thái: **Đạt**
- Tiêu chí nghiệm thu:
  - [AC-24](../tests/acceptance-criteria.md) Giao diện: Tổng quan và điều hướng: Đạt
