# SOP xử lý sự cố an ninh

| Mục | Nội dung |
|---|---|
| Mã | SOP-01 |
| Áp dụng cho | Chuyên viên giám sát, trưởng nhóm ATTT của đơn vị dùng Hệ thống đa tác tử SecOps |
| Công cụ | Dashboard SecOps: màn Sự cố, Chờ duyệt, Truy vết, Nhật ký |
| Liên quan | SOP-02 (quản lý lỗ hổng), SOP-03 (thay đổi luật phát hiện), [`business-continuity-plan.md`](business-continuity-plan.md) |
| Phiên bản | 1.0, 25/11/2026 |

> **Phạm vi của tài liệu.** Đây là quy trình nhóm viết cho bản demo, mô tả đúng cách sản phẩm đang chạy. Các mốc thời gian phản hồi ở mục 3 là **giả định của nhóm**, chưa được thử với một đội trực thật. Tài liệu không tuyên bố tuân thủ ITIL, PCI DSS hay SOX; mục 7 chỉ đối chiếu với các khái niệm ITIL 4 để người đọc quen ITSM dễ hình dung.

## 1. Mục đích

Bảo đảm mọi cảnh báo an ninh trên ví điện tử được xem xét, xác minh và xử lý theo cùng một cách, có người chịu trách nhiệm ở từng bước và có bằng chứng để rà soát lại.

## 2. Vai trò

| Vai | Tài khoản mẫu | Trách nhiệm trong SOP này |
|---|---|---|
| Chuyên viên giám sát | `devops` | Nhận thông báo, xem bằng chứng, truy vết, xác minh rồi chuyển lên hoặc loại báo nhầm |
| Trưởng nhóm ATTT | `lead_sec_ops` | Duyệt hoặc từ chối hành động, quyết định với sự cố nghiêm trọng, xuất báo cáo |
| Hệ thống SecOps | | Phát hiện, gom sự cố, chấm điểm rủi ro, đề xuất hành động. Không tự thực thi |

Máy chủ chặn chuyên viên ở mọi thao tác duyệt (trả 403). Một người không thể vừa xác minh vừa duyệt trừ khi mang vai trưởng nhóm; khi đó nhật ký ghi rõ "trưởng nhóm tự xác minh và duyệt".

## 3. Mức ưu tiên

Mức ưu tiên suy ra từ điểm rủi ro mà hệ thống tính (công thức trong code, xem `docs/architecture.md`).

| Mức | Điểm rủi ro | Ví dụ | Bắt đầu xem xét (giả định) | Chuyển trưởng nhóm (giả định) |
|---|---|---|---|---|
| P1 | 80–100 | Chiếm tài khoản đã chuyển tiền đi, phiên bị đánh cắp, IPN giả | 5 phút | 15 phút |
| P2 | 60–79 | Dò mật khẩu hàng loạt, dò OTP, dò khai thác lỗ hổng | 15 phút | 1 giờ |
| P3 | 30–59 | Sự cố ở trạng thái "cần xác minh", lạm dụng tần suất API | 1 giờ | trong ca |
| P4 | dưới 30 | Tín hiệu đơn lẻ, rủi ro thấp | trong ngày | không bắt buộc |

Hệ thống chỉ bật thông báo cho chuyên viên khi điểm rủi ro từ ngưỡng cài đặt trở lên (mặc định 60, đổi ở màn Cài đặt). Sự cố P3, P4 vẫn nằm trong danh sách Sự cố.

## 4. Các bước

### Bước 1. Tiếp nhận (chuyên viên)

1. Khi có thông báo ở góc màn hình, bấm **Xem ngay**. Nếu không có thông báo, mở màn **Sự cố** đầu ca và sau mỗi giờ.
2. Ghi nhận mức ưu tiên theo mục 3.

### Bước 2. Xem xét và truy vết (chuyên viên)

1. Đọc tóm tắt, chuỗi tấn công, bảng **cách tính điểm rủi ro**.
2. Mở các dòng log bằng chứng. Với mỗi đề xuất, kiểm tra dòng log mà đề xuất đó dẫn tới.
3. Bấm vào IP, tài khoản hoặc phiên để **truy vết**: đối tượng đó đã làm gì, dính tới sự cố nào khác.
4. Cần câu hỏi rộng hơn thì dùng **Hỏi log bằng ngôn ngữ tự nhiên** trong màn Truy vết, ví dụ "IP nào đăng nhập sai nhiều nhất trong 1 giờ qua". Kiểm tra bộ lọc hệ thống đã hiểu trước khi tin kết quả.
5. Với sự cố "cần xác minh", trả lời câu hỏi mà hệ thống nêu (ví dụ: khách có đổi mạng không). Nếu cần liên hệ khách hàng, làm qua kênh chăm sóc khách hàng của đơn vị; SecOps không đăng nhập vào tài khoản khách.

### Bước 3. Xác minh (chuyên viên)

| Kết luận | Thao tác | Bắt buộc |
|---|---|---|
| Đúng là tấn công, cần xử lý | **Xác nhận, chuyển trưởng nhóm** (từng đề xuất hoặc cả sự cố) | Nên ghi chú điều đã kiểm |
| Báo nhầm | **Loại (báo nhầm)** | Ghi lý do |
| Chưa đủ căn cứ | Để nguyên, truy vết thêm | Không để quá mốc ở mục 3 |

P1 thì báo trưởng nhóm ngay qua kênh liên lạc của đội (điện thoại, chat), không chỉ chờ thông báo trên dashboard.

### Bước 4. Duyệt (trưởng nhóm)

1. Mở **Chờ duyệt** → "Chờ bạn duyệt". Chỉ có đề xuất chuyên viên đã xác nhận.
2. Đọc ghi chú của chuyên viên và bằng chứng.
3. **Duyệt** để ví thực hiện (chặn IP, khóa tạm tài khoản, hủy phiên, báo khách hàng, bật phòng ngừa), hoặc **Từ chối** kèm lý do.
4. Kiểm tra kết quả thực hiện hiện ngay dưới đề xuất. Nếu thực hiện thất bại, xử lý tay và ghi lại.

### Bước 5. Theo dõi và đóng (trưởng nhóm)

1. Theo dõi đối tượng thêm ít nhất 24 giờ bằng màn Truy vết (giả định).
2. **Xuất báo cáo sự cố** (in hoặc PDF) và lưu vào hồ sơ.
3. Nếu cùng kiểu tấn công lặp lại, mở SOP-03 để xem xét thêm luật hoặc chỉnh ngưỡng.

## 5. Bằng chứng và hồ sơ

Hệ thống tự ghi vào **nhật ký kiểm toán** (chỉ ghi thêm, không có chức năng sửa hay xóa): xác minh, loại, duyệt, từ chối, xuất dấu hiệu xâm nhập, truy vấn log, thay đổi người dùng và cài đặt. Báo cáo sự cố xuất ra gồm tóm tắt, dòng thời gian, bằng chứng, hành động đã quyết định và nhật ký.

## 6. Ngoại lệ

| Tình huống | Cách xử lý |
|---|---|
| Đội chỉ có một người trực mang vai trưởng nhóm | Được duyệt thẳng; nhật ký ghi "trưởng nhóm tự xác minh và duyệt". Nên rà soát lại trong ca sau |
| Mô hình ngôn ngữ không trả lời | Hệ thống vẫn phát hiện bằng luật và playbook, sự cố gắn nhãn chờ phân tích lại. Làm tiếp SOP như bình thường; xem BCP mục 4 |
| Cần chặn gấp ngoài các hành động hệ thống đề xuất | Làm trên hệ thống gốc của đơn vị theo quy trình thay đổi khẩn cấp của đơn vị, rồi ghi chú vào sự cố |

## 7. Đối chiếu với khái niệm ITIL 4

Bảng này chỉ để người quen ITSM dễ đọc; sản phẩm không được thiết kế hay đánh giá theo ITIL.

| Khái niệm ITIL 4 | Trong SOP này |
|---|---|
| Monitoring and event management | Hệ thống đọc log liên tục, gom tín hiệu, bật thông báo theo ngưỡng |
| Incident management | Bước 1–5; mức ưu tiên P1–P4 ở mục 3 |
| Information security management | Phân quyền ba vai (giám sát, điều tra, quản lý), xác minh trước khi duyệt, nhật ký kiểm toán |
| Change enablement | Hành động chỉ chạy khi người đủ thẩm quyền duyệt; luật mới theo SOP-03 |
| Problem management | Bước 5.3: tấn công lặp lại thì xem lại luật phát hiện |
