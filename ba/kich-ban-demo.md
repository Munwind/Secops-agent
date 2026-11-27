# Kịch bản demo

Thời lượng 3 phút 00 giây. Bản quay tự động có giọng đọc và nhạc nền (`QUAY-DEMO.bat`, script
`demo/demo_tour.py`, lời thoại rút gọn ở biến `LINES`) dài đúng 3 phút 00 giây. Câu chuyện: một chiến dịch tấn công đi từ API ví sang AD rồi mã hóa máy chủ;
hệ thống phát hiện, gom thành một sự cố; mỗi đội làm đúng phần việc của mình: Đội giám sát theo dõi và tự xử lý việc nhẹ ở sự cố rủi ro thấp,
Đội điều tra xử lý ca nặng và tự duyệt việc ảnh hưởng khách hàng, Quản lý ATTT chỉ duyệt việc tác động hạ tầng; cuối cùng xem phần phòng thủ lỗ hổng.

## Chuẩn bị (trước khi bấm ghi hoặc lên trình bày)

| Việc | Cách làm |
|---|---|
| Bật hệ thống | `CHAY-DEMO.bat`, mở http://127.0.0.1:8000 |
| Bật công cụ tấn công | `TAN-CONG-DEMO.bat`, mở http://127.0.0.1:8800 |
| Ba cửa sổ trình duyệt, mỗi cửa sổ một hồ sơ riêng (hoặc một thường, hai ẩn danh) | Cửa sổ A: `devops` (Đội giám sát) · cửa sổ B: `soc_investigator` (Đội điều tra) · cửa sổ C: `lead_sec_ops` (Quản lý ATTT). Mật khẩu theo `.env` |
| Đưa về trạng thái đầu | Cửa sổ C bấm **Đặt lại demo**; công cụ tấn công bấm **Đặt lại ví mẫu**, rồi **Xóa màn hình** |
| Kiểm tra mô hình | `GET /api/ops/status` không ở chế độ suy giảm. Nếu mô hình lỗi, demo vẫn chạy bằng rule và playbook; nói rõ điều này khi trình bày |
| Chạy thử một lượt | Chạy trọn kịch bản một lần, rồi đặt lại. Lần chạy thử cũng làm nóng cache mô hình |
| Cỡ chữ | Thu phóng trình duyệt 110%, ẩn thanh dấu trang |

## Kịch bản theo giây

| Thời gian | Màn hình và thao tác | Lời nói |
|---|---|---|
| **0:00 – 0:15** | Trang chủ hệ thống | "Đây là hệ thống đa tác tử hỗ trợ đội An ninh thông tin của ví điện tử. Bốn tác tử chuyên trách và một tác tử điều phối đọc log, đối chiếu lỗ hổng, đề xuất xử lý. Mọi hành động đều phải có người duyệt." |
| **0:15 – 0:25** | Cửa sổ A (Đội giám sát) · **Tổng quan** | "Tôi đăng nhập vai Đội giám sát. Hiện chưa có sự cố mới." |
| **0:25 – 0:45** | Công cụ tấn công · bấm **Chiến dịch nhiều bước: từ API ví tới mã hóa máy chủ** | "Công cụ tấn công chạy độc lập với hệ thống, gửi request thật từ bên ngoài. Kịch bản này dò khai thác API ví, đăng nhập từ xa bằng tài khoản lộ, Kerberoasting, DCSync, dùng vé Kerberos tự tạo rồi mã hóa máy chủ tệp. Hệ thống không biết trước kịch bản nào sẽ chạy." |
| **0:45 – 1:10** | Cửa sổ A · popup sự cố hiện lên → mở sự cố: tiêu đề có "chuỗi dịch vụ ví → AD → máy chủ", **điểm rủi ro** mở bảng cách tính, danh sách bằng chứng, mã ATT&CK | "Sau vài giây có sự cố. Tác tử điều phối gom các bước thành một chuỗi, không phải sáu cảnh báo rời. Điểm rủi ro 100 có bảng cách tính: mức độ theo rule, cộng điểm vì đánh vào AD và vì chuỗi đi qua nhiều lớp. Mỗi kết luận dẫn về đúng các dòng log." |
| **1:10 – 1:25** | Cửa sổ A · **Chờ duyệt** · bấm **True positive, chuyển Đội điều tra** trên ba đề xuất "Chặn IP 203.0.113.66", "Vô hiệu tài khoản AD" và "Cô lập máy bằng EDR" | "Đội giám sát theo dõi và tự xử lý việc nhẹ ở sự cố rủi ro thấp, như cảnh báo khách hay chặn IP. Sự cố này rủi ro cao nên chuyển Đội điều tra. Báo nhầm thì đóng và ghi lý do." |
| **1:25 – 1:50** | Cửa sổ B (Đội điều tra) · mở sự cố · **Điều tra thêm** (hoặc mở kết quả đã chạy) · **Chờ duyệt** · bấm **Duyệt** trên "Chặn IP" · **True positive, chuyển Quản lý ATTT** trên hai việc AD và cô lập máy | "Đội điều tra sâu bằng Supervisor, chỉ dùng công cụ chỉ đọc. Chặn IP và việc ảnh hưởng khách hàng nằm trong thẩm quyền Đội điều tra nên tự duyệt. Việc tác động hạ tầng thì chuyển Quản lý ATTT." |
| **1:50 – 2:15** | Cửa sổ C (Quản lý ATTT) · **Chờ duyệt**: chỉ còn hai việc hạ tầng, có dòng "Đội giám sát xác nhận… / Chuyển Quản lý ATTT…" · mở **so sánh phương án** · bấm **Duyệt** | "Quản lý ATTT là quản lý, chỉ nhận việc tác động hạ tầng, không bị làm phiền bởi việc nhỏ. Duyệt thì hệ thống mới vô hiệu tài khoản AD và cô lập máy." |
| **2:15 – 2:25** | Công cụ tấn công · bấm lại **Chiến dịch nhiều bước**: các request từ 203.0.113.66 trả 403 · Cửa sổ C · **Nhật ký** | "Kẻ tấn công thử lại thì bị chặn. Mỗi bước của người và hệ thống nằm trong nhật ký kiểm toán chỉ ghi thêm." |
| **2:25 – 2:45** | Cửa sổ C · **Lỗ hổng** · mở CVE-2025-24813: **Điểm ưu tiên** có bảng (CVSS × 6, KEV, ra Internet, luồng thanh toán, EPSS), **Vòng đời vá** · **Danh sách IOC** | "Phần phòng thủ: tác tử Exposure khớp thư viện với lỗ hổng, điểm ưu tiên có bảng cách tính, gồm cả xác suất bị khai thác EPSS. Lỗ hổng chỉ được đóng khi quét lại không còn bản lỗi; không vá được thì phải có biện pháp tạm. IOC từ abuse.ch được khớp thẳng với log." |
| **2:45 – 3:00** | Slide 9 hoặc README mục kết quả | "Trên bốn bộ dữ liệu, hệ thống bắt đủ 310 trên 310 vụ tấn công. Precision còn 0,63 đến 0,73: nhóm chọn báo thừa hơn bỏ sót, và mọi đề xuất vẫn phải qua người duyệt." |

## Nếu có thêm thời gian (trình bày trực tiếp, 1–2 phút)

| Nội dung | Thao tác | Ý cần nói |
|---|---|---|
| Nhiều cuộc tấn công cùng lúc | Công cụ tấn công · **Tấn công đồng loạt** | Bốn kịch bản cùng lúc (dò mật khẩu, giả mạo IPN, dò khai thác, Kerberoasting) thành các sự cố riêng, không trộn lẫn |
| Ca bằng chứng mỏng | Mở một sự cố ở trạng thái "cần xác minh" | Tác tử không tự loại cảnh báo; ca bằng chứng mỏng giữ ở "cần xác minh" kèm câu hỏi cho người trực, không có đề xuất xử lý |
| Hỏi log bằng tiếng Việt | **Truy vết** · gõ câu hỏi, sửa bộ lọc rồi chạy lại | Mô hình chỉ dịch câu hỏi thành bộ lọc có cấu trúc, không viết truy vấn; bộ lọc hiện lại để người sửa |
| Dữ liệu của giám khảo | **Dữ liệu của bạn** · tải `package.json` hoặc file log Nginx | Hệ thống phân tích trên dữ liệu thật của người dùng, không chỉ môi trường mẫu |

## Rủi ro khi demo và cách xử lý

| Rủi ro | Cách xử lý |
|---|---|
| Mô hình chậm, popup đến muộn | Luồng phát hiện chờ mô hình tối đa 20 giây rồi tạo sự cố bằng rule và playbook. Nói: "Mô hình đang chậm, sự cố vẫn được tạo bằng rule; kết luận AI bổ sung sau" |
| Điều tra thêm chạy lâu (tối đa 60 giây) | Bấm Điều tra thêm ở lần chạy thử, lúc demo mở kết quả đã có. Nói rõ là chạy nền, giao diện hiện tiến độ |
| Không có mạng | Threat Intel và IOC dùng bản dự phòng; EPSS giữ giá trị đã tra. Phần sự cố không cần mạng ngoài mô hình |
| Đề xuất đã bị người khác xử lý | Mỗi đề xuất chỉ nhận đúng một quyết định, lệnh đến sau nhận 409. Bấm **Đặt lại demo** rồi chạy lại kịch bản |

## Câu hỏi giám khảo có thể hỏi

| Câu hỏi | Trả lời ngắn |
|---|---|
| Vì sao precision dưới 0,80? | Nhóm ưu tiên không bỏ sót; tác tử không được tự loại cảnh báo. Ca chưa chắc vẫn để người trực xem, nhưng không có đề xuất xử lý và không popup |
| Số đo có độc lập không? | Bộ phát triển và bộ kiểm định dùng để chỉnh. Bộ kiểm tra từng độc lập (recall 0,93 ngày 25/11); sau đó nhóm xem các vụ sót để sửa rule nên không còn độc lập. README ghi đủ |
| AI có tự hành động không? | Không. Tác tử chỉ đề xuất trong danh sách hành động cho phép; người đủ thẩm quyền duyệt thì mới thực thi (việc nhẹ Đội giám sát, việc ảnh hưởng khách Đội điều tra, việc hạ tầng Quản lý ATTT); mọi bước ghi nhật ký |
| AD và endpoint có thật không? | Là môi trường mẫu: AD mẫu và EDR mẫu chỉ ghi log giả lập theo danh sách lệnh cố định, không chạy lệnh thật |
| Vì sao cần nhiều tác tử? | Mỗi việc cần dữ liệu và cách kiểm khác nhau; tách ra thì đo và thay từng phần được. Bước cần kết quả chắc chắn do code làm |
