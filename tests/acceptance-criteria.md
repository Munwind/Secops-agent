# Tiêu chí nghiệm thu

Sinh tự động bởi `tests/gen_test_docs.py` lúc 27/11/2026 21:28. Trạng thái lấy từ kết quả chạy thật, không gõ tay.

Một tiêu chí **Đạt** khi mọi ca kiểm thử nối với nó đều PASS. Chi tiết từng ca ở [`test-cases.md`](test-cases.md).
## Tổng hợp

| Mã | Nhóm | Tiêu chí | Số ca | Trạng thái |
|---|---|---|---|---|
| AC-01 | Quản lý lỗ hổng | Đối chiếu thư viện và xếp thứ tự vá | 7 | Đạt |
| AC-02 | Quản lý lỗ hổng | Quyết định với lỗ hổng | 1 | Đạt |
| AC-03 | Dữ liệu và API | Tải dữ liệu của đơn vị | 6 | Đạt |
| AC-04 | Phát hiện | Dò mật khẩu | 7 | Đạt |
| AC-05 | Phát hiện | Giả mạo thông báo thanh toán (IPN) | 5 | Đạt |
| AC-06 | Phát hiện | Dò mã giao dịch | 4 | Đạt |
| AC-07 | Phát hiện | Chiếm tài khoản | 9 | Đạt |
| AC-08 | Phát hiện | Dò khai thác lỗ hổng web | 5 | Đạt |
| AC-09 | Phát hiện | Tài khoản nhận tiền lừa đảo | 3 | Đạt |
| AC-10 | Phát hiện | Đánh cắp phiên đăng nhập | 2 | Đạt |
| AC-11 | Phát hiện | OTP, tần suất API, trang quản trị | 4 | Đạt |
| AC-12 | Tác tử AI | AI được kiểm soát | 8 | Đạt |
| AC-13 | Sự cố | Điểm rủi ro giải thích được | 1 | Đạt |
| AC-14 | Sự cố | Duyệt rồi mới thực hiện | 5 | Đạt |
| AC-15 | Ngăn chặn | Biện pháp phòng ngừa | 4 | Đạt |
| AC-16 | Truy vết | Truy vết và xuất dấu hiệu | 2 | Đạt |
| AC-17 | Luật phát hiện | Luật nháp và chỉnh ngưỡng | 2 | Đạt |
| AC-18 | Báo cáo | Xuất báo cáo sự cố | 3 | Đạt |
| AC-19 | Quản trị | Phân quyền | 5 | Đạt |
| AC-20 | Quản trị | Người dùng, hồ sơ, cài đặt | 6 | Đạt |
| AC-21 | Nền tảng | Tài khoản, phiên và tách dữ liệu | 14 | Đạt |
| AC-22 | Dữ liệu và API | API công khai và giới hạn tần suất | 6 | Đạt |
| AC-23 | An toàn | Hệ thống tự bảo vệ | 3 | Đạt |
| AC-25 | Sự cố | Chuyên viên xác minh trước, trưởng nhóm duyệt sau | 5 | Đạt |
| AC-26 | Truy vết | Hỏi log bằng ngôn ngữ tự nhiên | 6 | Đạt |
| AC-27 | Quan sát tác tử | Ghi và hiện hoạt động của tác tử | 2 | Đạt |
| AC-28 | Quan sát tác tử | Phản hồi của chuyên viên | 1 | Đạt |
| AC-29 | Điều tra | Điều tra nhiều vòng có giới hạn | 10 | Đạt |
| AC-30 | Điều tra | Giả thuyết dựa trên bằng chứng có thật | 8 | Đạt |
| AC-31 | Điều tra | Kho tri thức và trích nguồn | 4 | Đạt |
| AC-32 | Điều tra | Trợ lý điều tra | 3 | Đạt |
| AC-33 | Điều tra | Đồ thị bằng chứng | 4 | Đạt |
| AC-34 | Điều tra | So sánh phương án ứng phó | 2 | Đạt |
| AC-35 | Vận hành | Chế độ suy giảm khi mô hình lỗi | 13 | Đạt |
| AC-36 | Vận hành | Một quyết định cho mỗi đề xuất, chạy đồng thời | 5 | Đạt |
| AC-37 | Phát hiện | Không chờ mô hình quá mốc | 2 | Đạt |
| AC-38 | Phát hiện | Dò chậm và dò chia qua nhiều IP | 7 | Đạt |
| AC-39 | Vận hành | Dự phòng khi không có mô hình | 6 | Đạt |
| AC-40 | Ba đội | Chia việc theo thẩm quyền | 12 | Đạt |
| AC-41 | Quản lý lỗ hổng | Vòng đời vá và không vá được | 12 | Đạt |
| AC-42 | Quản lý lỗ hổng | Điểm ưu tiên có bảng cách tính, EPSS và gợi ý của tác tử | 6 | Đạt |
| AC-43 | Phát hiện | Danh sách IOC | 11 | Đạt |
| AC-44 | Phát hiện | Tấn công AD và endpoint | 17 | Đạt |
| AC-45 | Phát hiện | Chiến dịch nhiều bước và kịch bản đồng loạt | 7 | Đạt |
| AC-46 | Phát hiện | Bắt đủ nhưng không tự xác nhận ca bằng chứng mỏng | 7 | Đạt |
| AC-24 | Giao diện | Tổng quan và điều hướng | 5 | Đạt |


## AC-01 · Quản lý lỗ hổng: Đối chiếu thư viện và xếp thứ tự vá

- **Given** Tài sản có thư viện nằm trong dải phiên bản bị ảnh hưởng của một lỗ hổng đã công bố
- **When** Hệ thống quét danh sách thư viện
- **Then** Lỗ hổng hiện đúng trên tài sản đó, có điểm ưu tiên theo công thức (CVSS, KEV, mức phơi nhiễm, luồng thanh toán) và hạn vá

Trạng thái: **Đạt** (7/7 ca PASS)

Ca kiểm thử: TC-199, TC-200, TC-201, TC-202, TC-208, TC-028, E2E-02

## AC-02 · Quản lý lỗ hổng: Quyết định với lỗ hổng

- **Given** Một lỗ hổng đang mở trên tài sản
- **When** Trưởng nhóm xác nhận đã vá hoặc tạm chấp nhận rủi ro có lý do và thời hạn
- **Then** Trạng thái lỗ hổng đổi theo, quyết định được ghi vào nhật ký, hết hạn chấp nhận thì mở lại được

Trạng thái: **Đạt** (1/1 ca PASS)

Ca kiểm thử: TC-052

## AC-03 · Dữ liệu và API: Tải dữ liệu của đơn vị

- **Given** Người dùng có file thư viện hoặc file log của hệ thống mình
- **When** Tải file lên ở màn Dữ liệu của bạn
- **Then** Hệ thống nhận dạng định dạng, phân tích và trả phát hiện; định dạng lạ thì hỏi lại cách ánh xạ cột trước khi phân tích

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-033, TC-034, TC-035, TC-209, E2E-07, E2E-08

## AC-04 · Phát hiện: Dò mật khẩu

- **Given** Một hoặc nhiều IP thử sai mật khẩu nhiều lần, kể cả dò chậm hoặc chia ra nhiều IP
- **When** Log đăng nhập được phân tích
- **Then** Có cảnh báo dò mật khẩu và đề xuất chặn IP; người dùng thật quên mật khẩu không bị kết luận là tấn công; không đề xuất khóa tài khoản nạn nhân

Trạng thái: **Đạt** (7/7 ca PASS)

Ca kiểm thử: TC-204, TC-030, TC-047, TC-159, TC-160, TC-169, TC-054

## AC-05 · Phát hiện: Giả mạo thông báo thanh toán (IPN)

- **Given** Kẻ gian gửi IPN sai chữ ký hoặc lệch số tiền tới merchant
- **When** Log IPN được phân tích
- **Then** Chỉ một IPN giả cũng tạo cảnh báo; IPN hợp lệ gửi lại của cổng thanh toán không bị báo

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-203, TC-205, TC-161, TC-031, TC-213

## AC-06 · Phát hiện: Dò mã giao dịch

- **Given** Một tài khoản lần lượt xem nhiều mã giao dịch không phải của mình
- **When** Log tra cứu giao dịch được phân tích
- **Then** Có cảnh báo dò mã giao dịch, kể cả khi API trả 200 hoặc dò chậm trong một giờ

Trạng thái: **Đạt** (4/4 ca PASS)

Ca kiểm thử: TC-206, TC-162, TC-163, TC-031

## AC-07 · Phát hiện: Chiếm tài khoản

- **Given** Có đăng nhập từ thiết bị mới, máy giả lập hoặc máy đã root, rồi thêm người nhận và chuyển phần lớn số dư
- **When** Chuỗi sự kiện của tài khoản được phân tích
- **Then** Có sự cố chiếm tài khoản rủi ro cao kèm đề xuất khóa tạm và cảnh báo chủ tài khoản; chuyển khoản nhỏ từ IP mới không bị báo; không biết số dư thì không kết luận rút sạch

Trạng thái: **Đạt** (9/9 ca PASS)

Ca kiểm thử: TC-207, TC-029, TC-164, TC-165, TC-146, TC-179, E2E-03, E2E-04, E2E-05

## AC-08 · Phát hiện: Dò khai thác lỗ hổng web

- **Given** Request chứa payload khai thác ở URL, header hoặc body JSON, kể cả mã hóa nhiều lớp
- **When** Log request được phân tích
- **Then** Có cảnh báo dò khai thác; nếu tài sản đang dính đúng lỗ hổng đó thì điểm rủi ro tăng; tìm kiếm bình thường không bị báo; mật khẩu và OTP trong body được che trước khi ghi log

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-215, TC-166, TC-167, TC-155, TC-056

## AC-09 · Phát hiện: Tài khoản nhận tiền lừa đảo

- **Given** Từ hai người trở lên chuyển tiền vào cùng một tài khoản trong 24 giờ
- **When** Log chuyển tiền được phân tích
- **Then** Có cảnh báo tài khoản nhận tiền đáng ngờ; sau khi duyệt, chuyển tiếp vào tài khoản đó bị chặn; đợt thứ hai không bị che bởi cửa sổ cũ

Trạng thái: **Đạt** (3/3 ca PASS)

Ca kiểm thử: TC-190, TC-192, TC-168

## AC-10 · Phát hiện: Đánh cắp phiên đăng nhập

- **Given** Cùng một phiên đăng nhập xuất hiện từ IP hoặc thiết bị khác
- **When** Log theo mã phiên được phân tích
- **Then** Có cảnh báo đánh cắp phiên; IP của chính chủ tài khoản không bị đề xuất chặn

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-191, TC-193

## AC-11 · Phát hiện: OTP, tần suất API, trang quản trị

- **Given** Có dò hoặc dội mã OTP, một IP gọi API quá dày, hoặc tài khoản thường gọi trang quản trị
- **When** Log tương ứng được phân tích
- **Then** Mỗi trường hợp có cảnh báo đúng loại; gõ nhầm OTP một lần, IPN của cổng thanh toán và quản trị viên làm việc bình thường không bị báo

Trạng thái: **Đạt** (4/4 ca PASS)

Ca kiểm thử: TC-176, TC-177, TC-178, TC-180

## AC-12 · Tác tử AI: AI được kiểm soát

- **Given** Mô hình ngôn ngữ trả kết quả sai định dạng, không trả lời, hoặc log chứa chuỗi cố ra lệnh cho mô hình
- **When** Hệ thống phân loại tín hiệu
- **Then** Đầu ra sai schema bị loại và thử lại; ca rõ ràng do luật trong code quyết định; hai tác tử không thống nhất thì để “cần xác minh”; tín hiệu có chuỗi ra lệnh không bao giờ bị tự động loại; test không gọi mạng

Trạng thái: **Đạt** (8/8 ca PASS)

Ca kiểm thử: TC-210, TC-214, TC-212, TC-049, TC-152, TC-153, TC-154, TC-043

## AC-13 · Sự cố: Điểm rủi ro giải thích được

- **Given** Một sự cố vừa được tạo
- **When** Người trực mở sự cố
- **Then** Có bảng các thành phần cộng điểm, tổng các thành phần đúng bằng điểm rủi ro

Trạng thái: **Đạt** (1/1 ca PASS)

Ca kiểm thử: TC-150

## AC-14 · Sự cố: Duyệt rồi mới thực hiện

- **Given** Sự cố có đề xuất xử lý đang chờ
- **When** Trưởng nhóm duyệt hoặc từ chối
- **Then** Chỉ sau khi duyệt ví mới khóa tài khoản, chặn IP, gửi cảnh báo; từ chối phải có lý do; duyệt hai lần cùng lúc thì lần sau bị báo xung đột; mọi quyết định có tên người duyệt trong nhật ký

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-032, TC-147, TC-055, TC-211, E2E-06

## AC-15 · Ngăn chặn: Biện pháp phòng ngừa

- **Given** Trưởng nhóm đã duyệt một biện pháp phòng ngừa
- **When** Kiểu tấn công đó lặp lại
- **Then** Payload khai thác bị vá ảo chặn; IP sai mật khẩu nhiều bị siết; chuyển khoản lớn tới người nhận mới phải chờ, kể cả khi chia nhỏ hoặc không lưu người nhận

Trạng thái: **Đạt** (4/4 ca PASS)

Ca kiểm thử: TC-057, TC-058, TC-059, TC-149

## AC-16 · Truy vết: Truy vết và xuất dấu hiệu

- **Given** Đã có sự cố liên quan tới một IP hoặc tài khoản
- **When** Người trực tra đối tượng đó ở màn Truy vết
- **Then** Thấy hoạt động, đối tượng liên hệ và các sự cố liên quan; xuất được danh sách dấu hiệu; không thấy dữ liệu của đơn vị khác

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-194, TC-195

## AC-17 · Luật phát hiện: Luật nháp và chỉnh ngưỡng

- **Given** Có kỹ thuật tấn công chưa có luật, hoặc một luật báo nhầm nhiều
- **When** Tác tử soạn luật nháp hoặc đề nghị chỉnh ngưỡng
- **Then** Luật nháp được chạy thử trên log trước khi duyệt; chỉ khi trưởng nhóm duyệt thì luật hoặc ngưỡng mới có hiệu lực

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-051, TC-053

## AC-18 · Báo cáo: Xuất báo cáo sự cố

- **Given** Có sự cố trong hệ thống
- **When** Người dùng xuất báo cáo từng sự cố hoặc báo cáo tổng hợp
- **Then** Báo cáo in được, có tóm tắt, bằng chứng, hành động đã quyết định; nội dung lấy từ log được escape nên payload không chạy được

Trạng thái: **Đạt** (3/3 ca PASS)

Ca kiểm thử: TC-126, TC-127, TC-128

## AC-19 · Quản trị: Phân quyền

- **Given** Có tài khoản trưởng nhóm ATTT (lead_sec_ops) và tài khoản chuyên viên giám sát (devops)
- **When** Mỗi tài khoản thực hiện thao tác xem và thao tác quyết định
- **Then** Đội giám sát xem, truy vết, xuất báo cáo được; thao tác vượt thẩm quyền (duyệt việc nặng, đặt lại demo, tạo API key, tắt phòng ngừa) bị máy chủ từ chối (403) và giao diện không hiện nút; luôn còn ít nhất một trưởng nhóm; đổi vai có hiệu lực ngay

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-148, TC-157, TC-158, TC-011, UI-07

## AC-20 · Quản trị: Người dùng, hồ sơ, cài đặt

- **Given** Trưởng nhóm đang đăng nhập
- **When** Thêm người dùng bằng email công ty, xem hồ sơ, đổi ngưỡng thông báo
- **Then** Không phải nhập mật khẩu khi thêm người dùng, hệ thống sinh mật khẩu tạm hiện một lần; hồ sơ có tên, vai trò, email, bảng quyền; người dùng tự đổi mật khẩu; ngưỡng thông báo lưu được trong khoảng 30–100

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-012, TC-013, UI-03, UI-04, UI-05, UI-08

## AC-21 · Nền tảng: Tài khoản, phiên và tách dữ liệu

- **Given** Nhiều đơn vị (workspace) cùng dùng hệ thống
- **When** Người dùng đăng nhập, dùng sai mật khẩu nhiều lần, hoặc truy cập dữ liệu
- **Then** Sai mật khẩu nhiều lần thì tài khoản bị khóa tạm; mỗi đơn vị chỉ thấy dữ liệu của mình; luồng sự kiện trực tiếp cần đăng nhập; đặt lại demo đưa dữ liệu về trạng thái đầu

Trạng thái: **Đạt** (14/14 ca PASS)

Ca kiểm thử: TC-040, TC-041, TC-048, TC-050, TC-038, TC-083, TC-224, TC-044, TC-045, TC-016, TC-039, E2E-01, E2E-10, E2E-11

## AC-22 · Dữ liệu và API: API công khai và giới hạn tần suất

- **Given** Đơn vị có API key
- **When** Gửi log hoặc danh sách thư viện qua REST
- **Then** Dữ liệu được nhận và phân tích; gọi quá dày bị giới hạn; bản phát hành không mở API mô phỏng tấn công; có trang kiểm tra sức khỏe và tài liệu API

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-036, TC-037, TC-042, TC-151, TC-046, E2E-09

## AC-23 · An toàn: Hệ thống tự bảo vệ

- **Given** Kẻ tấn công gửi header giả IP, chuỗi rất dài, hoặc payload HTML vào log
- **When** Hệ thống xử lý request và hiển thị dữ liệu
- **Then** IP nguồn không bị giả mạo qua header từ máy không tin cậy; biểu thức chính quy không bị treo với đầu vào lớn; mã giao diện không chèn HTML thô

Trạng thái: **Đạt** (3/3 ca PASS)

Ca kiểm thử: TC-144, TC-145, TC-156

## AC-25 · Sự cố: Chuyên viên xác minh trước, trưởng nhóm duyệt sau

- **Given** Hệ thống vừa tạo đề xuất xử lý cho một sự cố
- **When** Chuyên viên giám sát xem bằng chứng rồi xác nhận và chuyển lên, hoặc loại vì báo nhầm
- **Then** Trưởng nhóm chỉ thấy và chỉ được báo về đề xuất chuyên viên đã xác nhận; đề xuất bị loại không tới tay trưởng nhóm và phải có lý do; chuyên viên không tự duyệt được; mọi bước đều vào nhật ký

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-196, TC-197, TC-198, UI-10, UI-11

## AC-26 · Truy vết: Hỏi log bằng ngôn ngữ tự nhiên

- **Given** Nhân viên đang điều tra và muốn tra log mà không phải nhớ cấu trúc
- **When** Gõ câu hỏi tiếng Việt, ví dụ IP nào đăng nhập sai nhiều nhất trong 1 giờ qua
- **Then** Hệ thống trả bộ lọc đã hiểu và các dòng log khớp; bộ lọc chỉ gồm trường và giá trị cho phép, giá trị lạ bị loại; chỉ đọc dữ liệu của workspace mình; sửa bộ lọc rồi chạy lại được mà không cần mô hình; mô hình không trả lời thì vẫn chạy bằng bộ đọc theo từ khóa; mỗi lần hỏi vào nhật ký

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-118, TC-119, TC-120, TC-121, TC-122, UI-12

## AC-27 · Quan sát tác tử: Ghi và hiện hoạt động của tác tử

- **Given** Hệ thống vừa phát hiện một vụ dò mật khẩu
- **When** Chuyên viên mở màn Hoạt động tác tử
- **Then** Thấy từng tác tử với số lần gọi, lỗi, thời gian P50/P95, token (đánh dấu ước lượng nếu nhà cung cấp không trả); workspace khác không thấy lượt chạy này; lỗi khi ghi vết không làm hỏng luồng phát hiện

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-123, TC-124

## AC-28 · Quan sát tác tử: Phản hồi của chuyên viên

- **Given** Tác tử kết luận một sự cố là tấn công
- **When** Chuyên viên loại đề xuất vì báo nhầm và ghi lý do
- **Then** Thống kê ghi sự cố đó là tác tử kết luận sai, cộng vào luật tương ứng và hiện lý do; không có ngưỡng hay chính sách nào tự đổi

Trạng thái: **Đạt** (1/1 ca PASS)

Ca kiểm thử: TC-125

## AC-29 · Điều tra: Điều tra nhiều vòng có giới hạn

- **Given** Có sự cố dò mật khẩu trong workspace của chuyên viên
- **When** Chuyên viên bấm Điều tra thêm
- **Then** Tác tử chạy không quá 3 vòng và 8 lần gọi công cụ trong danh sách cho phép; công cụ lạ hoặc tham số sai bị từ chối; dòng log chứa câu lệnh chèn vào không đổi được công cụ; trạng thái và đề xuất của sự cố không đổi; workspace khác trả 404, chưa đăng nhập trả 401

Trạng thái: **Đạt** (10/10 ca PASS)

Ca kiểm thử: TC-082, TC-084, TC-085, TC-089, TC-083, TC-088, TC-093, TC-094, TC-095, TC-096

## AC-30 · Điều tra: Giả thuyết dựa trên bằng chứng có thật

- **Given** Mô hình dẫn mã bằng chứng không tồn tại hoặc bằng chứng không đủ
- **When** Kết quả điều tra được kiểm
- **Then** Mã giả bị loại và ghi lại; giả thuyết không còn bằng chứng bị bỏ; thiếu bằng chứng hoặc sự cố đang cần xác minh thì kết quả là chưa kết luận kèm thông tin còn thiếu

Trạng thái: **Đạt** (8/8 ca PASS)

Ca kiểm thử: TC-086, TC-087, TC-092, TC-097, TC-098, TC-099, TC-100, TC-101

## AC-31 · Điều tra: Kho tri thức và trích nguồn

- **Given** Kho tri thức nội bộ đã nạp
- **When** Tìm theo truy vấn dò mật khẩu hoặc theo kỹ thuật mà rule dùng
- **Then** Mỗi kỹ thuật ATT&CK mà rule gắn đều có mục tri thức; truy vấn dò mật khẩu trả mục T1110; mục tri thức đủ id, tiêu đề, tóm tắt, URL và không trùng

Trạng thái: **Đạt** (4/4 ca PASS)

Ca kiểm thử: TC-114, TC-115, TC-116, TC-117

## AC-32 · Điều tra: Trợ lý điều tra

- **Given** Chuyên viên đã đăng nhập
- **When** Hỏi trợ lý một câu tiếng Việt
- **Then** Câu trả lời có mã bằng chứng đã kiểm, nguồn tri thức và danh sách lần gọi công cụ; mã dẫn giả bị thay bằng ghi chú không xác minh được; câu hỏi được ghi nhật ký kiểm toán

Trạng thái: **Đạt** (3/3 ca PASS)

Ca kiểm thử: TC-090, TC-091, TC-102

## AC-33 · Điều tra: Đồ thị bằng chứng

- **Given** Workspace vừa có sự cố dò mật khẩu và một sự cố khác chung thiết bị
- **When** Mở đồ thị của sự cố và danh sách chuỗi
- **Then** Đồ thị có IP kẻ tấn công nối với các tài khoản bị dò; tìm được chuỗi nối hai sự cố qua thiết bị chung; không vượt giới hạn số nút; loại hoặc số bước sai trả 422; workspace khác 404, chưa đăng nhập 401

Trạng thái: **Đạt** (4/4 ca PASS)

Ca kiểm thử: TC-078, TC-081, TC-079, TC-080

## AC-34 · Điều tra: So sánh phương án ứng phó

- **Given** Sự cố dò mật khẩu từ một IP mà vài khách thật cũng dùng
- **When** Trưởng nhóm mở bảng so sánh phương án
- **Then** Bảng có chặn IP với điểm ảnh hưởng khách giảm theo số tài khoản khác dùng IP đó; có đúng một phương án khuyến nghị; xem bảng không tạo đề xuất, chính sách hay IP bị chặn nào

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-142, TC-143

## AC-35 · Vận hành: Chế độ suy giảm khi mô hình lỗi

- **Given** Nhà cung cấp mô hình trả 5xx, timeout, phản hồi hỏng, hoặc LLM bị tắt
- **When** Có tấn công vào ví mẫu
- **Then** Sự cố vẫn được tạo từ rule và playbook; chỉ thử lại với lỗi 5xx và lỗi mạng; 4 lỗi liên tiếp thì ngắt mạch, không gửi request trong lúc nghỉ, thử dò thành công thì đóng lại; log chứa câu lệnh chèn vào không đổi được hành động hay mức chỉnh điểm; trạng thái vận hành cần đăng nhập và không lộ key; workspace khác không truy cập được

Trạng thái: **Đạt** (13/13 ca PASS)

Ca kiểm thử: TC-129, TC-130, TC-131, TC-132, TC-133, TC-134, TC-135, TC-136, TC-137, TC-138, TC-139, TC-140, TC-141

## AC-36 · Vận hành: Một quyết định cho mỗi đề xuất, chạy đồng thời

- **Given** Một đề xuất đang chờ, hoặc nhiều workspace cùng bị tấn công
- **When** Nhiều lệnh duyệt, hoặc duyệt và từ chối, gửi cùng lúc
- **Then** Đúng một lệnh thành công, các lệnh khác nhận 409; hành động chạy đúng một lần và nhật ký có đúng một dòng; các workspace chạy đồng thời không lẫn dữ liệu và không sinh phát hiện trùng

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-021, TC-022, TC-023, TC-024, TC-025

## AC-37 · Phát hiện: Không chờ mô hình quá mốc

- **Given** Mô hình trả lời chậm hơn mốc chờ
- **When** Có tấn công dò mật khẩu
- **Then** Sự cố vẫn được tạo từ rule và playbook, phát hiện ở trạng thái chờ AI, không gửi thêm lô nào cho mô hình sau mốc; đặt mốc 0 thì chờ mô hình như cũ

Trạng thái: **Đạt** (2/2 ca PASS)

Ca kiểm thử: TC-026, TC-027

## AC-38 · Phát hiện: Dò chậm và dò chia qua nhiều IP

- **Given** Kẻ tấn công dò rất chậm, chia nhỏ qua nhiều IP, dò mã đơn hàng trong nhiều giờ, hoặc nhập sai OTP một lần từ máy giả lập
- **When** Rule chạy trên log
- **Then** Có tín hiệu cho từng kiểu; NAT trường học có nhiều lần thành công và người dùng gõ sai rồi đăng nhập được không bị báo; điện thoại thật nhập sai OTP một lần không bị báo

Trạng thái: **Đạt** (7/7 ca PASS)

Ca kiểm thử: TC-170, TC-171, TC-172, TC-173, TC-174, TC-175, TC-160

## AC-39 · Vận hành: Dự phòng khi không có mô hình

- **Given** Mô hình không trả lời
- **When** Soạn rule nháp, tải file log dạng lạ, trích advisory
- **Then** Rule nháp dựng từ mẫu và ghi rõ chưa qua mô hình, không có mẫu thì 422; log key=value được ánh xạ đúng IP, tài khoản, mã trả về, log rác báo lỗi rõ; advisory trích được gói, khoảng phiên bản, bản vá và không đoán khi văn bản không nói; có mô hình thì vẫn dùng mô hình

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-070, TC-068, TC-069, TC-065, TC-066, TC-067

## AC-40 · Ba đội: Chia việc theo thẩm quyền

- **Given** Workspace có đủ ba vai và sự cố có đề xuất xử lý
- **When** Mỗi đội xử lý hàng đợi của mình
- **Then** Đội giám sát tự duyệt việc nhẹ ở sự cố rủi ro thấp, cùng việc đó ở sự cố rủi ro cao thì bị chặn; Đội điều tra tự duyệt việc ảnh hưởng khách hàng, việc của Quản lý ATTT thì bị chặn và phải chuyển lên; việc tác động hạ tầng chỉ Quản lý ATTT duyệt; hàng đợi Quản lý ATTT không có việc Đội điều tra đã tự duyệt; mỗi tier chỉ thấy hàng đợi của mình; bảng quyền có đủ ba vai

Trạng thái: **Đạt** (12/12 ca PASS)

Ca kiểm thử: TC-181, TC-182, TC-183, TC-184, TC-185, TC-186, TC-187, TC-188, TC-189, UI-10, UI-13, UI-11

## AC-41 · Quản lý lỗ hổng: Vòng đời vá và không vá được

- **Given** Một lỗ hổng mở trên tài sản
- **When** Đội vận hành đi qua các bước vá, hoặc báo không vá được
- **Then** Chỉ đóng khi quét lại SBOM không còn bản lỗi, quét lại mà chưa sửa thì quay về bước trước; không vá được có biện pháp tạm thì ghi biện pháp, không có thì chuyển quản lý quyết; zero-day không đặt hạn; sai vai bị chặn; workspace khác không thấy

Trạng thái: **Đạt** (12/12 ca PASS)

Ca kiểm thử: TC-217, TC-218, TC-219, TC-220, TC-221, TC-222, TC-223, TC-038, TC-083, TC-224, TC-225, TC-226

## AC-42 · Quản lý lỗ hổng: Điểm ưu tiên có bảng cách tính, EPSS và gợi ý của tác tử

- **Given** Lỗ hổng KEV trên tài sản thanh toán
- **When** Mở lỗ hổng, đồng bộ EPSS, xin tác tử gợi ý chỉnh điểm
- **Then** Tổng các dòng trong bảng cách tính bằng điểm; log thấy đang bị dò đúng CVE thì cộng 15 và đánh dấu khẩn; EPSS có ghi nguồn FIRST.org, lỗi mạng giữ giá trị cũ; Đội giám sát không xin hay quyết được gợi ý; điểm chỉ đổi khi Đội điều tra hoặc Quản lý ATTT chấp nhận, bác thì giữ nguyên

Trạng thái: **Đạt** (6/6 ca PASS)

Ca kiểm thử: TC-227, TC-228, TC-229, TC-230, TC-231, TC-232

## AC-43 · Phát hiện: Danh sách IOC

- **Given** Nguồn IOC công khai đã đồng bộ hoặc nạp bản dự phòng
- **When** Log có IP, chứng chỉ hoặc tên miền khớp IOC
- **Then** Rule R-IOC báo đúng từng kiểu và không báo giá trị gần giống; IOC hết hạn không khớp; thêm IOC riêng cần Đội điều tra và được ghi nhật ký; IOC riêng tách theo workspace; xuất được CSV và STIX

Trạng thái: **Đạt** (11/11 ca PASS)

Ca kiểm thử: TC-103, TC-104, TC-105, TC-106, TC-107, TC-108, TC-109, TC-110, TC-111, TC-112, TC-113

## AC-44 · Phát hiện: Tấn công AD và endpoint

- **Given** Log AD và endpoint mẫu có nền hoạt động bình thường
- **When** Có Kerberoasting (nhanh hoặc rải chậm), DCSync từ máy trạm, vé giả, hoặc mã hóa tệp hàng loạt
- **Then** Có tín hiệu cho từng kiểu; nền bình thường, sao chép giữa các DC, tài khoản dịch vụ gọi dịch vụ cũ RC4, admin bảo trì, sao lưu và xoay log không bị báo hoặc chỉ ở mức cần xác minh; vé dịch vụ không có TGT do DC cấp rồi đăng nhập đặc quyền bị báo

Trạng thái: **Đạt** (17/17 ca PASS)

Ca kiểm thử: TC-001, TC-002, TC-003, TC-004, TC-005, TC-006, TC-007, TC-008, TC-009, TC-010, TC-076, TC-077, TC-060, TC-061, TC-062, TC-063, TC-064

## AC-45 · Phát hiện: Chiến dịch nhiều bước và kịch bản đồng loạt

- **Given** Kẻ tấn công đi từ API ví sang AD rồi mã hóa máy chủ, hoặc nhiều kịch bản chạy cùng lúc
- **When** Hệ thống phát hiện và gom sự cố
- **Then** Chiến dịch thành một sự cố rủi ro cao có tên và đối tượng đúng; kịch bản đồng loạt thành các sự cố riêng; hành động hạ tầng đã duyệt đổi trạng thái môi trường mẫu và đặt lại demo thì khôi phục; công cụ lab không chạy lệnh thật

Trạng thái: **Đạt** (7/7 ca PASS)

Ca kiểm thử: TC-014, TC-015, TC-016, TC-017, TC-018, TC-019, TC-020

## AC-46 · Phát hiện: Bắt đủ nhưng không tự xác nhận ca bằng chứng mỏng

- **Given** Kẻ gian đăng nhập từ thiết bị mới và IP mới rồi chuyển cho người nhận mới, dò chậm vào một tài khoản từ nhiều IP, hoặc một request có "../"
- **When** Rule và bước gộp kết luận chạy
- **Then** Có tín hiệu cho từng kiểu; ca chỉ đổi thiết bị hoặc chuyển cho người nhận cũ, người gõ sai từ hai mạng không bị báo theo nhánh mới; ca bằng chứng mỏng ở trạng thái cần xác minh kèm câu hỏi, payload mạnh hoặc lặp lại vẫn được xác nhận

Trạng thái: **Đạt** (7/7 ca PASS)

Ca kiểm thử: TC-071, TC-072, TC-073, TC-074, TC-075, TC-233, TC-234

## AC-24 · Giao diện: Tổng quan và điều hướng

- **Given** Người dùng mở dashboard
- **When** Xem Tổng quan, mở bảng số liệu dưới biểu đồ, mở thẻ tài khoản
- **Then** Biểu đồ theo đúng khoảng thời gian và mốc tròn; biểu đồ và bảng không tràn khỏi thẻ; bảng Lỗ hổng kéo dài hết trang; thanh điều hướng đủ 4 nhóm; thẻ tài khoản tự đóng khi bấm ra ngoài

Trạng thái: **Đạt** (5/5 ca PASS)

Ca kiểm thử: TC-216, UI-01, UI-02, UI-06, UI-09

