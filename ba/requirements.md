# Yêu cầu

Sinh từ `tests/spec_data.py` bởi `tests/gen_test_docs.py` lúc 27/11/2026 21:28.

Phạm vi: hệ thống đa tác tử hỗ trợ đội an toàn thông tin của ví điện tử phát hiện, xử lý, ngăn chặn và truy vết tấn công. Môi trường minh họa, dữ liệu giả lập.

## Yêu cầu chức năng

| Mã | Yêu cầu | User story | Trạng thái |
|---|---|---|---|
| FR-01 | Hệ thống đồng bộ danh mục lỗ hổng (CISA KEV, OSV.dev) mỗi giờ và đối chiếu với thư viện của từng tài sản. | US-01 | Đạt |
| FR-02 | Hệ thống xếp thứ tự ưu tiên vá theo CVSS, việc đang bị khai thác, mức phơi nhiễm và luồng thanh toán; mỗi lỗ hổng có hạn vá. | US-01, US-02 | Đạt |
| FR-03 | Người dùng tải được file thư viện và file log; hệ thống nhận dạng định dạng và hỏi lại khi không chắc. | US-03 | Đạt |
| FR-04 | Hệ thống phát hiện tấn công trên log bằng 15 luật: 10 luật web theo cửa sổ thời gian, 4 luật AD và endpoint, 1 luật khớp IOC; mỗi luật gắn mã kỹ thuật MITRE ATT&CK. | US-04, US-05, US-06, US-36 | Đạt |
| FR-05 | Ca rõ ràng do luật nghiệp vụ trong code kết luận; ca chưa rõ do tác tử AI phân loại và một tác tử thứ hai phản biện; kết luận có ba trạng thái: xác nhận, cần xác minh, loại. | US-07 | Đạt |
| FR-06 | Các cảnh báo liên quan được gom thành sự cố, có điểm rủi ro 0–100 tính bằng công thức và bảng giải thích từng thành phần. | US-08 | Đạt |
| FR-07 | Mỗi sự cố có đề xuất xử lý kèm dòng log bằng chứng; hành động chỉ thực hiện sau khi trưởng nhóm duyệt; từ chối phải có lý do. | US-09 | Đạt |
| FR-18 | Đề xuất xử lý có thẩm quyền duyệt theo hành động và rủi ro: Đội giám sát duyệt việc nhẹ, hoàn tác được (cảnh báo khách, báo merchant, chặn IP, vô hiệu phiên) ở sự cố rủi ro dưới ngưỡng thông báo; Đội điều tra duyệt việc ảnh hưởng khách hàng và việc của Đội giám sát khi rủi ro cao; Quản lý ATTT duyệt việc tác động hạ tầng. Việc vượt thẩm quyền thì true positive chuyển lên, false positive đóng có lý do; duyệt vượt quyền bị máy chủ từ chối (403). Hàng đợi mỗi tier chỉ gồm việc của tier đó; workspace không có Đội điều tra thì Đội giám sát chuyển thẳng Quản lý ATTT. | US-19, US-09, US-32 | Đạt |
| FR-19 | Nhân viên hỏi log bằng ngôn ngữ tự nhiên; mô hình chỉ dịch câu hỏi thành bộ lọc có cấu trúc (không viết truy vấn), bộ lọc được kiểm theo danh sách trường cho phép, chạy chỉ đọc trong workspace và hiện lại để sửa. | US-20 | Đạt |
| FR-20 | Mỗi lần tác tử gọi mô hình hoặc công cụ được ghi lại (tác tử, việc, kết quả, thời gian, token, đối tượng) và hiện trên màn Hoạt động tác tử theo workspace; token không có từ nhà cung cấp thì ghi rõ là ước lượng; chưa cấu hình giá thì không hiện chi phí. | US-21 | Đạt |
| FR-21 | Hệ thống thống kê độ khớp giữa kết luận của tác tử và quyết định của chuyên viên, theo luật, kèm lý do hay gặp; chỉ gợi ý, mọi thay đổi ngưỡng vẫn phải chạy thử và được trưởng nhóm duyệt. | US-22 | Đạt |
| FR-22 | Supervisor điều tra chạy nhiều vòng có giới hạn (3 vòng, 8 lần gọi công cụ, thời gian, token), chỉ dùng công cụ chỉ đọc trong danh sách cho phép với tham số kiểm theo schema, trong workspace của sự cố; không thực thi hành động. | US-23 | Đạt |
| FR-23 | Kết quả điều tra có ít nhất hai giả thuyết, mỗi giả thuyết có bằng chứng ủng hộ và bác bỏ; mã bằng chứng không có thật bị loại; thiếu bằng chứng thì ghi thông tin còn thiếu thay vì kết luận. | US-23 | Đạt |
| FR-24 | Độ tin cậy do code tính từ số lượng, chất lượng, độ nhất quán giữa các tác tử và độ phủ bước kiểm tra; thấp thì điều tra thêm, rồi hỏi mô hình lớn một lần, rồi chuyển chuyên viên. | US-24 | Đạt |
| FR-25 | Kho tri thức nội bộ (MITRE ATT&CK, OWASP API Top 10 2023, NIST SP 800-61, CISA KEV, playbook) có truy xuất theo từ khóa; khuyến nghị phải dẫn mục tri thức kèm URL nguồn. | US-24, US-25 | Đạt |
| FR-26 | Trợ lý điều tra trả lời câu hỏi tiếng Việt bằng công cụ chỉ đọc theo quyền người hỏi, dẫn bằng chứng đã kiểm, ghi nhật ký kiểm toán, không duyệt hay thực thi. | US-25 | Đạt |
| FR-27 | Đồ thị bằng chứng dựng từ log, phát hiện, sự cố, lỗ hổng trong workspace, có giới hạn số nút và thời gian; tìm chuỗi nối hai sự cố không chung đối tượng trực tiếp. | US-26 | Đạt |
| FR-28 | So sánh phương án ứng phó bằng công thức công khai (0,4 ngăn chặn + 0,3 ít ảnh hưởng khách + 0,1 chi phí + 0,2 dễ hoàn tác), ảnh hưởng khách ước lượng từ log 24 giờ; chỉ để tham khảo, không tự thực thi. | US-27 | Đạt |
| FR-29 | Client mô hình có timeout từng request và trần thời gian mỗi lần gọi, chỉ thử lại với lỗi 5xx hoặc lỗi mạng, ngắt mạch sau 4 lỗi liên tiếp và thử dò sau 60 giây; khi mô hình lỗi, rule và playbook vẫn tạo sự cố; /api/ops/status báo chế độ suy giảm mà không lộ API key. | US-28 | Đạt |
| FR-30 | Duyệt, từ chối, loại và tự hủy đề xuất đều giành quyền bằng UPDATE có điều kiện trên trạng thái chờ; lệnh đến sau nhận 409; nhiều workspace chạy đồng thời vẫn tách dữ liệu. | US-29 | Đạt |
| FR-31 | Luồng phát hiện chờ mô hình tối đa DETECT_LLM_DEADLINE giây (mặc định 20) rồi lưu kết quả playbook/rule ở trạng thái chờ AI; job nền hỏi lại sau. | US-30 | Đạt |
| FR-32 | Rule bổ sung: rải mật khẩu chậm từ một IP (10 tài khoản trong 6 giờ, gần như không thành công), dò chia qua nhiều IP chỉ toàn thất bại (6 tài khoản trong 5 phút hoặc 15 trong 1 giờ), dò mã đơn hàng rất chậm (30 mã trong 3 giờ, phần lớn bị từ chối), một lần sai OTP từ máy giả lập, máy đã can thiệp hoặc công cụ script. | US-30 | Đạt |
| FR-33 | Khi mô hình không trả lời: soạn rule dùng mẫu tất định theo kỹ thuật, không có mẫu thì trả 422; file log lạ được ánh xạ trường theo quy tắc, không đủ trường thì báo lỗi rõ; advisory được trích bằng biểu thức chính quy, trường không thấy thì để trống. Kết quả đều ghi rõ là chưa qua mô hình. | US-31 | Đạt |
| FR-34 | Điều tra thêm chạy nền (POST trả 202, GET theo dõi tiến độ, không chạy trùng); công cụ trả số tổng hợp trên toàn bộ dữ liệu khớp; số đếm trong lời mô hình không khớp số tổng hợp bị gắn cờ. | US-23 | Đạt |
| FR-35 | Vòng đời vá có trạng thái mới, đã giao, Dev/Test, chờ CR, Production, chờ quét lại, đã đóng; chỉ đóng khi quét lại SBOM không còn bản lỗi; không vá được thì ghi biện pháp tạm (vá ảo, WAF, IPS, firewall), không có biện pháp thì chuyển quản lý quyết; zero-day không đặt hạn nhưng phải có biện pháp tạm. | US-33 | Đạt |
| FR-36 | Điểm ưu tiên lỗ hổng 0–100 có bảng cách tính: CVSS × 6, KEV +20, ra Internet +10, luồng thanh toán +10, log cho thấy đang bị dò đúng CVE +15, EPSS (FIRST) +10 nếu ≥ 0,5 hoặc +5 nếu ≥ 0,1; tác tử Exposure gợi ý chỉnh −15 đến +15, chỉ được cộng khi Đội điều tra hoặc Quản lý ATTT chấp nhận. | US-34 | Đạt |
| FR-37 | Đồng bộ IOC công khai (abuse.ch Feodo Tracker, SSLBL) mỗi giờ, có bản dự phòng khi mất mạng; Đội điều tra trở lên thêm IOC riêng có thời hạn, có ghi nhật ký; rule R-IOC so log với IOC còn hiệu lực; xuất CSV và STIX 2.1. | US-35 | Đạt |
| FR-38 | Rule hạ tầng: Kerberoasting (vé RC4 cho nhiều tài khoản dịch vụ, kể cả rải chậm trong 1 giờ từ tài khoản người dùng), DCSync từ máy không phải DC, vé Kerberos giả (thời hạn vượt chính sách, hoặc vé dịch vụ không có TGT do DC cấp rồi đăng nhập đặc quyền), mã hóa tệp hàng loạt kèm xóa bản sao bóng. | US-36 | Đạt |
| FR-39 | Tác tử điều phối gom các bước của một chiến dịch (ví → AD → máy chủ) thành một sự cố, cộng điểm khi đánh vào hạ tầng định danh và khi chuỗi đi qua nhiều lớp; hành động hạ tầng (vô hiệu tài khoản AD, đặt lại mật khẩu, cô lập máy, đổi khóa krbtgt) chỉ chạy trên môi trường mẫu sau khi Quản lý ATTT duyệt. | US-36 | Đạt |
| FR-40 | Chốt chặn bằng chứng mỏng: tín hiệu chỉ có một request chứa "../" không kèm CVE, hoặc chiếm tài khoản chỉ dựa vào thiết bị mới + IP mới + người nhận mới, không được tự xác nhận; vẫn là cảnh báo ở trạng thái cần xác minh. | US-37 | Đạt |
| FR-08 | Hệ thống hỗ trợ biện pháp phòng ngừa: vá ảo, siết đăng nhập, thời gian chờ với người nhận mới, tạm chặn tài khoản nhận. | US-10 | Đạt |
| FR-09 | Người dùng truy vết theo IP, tài khoản, phiên, tài khoản nhận; xuất danh sách dấu hiệu xâm nhập. | US-11 | Đạt |
| FR-10 | Tác tử chỉ ra kỹ thuật chưa có luật, soạn luật nháp theo định dạng Sigma, chạy thử trên log; đề nghị chỉnh ngưỡng khi báo nhầm nhiều. | US-12 | Đạt |
| FR-11 | Người dùng xuất báo cáo từng sự cố (bản in hoặc PDF, Markdown) và báo cáo tổng hợp 24 giờ, 7 ngày, 30 ngày. | US-13 | Đạt |
| FR-12 | Hệ thống có ba vai: Đội giám sát, Đội điều tra, Quản lý ATTT; máy chủ kiểm tra quyền ở từng thao tác. | US-14, US-32 | Đạt |
| FR-13 | Trưởng nhóm thêm, đổi vai, xóa người dùng; thêm người dùng bằng email công ty, hệ thống sinh mật khẩu tạm. | US-15 | Đạt |
| FR-14 | Mỗi người dùng có hồ sơ cá nhân (tên, vai trò, email, quyền) và tự đổi mật khẩu; trưởng nhóm chỉnh ngưỡng thông báo sự cố. | US-15 | Đạt |
| FR-15 | Hệ thống nhận log và danh sách thư viện qua REST API có API key và giới hạn tần suất. | US-17 | Đạt |
| FR-16 | Màn Tổng quan có số liệu chính, biểu đồ theo 1 giờ, 24 giờ, 30 ngày, 12 tháng, 3 năm và thông báo khi có sự cố rủi ro cao. | US-18 | Đạt |
| FR-17 | Mọi quyết định và thay đổi cấu hình được ghi vào nhật ký kiểm toán chỉ ghi thêm. | US-09, US-14 | Đạt |

## Yêu cầu phi chức năng

| Mã | Yêu cầu | Kiểm chứng bằng | Trạng thái |
|---|---|---|---|
| NFR-01 | Dữ liệu của mỗi đơn vị tách biệt; đơn vị này không đọc được dữ liệu của đơn vị khác. | AC-21, AC-16 | Đạt |
| NFR-02 | Hệ thống tự bảo vệ trước đầu vào độc hại: giả mạo IP qua header, chuỗi rất dài, HTML trong log, chuỗi ra lệnh cho mô hình. | AC-23, AC-12, AC-18 | Đạt |
| NFR-03 | Hệ thống vẫn phát hiện được khi mô hình ngôn ngữ lỗi hoặc không trả lời. | AC-12 | Đạt |
| NFR-04 | Kiểm thử tự động chạy được không cần mạng và không cần khóa API của mô hình. | AC-12 | Đạt |
| NFR-05 | Không bỏ sót: recall từ 0,95 trở lên trên bộ đánh giá. | eval/results/results-nvidia-dataset.md, results-nvidia-holdout.md, benchmark-nvidia-blind-v2.md, benchmark-nvidia-ad.md, đo 26/11/2026 | Đạt: recall 1,00 trên cả bốn bộ (phát triển 107/107, kiểm định 76/76, kiểm tra 71/71, AD 56/56). Bộ kiểm tra và bộ AD không còn độc lập vì nhóm đã xem các vụ sót để sửa rule |
| NFR-06 | Ít báo nhầm: precision từ 0,80 trở lên trên bộ đánh giá. | eval/results/*-nvidia-*.md, eval/results/results-weak-guard.md, đo 26/11/2026 | CHƯA ĐẠT: precision 0,73 (phát triển), 0,73 (kiểm định), 0,72 (kiểm tra), 0,63 (AD). Nhóm "xác nhận" đúng 106/106 và 98/98 trên hai bộ đầu. PO chọn ưu tiên không bỏ sót |
| NFR-07 | Từ lúc tấn công tới khi sự cố hiện trên dashboard dưới 15 giây. | README mục 5 | Đạt một phần: đo bằng mô hình thật ngày 25/11/2026 trên 11 kịch bản được 2,1–22,6 giây, trung vị 11,0 giây; 9/11 kịch bản dưới 15 giây (eval/results/latency-nvidia.md). |

Trạng thái của yêu cầu chức năng suy ra từ các tiêu chí nghiệm thu của user story tương ứng. Yêu cầu phi chức năng về độ chính xác và thời gian lấy từ lượt đo với mô hình thật, ghi nguyên cả mục chưa đạt.
