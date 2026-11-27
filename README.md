# Hệ thống đa tác tử SecOps

Hệ thống đa tác tử giám sát an ninh cho đội ATTT của ví điện tử. Bài dự thi MoMo Tech Contest 2026 của nhóm ST5K.

> Dữ liệu ví trong bản demo là dữ liệu giả ("ví mẫu"), không phải dữ liệu thật của MoMo hay khách hàng MoMo. Kết quả phân tích có thể sai và cần người kiểm tra.

### Vấn đề

Nửa đầu năm 2026, hệ thống giám sát của VNCERT ghi nhận khoảng 2 triệu cảnh báo tấn công mạng, gần 50% có yếu tố AI ([VnExpress, 21/8/2026](https://vnexpress.net/gan-mot-nua-cuoc-tan-cong-mang-tai-viet-nam-co-yeu-to-ai-5111745.html), dẫn Cục A05, Bộ Công an). Năm 2025 Việt Nam ghi nhận khoảng 552.000 cuộc tấn công mạng; số vụ giảm 19,38% so với 2024 nhưng tỷ lệ cơ quan, doanh nghiệp chịu tổn hại tăng từ 46,15% lên 52,30% ([Nhân Dân, 13/01/2026](https://nhandan.vn/viet-nam-phai-doi-mat-voi-khoang-552000-cuoc-tan-cong-mang-trong-nam-2025-post936719.html)). Thiệt hại do lừa đảo trực tuyến giai đoạn 2020–2025 gần 40.000 tỷ đồng ([Báo Chính phủ, 29/12/2025](https://baochinhphu.vn/toi-pham-mang-gay-thiet-hai-gan-40000-ty-dong-giai-doan-2020-2025-102251229175200352.htm)), riêng năm 2025 ước hơn 8.000 tỷ đồng ([VOV, 24/04/2026](https://vov.vn/phap-luat/thiet-hai-tu-lua-dao-truc-tuyen-len-toi-8000-ty-dong-trong-nam-2025-post1286479.vov)). Nửa đầu 2026 số vụ lừa đảo trực tuyến đã giảm (959 vụ, thiệt hại khoảng 1.500 tỷ đồng, [Báo Tin tức, 18/11/2026](https://baotintuc.vn/thu-doan-gia-danh-cong-an-cao-buoc-rua-tien-van-khien-nhieu-nguoi-mat-tai-san-lon-post1403613.html)). Đây là số liệu chung, không riêng ví điện tử.

Đội ATTT của một ví điện tử phải canh hai luồng việc cùng lúc, cả hai đều nhiều hơn sức người đọc:

- **Lỗ hổng mới công bố liên tục.** Danh mục CISA KEV (lỗ hổng đang bị khai thác ngoài thực tế) có 1.790 mục ở bản ngày 20/11/2026; năm 2026 tính đến 20/11 thêm 306 mục, nhiều hơn cả năm 2025 (245) (đếm từ `backend/data/kev_snapshot.json`). Muốn biết lỗ hổng nào đánh trúng mình phải đối chiếu từng sản phẩm, phiên bản với thư viện của từng dịch vụ.
- **Tấn công nằm lẫn trong hành vi bình thường.** Người quên mật khẩu trông giống kẻ dò mật khẩu, người đổi điện thoại giống kẻ chiếm tài khoản, người thu quỹ chung giống tài khoản nhận tiền lừa đảo. Trên bộ đánh giá của nhóm, chỉ dùng rule thì cứ 2 cảnh báo có khoảng 1 cảnh báo nhầm.
- **Chậm là mất tiền.** Từ lúc kẻ gian vào được tài khoản đến lúc tiền đi chỉ tính bằng phút.

### Mục tiêu

1. **Phát hiện** lỗ hổng đang có trong hệ thống và các kiểu tấn công thường gặp với ví điện tử trong vài giây, ưu tiên không bỏ sót (recall ≥ 0,95) mà vẫn giữ báo nhầm ở mức chấp nhận được (precision ≥ 0,80).
2. **Phản ứng:** mỗi sự cố đến tay người duyệt đã có bằng chứng, điểm rủi ro kèm cách tính và đề xuất xử lý.
3. **Ngăn chặn:** sau mỗi sự cố, bật được biện pháp để cùng kiểu tấn công lần sau bị chặn từ đầu.
4. **Truy vết:** biết một IP hay tài khoản đã làm gì, liên hệ với ai, nằm trong những sự cố nào.

### Cách làm

- **Nhiều tác tử chuyên trách.** Đọc bản tin lỗ hổng, so phiên bản, soi log và kiểm độ phủ rule là bốn việc cần dữ liệu và cách kiểm khác nhau. Tách ra thì mỗi tác tử đo và sửa được riêng; tác tử điều phối gom kết quả thành sự cố.
- **Code làm phần cần chính xác, LLM làm phần cần đọc hiểu.** So khớp phiên bản, kiểm chữ ký thanh toán, ngưỡng thống kê và điểm rủi ro do code tất định xử lý. LLM chỉ quyết các ca vùng xám.
- **Báo thừa còn hơn bỏ sót.** Tác tử không tự loại tín hiệu nào; ca nó cho là bình thường vẫn được giữ ở "cần xác minh". Chỉ playbook tất định được loại các ca rõ ràng bình thường.
- **Người kiểm không phải người tìm.** Mỗi kết luận vùng xám được tác tử thứ hai cố bác bỏ. Hai bên không thống nhất thì hệ thống ghi "cần xác minh" kèm câu hỏi cụ thể.
- **Con người quyết định.** Tác tử chỉ đề xuất trong danh sách hành động cho phép; không hành động nào chạy khi chưa có người duyệt; mọi quyết định được ghi lại.
- **Bám khung có sẵn:** MITRE ATT&CK, OWASP API Security Top 10 2023, Sigma, Mitigations của ATT&CK, và hạn mức ví theo trang hỏi đáp công khai của MoMo.

---

## Mục lục

1. [Hệ thống làm gì](#1-hệ-thống-làm-gì)
2. [Kiến trúc](#2-kiến-trúc)
3. [Cài đặt và chạy](#3-cài-đặt-và-chạy)
4. [Hướng dẫn sử dụng](#4-hướng-dẫn-sử-dụng)
5. [Kết quả đo](#5-kết-quả-đo)
6. [Kiểm thử](#6-kiểm-thử)
7. [API công khai](#7-api-công-khai)
8. [Cấu hình](#8-cấu-hình)
9. [Quy trình vận hành](#9-quy-trình-vận-hành)
10. [Cấu trúc dự án](#10-cấu-trúc-dự-án)
11. [Nguyên tắc an toàn](#11-nguyên-tắc-an-toàn)
12. [Giới hạn đã biết](#12-giới-hạn-đã-biết)
13. [Dữ liệu, nguồn mở, công cụ AI](#13-dữ-liệu-nguồn-mở-công-cụ-ai)

---

## 1. Hệ thống làm gì

### Bốn tác tử chuyên trách và một tác tử điều phối

| Tác tử | Việc | Phần code xử lý | Phần LLM xử lý |
|---|---|---|---|
| **Threat Intel** | Đọc lỗ hổng mới từ CISA KEV và OSV.dev mỗi giờ | Đồng bộ, lưu snapshot dự phòng | Trích sản phẩm và khoảng phiên bản từ advisory văn bản tự do; phiên bản không có trong văn bản gốc bị loại |
| **Exposure** | Tìm lỗ hổng đang có trong hệ thống | Khớp phiên bản (ECOSYSTEM/SemVer) với SBOM; ưu tiên = CVSS × 6 + 20 (KEV) + 10 (ra Internet) + 10 (luồng thanh toán); hạn vá theo mức | Viết hướng xử lý |
| **Log Anomaly** | Soi log tìm tấn công | 15 rule: 10 rule web theo cửa sổ thời gian, 4 rule AD và endpoint, 1 rule khớp IOC; playbook tất định cho ca rõ ràng | Tác tử phân tích phân loại ca vùng xám; tác tử phản biện cố bác bỏ kết luận đó |
| **Rule Coverage** | Tìm chỗ chưa có luật phát hiện | Đối chiếu kho rule Sigma với kỹ thuật và CVE đang gặp; chạy thử rule trên log 24 giờ; đề xuất chỉnh ngưỡng khi báo nhầm nhiều | Soạn rule Sigma nháp |
| **Điều phối** (LangGraph) | Gom thành sự cố | Nối cảnh báo cùng IP, tài khoản, merchant trong 10 phút; điểm rủi ro 0–100 có sàn theo rule; giới hạn hành động theo loại tấn công | Tóm tắt sự cố; output kiểm bằng schema Pydantic |

LLM không trả lời hoặc trả sai schema thì hệ thống vẫn chạy bằng playbook và rule.

### Mười kiểu tấn công phát hiện được

| Rule | Tấn công | MITRE ATT&CK | Cách lách đã chặn |
|---|---|---|---|
| R-BRUTE | Dò mật khẩu, password spraying, credential stuffing | T1110 | Botnet xoay IP nhắm một tài khoản; dò chậm theo đợt; rải mật khẩu rất chậm (≥ 10 tài khoản trong 6 giờ từ một IP gần như không đăng nhập được); dò chia qua nhiều IP chỉ toàn thất bại |
| R-IPN | Giả mạo thông báo thanh toán (IPN) tới merchant | T1657 | Mỗi IP chỉ gửi 1 IPN giả |
| R-ENUM | Dò mã giao dịch của người khác (OWASP API1:2023 BOLA) | T1213 | API trả 200; dò chậm trong 1 giờ hoặc 3 giờ |
| R-ATO | Chiếm tài khoản rồi chuyển tiền | T1078 (+ T1657) | Rút về người thụ hưởng đã lưu sẵn; máy giả lập, máy đã root hoặc app bị can thiệp |
| R-EXPLOIT | Payload khai thác: Log4Shell, Spring4Shell, path traversal, SQLi, XSS, command injection, SSRF | T1190 | Mã hóa URL kép; Log4Shell viết lồng; payload trong header, tên đăng nhập hoặc body JSON |
| R-MULE | Tài khoản nhận tiền lừa đảo: ≥ 2 người khác nhau chuyển vào cùng một tài khoản trong 24 giờ | T1657 | Mỗi nạn nhân chuyển số nhỏ dưới ngưỡng thời gian chờ |
| R-HIJACK | Phiên bị đánh cắp: cùng phiên dùng từ IP hoặc thiết bị khác trong 12 giờ | T1550.004 | Dùng token hợp lệ, không cần mật khẩu hay OTP |
| R-OTP | Dò mã OTP (≥ 2 lần sai) hoặc dội yêu cầu OTP (≥ 3 lần gửi) trong 10 phút; 1 lần sai từ máy giả lập hoặc công cụ script | T1621 | Xen kẽ dội và dò; đổi IP giữa chừng |
| R-RATE | Lạm dụng tần suất: ≥ 100 request từ một IP trong 60 giây, không tính IPN | T1499.003 | Đổi tham số để né cache |
| R-ADMIN | Trang quản trị: tài khoản thường bị từ chối dù 1 lần, hoặc quản trị viên gọi ≥ 30 lần trong 10 phút | T1078 | Dùng phiên hợp lệ của nhân viên |

Ngưỡng chi tiết ở [`docs/architecture.md`](docs/architecture.md).

### Phản ứng, phòng ngừa, truy vết (đều qua người duyệt)

| Loại | Hành động |
|---|---|
| Phản ứng | Chặn IP (403 ở lớp API) · khóa tạm tài khoản và thu hồi phiên · vô hiệu phiên · tạm chặn nhận tiền vào tài khoản lừa đảo · cảnh báo khách trong app · báo merchant |
| Phòng ngừa | **Vá ảo** theo CVE (MITRE M1050) · **siết đăng nhập theo IP**: sai quá 10 lần / 5 phút thì khóa 15 phút (M1036) · **thời gian chờ với người thụ hưởng mới**: chặn chuyển trên 2 triệu đ trong 30 phút đầu (M1018) |
| Truy vết | Tra IP, tài khoản ví, số tài khoản nhận hoặc merchant trên toàn bộ log còn giữ; lần theo đối tượng liên hệ; xuất IOC |
| Hỏi log bằng tiếng Việt | Mô hình chỉ dịch câu hỏi thành bộ lọc có cấu trúc (không viết truy vấn); bộ lọc hiện lại để sửa, chạy chỉ đọc trong workspace; mô tả bộ lọc do code viết từ chính bộ lọc sẽ chạy |
| Báo cáo | Báo cáo từng sự cố (in được hoặc tải Markdown) và báo cáo tổng hợp 24 giờ / 7 ngày / 30 ngày |
| Quyết định khác | Duyệt rule mới · chỉnh ngưỡng rule (tối đa gấp đôi mặc định) · tạm chấp nhận rủi ro lỗ hổng (bắt buộc lý do, tối đa 90 ngày, KEV 30 ngày) |

Mọi quyết định vào audit log chỉ ghi thêm, không sửa xóa.

### Điều tra, đồ thị và quan sát tác tử

| Tính năng | Làm gì | Ở đâu |
|---|---|---|
| Điều tra thêm | Nút trong chi tiết sự cố. Supervisor chọn công cụ chỉ đọc (tra log, lịch sử đối tượng, trạng thái tài khoản và phòng ngừa, lỗ hổng, kho tri thức, đồ thị), đưa ít nhất hai giả thuyết kèm bằng chứng ủng hộ và bác bỏ. Tối đa 3 vòng, 8 lần gọi công cụ, 60 giây; chạy nền, giao diện hiện tiến độ. Mã bằng chứng không có thật bị loại; số đếm không khớp số tổng hợp do code tính bị gắn cờ; thiếu bằng chứng thì ghi thông tin còn thiếu, không kết luận | `agents/investigator.py` |
| Độ tin cậy | 0,25 số lượng + 0,30 chất lượng + 0,25 nhất quán giữa các tác tử + 0,20 độ phủ bước kiểm tra, do code tính. Dưới 0,6 thì chuyển chuyên viên xác minh | `agents/confidence.py` |
| Kho tri thức | 45 mục nhóm tóm tắt từ MITRE ATT&CK, OWASP API Top 10 2023, NIST SP 800-61, CISA KEV, NVD và playbook; tìm bằng BM25 chạy cục bộ. Khuyến nghị phải dẫn mục tri thức kèm URL | `knowledge/` |
| Trợ lý điều tra | Hỏi bằng tiếng Việt ở màn Truy vết; trả lời có bằng chứng đã kiểm và nguồn; không duyệt, không thực thi; ghi nhật ký | `agents/investigator.py` |
| Đồ thị bằng chứng | IP, thiết bị, phiên, tài khoản, tài khoản nhận, giao dịch, CVE, sự cố và quan hệ giữa chúng; tìm chuỗi nối hai sự cố qua đối tượng trung gian. Giới hạn 7 ngày, 150 nút | `evidence_graph.py` |
| So sánh phương án ứng phó | 0,4 ngăn chặn + 0,3 ít ảnh hưởng khách + 0,1 chi phí + 0,2 dễ hoàn tác; ảnh hưởng khách ước lượng từ log 24 giờ. Chỉ tham khảo, trưởng nhóm quyết | `response_options.py` |
| Hoạt động tác tử | Số lần gọi, lỗi, thời gian P50/P95, token theo tác tử; tự làm mới 5 giây | `telemetry.py` |
| Phản hồi của chuyên viên | So kết luận của tác tử với quyết định của người theo từng luật; chỉ gợi ý, đổi ngưỡng vẫn cần trưởng nhóm duyệt | `feedback.py` |
| Dự phòng khi không có mô hình | Rule nháp từ mẫu theo kỹ thuật; file log lạ ánh xạ trường theo quy tắc; advisory trích bằng biểu thức chính quy. Ghi rõ "chưa qua mô hình", không đoán trường thiếu | `rule_author.py`, `parsers/logs.py`, `threat_intel.py` |

Supervisor điều tra không nằm trong luồng phát hiện tự động; nó chỉ chạy khi người bấm (kết quả đo ở mục 5).

### Tiêu chí LLM dùng để đánh giá

Mỗi tín hiệu đi qua 4 lớp:

1. **Rule thống kê** lọc tín hiệu với ngưỡng cố ý đặt thấp.
2. **Playbook tất định** (`log_anomaly.playbook_decision`) quyết luôn các ca rõ ràng. LLM không gỡ được ca rõ là tấn công, không nâng được ca rõ là bình thường.
3. **Tác tử phân tích** (`log_anomaly.SYSTEM`) xử lý vùng xám, trả đúng schema: có phải tấn công, loại, mã ATT&CK, mức độ, độ tin cậy, giải thích kèm bằng chứng.
4. **Tác tử phản biện** (`log_anomaly.REVIEW_SYSTEM`) cố bác bỏ kết luận ở bước 3 bằng chính dữ liệu đó, chỉ được bác khi nêu dữ kiện mâu thuẫn cụ thể.

| Kết luận | Khi nào | Hệ thống làm gì |
|---|---|---|
| **Xác nhận** | Phân tích nói tấn công, phản biện không bác được | Tạo sự cố có mức độ, điểm rủi ro, đề xuất hành động |
| **Loại** | Chỉ khi playbook tất định quyết là bình thường. Tác tử không tự loại: ca hai tác tử cùng cho là bình thường cũng thành "cần xác minh" | Ghi là bình thường, không cảnh báo |
| **Cần xác minh** | Hai bên không thống nhất, chưa bên nào đủ chắc, hoặc tác tử cho là bình thường | Giữ cảnh báo, không chấm mức độ, không đề xuất hành động, không bật popup; điểm cố định 30 kèm câu hỏi cho người trực |

Ý tưởng "người kiểm không phải người tìm" và ba trạng thái kết luận tham khảo từ `github.com/cloudflare/security-audit-skill` (MIT); phần hiện thực là của nhóm.

| Rule | Playbook: chắc là tấn công | Playbook: chắc là bình thường | Vùng xám |
|---|---|---|---|
| R-BRUTE | Nhắm ≥ 3 tài khoản, ≥ 10 lần sai, dò phân tán, dò chậm, rải mật khẩu chậm, dò chia qua nhiều IP | 1 tài khoản, thiết bị quen, sai ≤ 8 lần rồi đăng nhập được | Còn lại |
| R-IPN | IPN sai chữ ký hoặc lệch số tiền | Mọi IPN lặp đều đúng chữ ký và số tiền | Còn lại |
| R-ENUM | ≥ 25 mã khác nhau; hoặc ≥ 10 mã với ≥ 50% bị từ chối | | Còn lại |
| R-ATO | Máy giả lập; hoặc chuyển ≥ 50% số dư sau khi đăng nhập thiết bị mới | Điện thoại thật, mạng quen, chuyển < 20% số dư | Còn lại. OTP hợp lệ không chứng minh an toàn |
| R-EXPLOIT | Luôn là tấn công khi có chữ ký payload | | |
| R-MULE | ≥ 3 người vừa thêm cùng một người nhận rồi chuyển tiền | | Người nhận quen từ lâu (quỹ chung, chủ nhà) |
| R-HIJACK | Cùng phiên mà đổi thiết bị, hoặc thao tác tiền từ IP mới | | Cùng thiết bị, chỉ đổi mạng |
| R-OTP | ≥ 5 lần sai, ≥ 8 lần gửi, hoặc ≥ 3 lần sai từ nhiều IP hay thiết bị đáng ngờ | | 3–4 lần sai từ thiết bị quen |
| R-RATE | ≥ 300 request/phút, hoặc ≥ 100 request với ≥ 50% bị từ chối | | Nhiều tài khoản, phần lớn thành công |
| R-ADMIN | Tài khoản không có quyền bị từ chối ≥ 3 lần | | Quản trị viên truy cập dồn dập hoặc ngoài giờ |

Ràng buộc cứng lên output của LLM:

- Trạng thái "xác nhận" hay "loại" do code đặt từ kết quả hai tác tử, LLM không tự ghi được.
- Mức độ không thấp hơn mức sàn của rule; tác tử điều phối chỉ chỉnh điểm rủi ro trong khoảng −5 đến +10.
- Chỉ đề xuất hành động trong danh sách cho phép của từng loại tấn công; đối tượng phải có thật trong dữ liệu sự cố.
- Không nói quá: "dò khai thác" không được viết thành "đã khai thác"; chuỗi tấn công do code dựng.
- Sai schema thì thử lại một lần; vẫn sai thì dùng kết quả playbook và rule, đánh dấu để hỏi lại sau.

### Điểm rủi ro

Công thức cố định trong `orchestrator.py`, mỗi sự cố hiện bảng cách tính:

| Thành phần | Điểm |
|---|---|
| Mức độ cao nhất (không thấp hơn sàn của rule) | thấp 25 · trung bình 45 · cao 65 · nghiêm trọng 80 |
| Nhiều phát hiện cùng đối tượng | +5 mỗi phát hiện thêm, tối đa +10 |
| Đánh vào luồng tiền (IPN, chiếm tài khoản, dò giao dịch) | +5 |
| Tài sản liên quan còn lỗ hổng chưa vá | +3 |
| Đang bị dò khai thác đúng CVE tài sản còn dính | +15 |
| Tác tử điều phối điều chỉnh | −5 đến +10 |

Tổng chặn ở 100. Sự cố mà mọi phát hiện đều "cần xác minh" có điểm cố định 30 và không có đề xuất hành động.

---

## 2. Kiến trúc

![Kiến trúc](docs/architecture/kien-truc-secops-agents.png)

Nguồn ảnh: `docs/architecture/kien-truc.html`, vẽ lại bằng `python docs/architecture/kien-truc-render.py docs/architecture/kien-truc.html docs/architecture/kien-truc-secops-agents.png`.

```
Dữ liệu vào                Tác tử                      Điều phối             Người             Thực thi trên ví
CISA KEV · OSV  ──►  Threat Intel ─┐
SBOM tải lên    ──►  Exposure ─────┤
Log ví (middleware)► Log Anomaly ──┼──► load→detect→triage   ──►  Người đủ     ──►  Chặn IP / khóa tài khoản
Log tải lên/API ──►  Rule Coverage ┘    →persist→correlate        thẩm quyền duyệt  Vá ảo / siết đăng nhập
                                        (LangGraph)                (audit log)       Cảnh báo khách, merchant
```

- Backend: FastAPI, SQLAlchemy 2, Pydantic v2, LangGraph, APScheduler. Phát hiện chạy mỗi 2 giây, đẩy sự kiện tới dashboard qua SSE.
- Ví mẫu (`backend/app/target/`): đăng nhập, OTP, chuyển tiền có hạn mức theo MoMo FAQ (100 triệu đ/ngày), thanh toán và IPN ký HMAC-SHA256 theo định dạng của `github.com/momo-wallet/payment`. Traffic nền tự sinh mỗi 10 giây.
- LLM: NVIDIA NIM (chuẩn OpenAI), mặc định `nvidia/nemotron-3.5-lightning-30b-a3b`.

Tài liệu sâu hơn: [`docs/architecture.md`](docs/architecture.md) (công thức, ngưỡng, ADR) · [`ba/business-rules.md`](ba/business-rules.md) · [`docs/security-review.md`](docs/security-review.md).

### AI harness

Luồng phát hiện tự động là **quy trình cố định**: đường đi do code quyết, LLM chỉ làm đúng phần được giao ở từng bước, không tự chọn tool hay tự hành động. Cách này dễ kiểm, dễ đo, và LLM không thể làm gì ngoài phần được giao. Vòng lặp tự chọn công cụ chỉ có ở supervisor điều tra và trợ lý, chạy khi người bấm, có ngân sách cố định và chỉ dùng công cụ chỉ đọc.

| Lớp | Việc | Ở đâu |
|---|---|---|
| Điều phối | LangGraph StateGraph: load → detect → triage → persist → correlate | `agents/pipeline.py` |
| Gọi LLM | Giới hạn request/phút; xoay key khi bị 429, bỏ key lỗi 401/403; làn ưu tiên thấp cho việc nền; cache; timeout và trần thời gian mỗi lần gọi; thử lại có giãn cách với lỗi 5xx và lỗi mạng; ngắt mạch sau 4 lỗi liên tiếp, nghỉ 60 giây | `llm/client.py` |
| Chờ mô hình | Luồng phát hiện chờ tối đa 20 giây (`DETECT_LLM_DEADLINE`), quá mốc thì lưu kết quả playbook/rule và job nền hỏi lại sau | `agents/pipeline.py` |
| Kiểm output | Mọi output khớp schema Pydantic; sai thì thử lại 1 lần, vẫn sai thì bỏ | `schemas.py` |
| Phản biện | Tác tử thứ hai cố bác bỏ kết luận vùng xám; ba trạng thái xác nhận / cần xác minh / loại | `log_anomaly.review`, `log_anomaly.combine` |
| Lan can | Playbook thắng LLM ở ca rõ ràng; mức sàn và giới hạn chỉnh điểm; danh sách hành động cho phép; chống nói quá; chống bịa phiên bản | `log_anomaly.py`, `orchestrator.py`, `wording.py` |
| Con người | `actions.execute` chỉ chạy khi người đủ thẩm quyền duyệt (`tier_policy.py`); audit log chỉ ghi thêm | `api/dashboard.py`, `actions.py` |
| Ghi vết | Mỗi lần gọi mô hình hoặc công cụ ghi tác tử, kết quả, thời gian, token; `GET /api/ops/status` báo trạng thái ngắt mạch, key, hàng đợi | `telemetry.py`, `api/ops.py` |
| Đo | So nhiều cấu hình trên cùng bộ log, có khoảng tin cậy; ghi từng kết luận ra file để soát | `eval/` |
| Test | LLM giả trả kết quả cố định để test không phụ thuộc mạng | `llm/fake.py`, `backend/tests/` |

---

## 3. Cài đặt và chạy

### Cần có

- Python 3.10 trở lên, Node.js 18 trở lên (để build dashboard lần đầu).
- API key NVIDIA (build.nvidia.com) nếu muốn dùng LLM thật. Không có key thì hệ thống dùng LLM giả: luồng vẫn chạy nhưng phần phân tích là câu mẫu.

### Cách 1: một click trên Windows

1. Sao chép `.env.example` thành `.env`, điền `NVIDIA_API_KEY`, `SECRET_KEY`, `DEMO_PASSWORD`, `OPS_PASSWORD`.
2. Bấm đúp `CHAY-DEMO.bat`. Lần đầu script tạo môi trường và build dashboard (vài phút), sau đó mở http://127.0.0.1:8000.
3. Bấm đúp `TAN-CONG-DEMO.bat` để mở bảng điều khiển tấn công ở http://127.0.0.1:8800.

### Cách 2: Docker (có PostgreSQL)

```bash
cp .env.example .env        # điền các biến như trên
docker compose up --build   # http://localhost:8000 ; tài liệu API: http://localhost:8000/docs
```

### Cách 3: chạy tay (SQLite)

```bash
make install   # tạo backend/.venv, cài thư viện backend và dashboard
make web       # build dashboard tĩnh vào web/out
make dev       # http://127.0.0.1:8000
```

Triển khai online (Render + Vercel): [`docs/runbook.md`](docs/runbook.md).

### Tài khoản

| Tài khoản | Mật khẩu (trong `.env`) | Vai trò |
|---|---|---|
| `giamkhao`, `giamkhao2`, `giamkhao3` | `DEMO_PASSWORD` | Quản lý, trưởng nhóm ATTT (vai `lead`); mỗi tài khoản một workspace riêng |
| `lead_sec_ops` | `LEAD_PASSWORD` (trống thì dùng `OPS_PASSWORD`) | Quản lý, trưởng nhóm ATTT (vai `lead`), chung workspace với `giamkhao` |
| `soc_investigator` | `INVESTIGATOR_PASSWORD` (trống thì dùng `OPS_PASSWORD`) | Đội điều tra (vai `investigator`), chung workspace với `giamkhao` |
| `devops` | `OPS_PASSWORD` | Đội giám sát (vai `analyst`), chung workspace với `giamkhao` |

### Các màn hình

| Nhóm | Màn hình |
|---|---|
| Giám sát | Tổng quan · Sự cố · Chờ duyệt · Truy vết · Khách hàng & merchant · Hoạt động tác tử · Nhật ký |
| Lỗ hổng và luật phát hiện | Lỗ hổng · Tài sản · Luật phát hiện |
| Dữ liệu và API | Dữ liệu của bạn · API |
| Quản trị | Hồ sơ cá nhân · Người dùng và phân quyền · Cài đặt |

### Xác minh rồi duyệt theo thẩm quyền

Ba đội, mỗi đội duyệt việc trong thẩm quyền của mình; việc vượt quyền thì chuyển lên (`backend/app/tier_policy.py`).

| Đội (vai) | Được duyệt |
|---|---|
| Đội giám sát (`analyst`) | Việc nhẹ, hoàn tác được, khi sự cố có điểm rủi ro dưới ngưỡng thông báo (mặc định 60): gửi cảnh báo khách, báo merchant, chặn IP, hủy phiên. Loại báo nhầm kèm lý do |
| Đội điều tra (`investigator`) | Việc ảnh hưởng tới khách hàng: khóa tạm tài khoản, tạm chặn nhận tiền, bật vá ảo, siết đăng nhập, thời gian chờ với người nhận mới; và các việc nhẹ khi sự cố từ ngưỡng trở lên |
| Quản lý (`lead`) | Việc tác động hạ tầng: vô hiệu hoặc đặt lại mật khẩu tài khoản AD, cô lập máy, đổi khóa krbtgt; và mọi việc của hai đội dưới |

1. **Đội giám sát xác minh:** xem bằng chứng, loại báo nhầm kèm lý do, tự duyệt việc trong thẩm quyền, chuyển phần còn lại lên Đội điều tra.
2. **Đội điều tra:** duyệt việc trong thẩm quyền, chuyển việc hạ tầng lên Quản lý.
3. **Quản lý:** màn Chờ duyệt và thông báo chỉ gồm đề xuất đã được chuyển lên.

Đề xuất đã chuyển lên thì đội dưới không duyệt hay từ chối được nữa (403). Đội chỉ có một người thì tài khoản quản lý vẫn duyệt thẳng được mọi việc; nhật ký ghi rõ ai xác minh, ai duyệt. Duyệt, từ chối hay loại cùng lúc trên một đề xuất thì chỉ một lệnh thắng, lệnh kia nhận 409.

### Phân quyền

Máy chủ kiểm quyền ở từng thao tác (403 nếu không đủ quyền); giao diện ẩn nút vai đó không dùng được.

| Quyền | Quản lý (`lead`) | Đội điều tra (`investigator`) | Đội giám sát (`analyst`) |
|---|---|---|---|
| Xem, truy vết, hỏi log, điều tra thêm, xuất báo cáo, tải dữ liệu lên | có | có | có |
| Xác minh đề xuất: chuyển lên hoặc loại báo nhầm | có | có | có |
| Duyệt việc nhẹ ở sự cố rủi ro dưới ngưỡng | có | có | có |
| Duyệt việc ảnh hưởng khách hàng; việc nhẹ ở sự cố rủi ro cao | có | có | không |
| Quản lý IOC; chấp nhận gợi ý chỉnh điểm ưu tiên lỗ hổng; quét lại, ghi nhận không vá được | có | có | không |
| Duyệt việc tác động hạ tầng (AD, cô lập máy, krbtgt) | có | không | không |
| Duyệt luật mới, chỉnh ngưỡng, tắt phòng ngừa; quyết định lỗ hổng không vá được hoặc quá hạn | có | không | không |
| Tạo, thu hồi API key; đặt lại demo; quản lý người dùng, phân quyền, cài đặt | có | không | không |

Quản lý thêm người dùng bằng email công ty, không đặt mật khẩu; hệ thống sinh mật khẩu tạm hiện một lần (bản demo chưa gửi email mời). Luôn phải còn ít nhất một tài khoản quản lý. Đăng nhập sai nhiều lần thì tài khoản bị khóa tạm. Mọi thay đổi người dùng và cài đặt vào nhật ký kiểm toán.

---

## 4. Hướng dẫn sử dụng

Luồng demo khoảng 3 phút:

1. **Đăng nhập.** Màn Tổng quan có số lỗ hổng đánh trúng tài sản, sự cố đang mở, đề xuất chờ duyệt và biểu đồ hoạt động an ninh theo 1 giờ / 24 giờ / 30 ngày / 12 tháng / 3 năm.
2. **Tấn công từ bên ngoài** bằng `TAN-CONG-DEMO.bat`. Đây là chương trình riêng, gửi request HTTP thật vào ví mẫu; nó không đọc database hay gọi API nội bộ. SecOps chỉ thấy các request này qua log của ví.

   | Chiến dịch | Diễn biến |
   |---|---|
   | Dò mật khẩu hàng loạt | Một IP thử mật khẩu phổ biến vào 15 tài khoản |
   | Giả mạo IPN | Gửi IPN báo đã thanh toán khi không có khóa bí mật, có lần sửa số tiền |
   | Dò mã giao dịch qua API | Một tài khoản lần lượt xem 30 mã giao dịch của người khác |
   | Dò khai thác lỗ hổng web | Gửi payload Log4Shell, Spring4Shell, path traversal, SQLi |
   | Chiếm tài khoản từ máy giả lập | Đăng nhập từ máy giả lập, thêm người thụ hưởng, lừa lấy OTP rồi chuyển gần hết số dư |
   | Tài khoản nhận tiền lừa đảo | Giả danh giao hàng, dụ nhiều người chuyển tiền vào một tài khoản |
   | Đánh cắp phiên đăng nhập | Token bị mã độc lấy mất, dùng lại từ máy khác để chuyển tiền |
   | Chiếm tài khoản từ máy đã root | Điện thoại đã root có gắn Frida, chuyển gần hết số dư |
   | Dò và dội mã OTP | Liên tục yêu cầu gửi OTP rồi thử đoán mã |
   | Cào dữ liệu qua API | Gọi API 150 lần trong chưa đầy một phút |
   | Dò quyền trang quản trị | Tài khoản thường liên tục gọi trang quản trị |

3. **Nhận cảnh báo** sau khoảng 2–23 giây (trung vị 11 giây). Chỉ sự cố có rủi ro từ 60 mới có popup; sự cố thấp hơn và sự cố "cần xác minh" vẫn nằm trong tab Sự cố.
4. **Mở sự cố:** điểm rủi ro kèm bảng cách tính, tóm tắt, chuỗi tấn công, mã ATT&CK, dòng thời gian, log bằng chứng, nút Điều tra thêm, bảng so sánh phương án và đồ thị bằng chứng.
5. **Xác minh và duyệt** trong sự cố hoặc ở tab Chờ duyệt. Khi được duyệt, hành động chạy thật trên ví mẫu (IP bị chặn nhận 403) và được ghi vào Nhật ký.
6. **Bật phòng ngừa** (vá ảo, siết đăng nhập). Chạy lại cùng kịch bản thì tấn công bị chặn từ đầu.
7. **Đưa dữ liệu của bạn vào:** file phụ thuộc (`package.json`, `requirements.txt`, `pom.xml`, `go.mod`) hoặc file log (JSONL, Nginx/Apache, CSV, định dạng lạ). File mẫu trong `samples/`.
8. **Truy vết** một IP hay tài khoản, hỏi log hoặc hỏi trợ lý bằng tiếng Việt.
9. **Đặt lại demo** bằng nút "Đặt lại ví mẫu" trên bảng điều khiển tấn công.

### Nguồn của các kịch bản

Kịch bản do nhóm tự xây dựng, không lấy từ sự cố thật. Loại tấn công bám chuẩn công khai; số lần thử, nhịp độ, số tiền do nhóm đặt. IP kẻ tấn công lấy từ các dải dành cho tài liệu theo [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737).

| Kịch bản | MITRE ATT&CK | OWASP API Top 10 (2023) | Ghi chú |
|---|---|---|---|
| Dò mật khẩu hàng loạt | [T1110](https://attack.mitre.org/techniques/T1110/) | [API2](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/) | |
| Giả mạo IPN | [T1657](https://attack.mitre.org/techniques/T1657/) | [API6](https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/) | Chữ ký theo [mã mẫu thanh toán của MoMo](https://github.com/momo-wallet/payment) |
| Dò mã giao dịch qua API | [T1213](https://attack.mitre.org/techniques/T1213/) | [API1](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) | ATT&CK không có kỹ thuật riêng, T1213 là mã gần nhất |
| Dò khai thác lỗ hổng web | [T1190](https://attack.mitre.org/techniques/T1190/) | | CVE-2021-44228, CVE-2022-22965, đều có trong CISA KEV |
| Chiếm tài khoản (máy giả lập, máy đã root) | [T1078](https://attack.mitre.org/techniques/T1078/) | API2 | |
| Tài khoản nhận tiền lừa đảo | T1657 | API6 | |
| Đánh cắp phiên đăng nhập | [T1550.004](https://attack.mitre.org/techniques/T1550/004/) | | |
| Dò và dội mã OTP | [T1621](https://attack.mitre.org/techniques/T1621/) | API2 | |
| Cào dữ liệu qua API | [T1499.003](https://attack.mitre.org/techniques/T1499/003/) | [API4](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/) | |
| Dò quyền trang quản trị | T1078 | | |

Bảng điều khiển tấn công chỉ nhắm được vào ví mẫu dạng `http://host/momo/<workspace>` trên `127.0.0.1`, `localhost` hoặc host khai trong `ATTACK_ALLOWED_HOSTS`.

### Quay video và dựng hồ sơ

`QUAY-DEMO.bat` (cần bật `CHAY-DEMO.bat` và `TAN-CONG-DEMO.bat`) tự thao tác luồng demo và xuất MP4 có phụ đề vào `demo/output/`. `python submission/build.py` dựng hồ sơ nộp vào `submission/dist/` (slide, hướng dẫn 1 trang, video, mã nguồn .zip); bản zip không chứa `.env` và tự kiểm không có key lọt vào.

---

## 5. Kết quả đo

Mọi số dưới đây đo với mô hình thật (`nvidia/nemotron-3.5-lightning-30b-a3b`). Số chạy với LLM giả chỉ để kiểm luồng code, không đưa vào đây hay vào slide.

Bốn bộ log, đặt tên theo vai trò trong việc đánh giá:

| Bộ | Vai trò | Có dùng để chỉnh không |
|---|---|---|
| **Bộ phát triển** (`eval/dataset.jsonl`) | Bộ làm việc hằng ngày khi viết rule, playbook, prompt | Có |
| **Bộ kiểm định** (`eval/holdout.jsonl`) | Tham số rút ngẫu nhiên, dùng khi chọn ngưỡng | Có, khi hạ ngưỡng và khi đặt chốt chặn bằng chứng mỏng |
| **Bộ kiểm tra** (`eval/blind-v2/`) | Sinh sau khi sửa rule ngày 25/11, đóng băng | Có: ngày 26/11 nhóm đã xem 5 vụ rule sót để sửa rule |
| **Bộ AD** (`eval/ad/`) | AD, endpoint: Kerberoasting, DCSync, vé giả, mã hóa tệp | Có: ngày 26/11 nhóm đã xem 4 vụ rule sót để sửa rule |

Cả bốn do bộ sinh của nhóm tạo ra; trên log thật kết quả có thể thấp hơn. **Từ 26/11/2026 không còn bộ nào là kết quả độc lập**: PO yêu cầu mỗi bộ đều bắt đủ, nhóm đã xem các vụ sót của bộ kiểm tra và bộ AD (bằng script riêng, đi vòng qua chặn của `analyze_misses.py`) rồi mở rộng rule. Muốn có số độc lập phải sinh bộ mới bằng hạt giống mới.

### Tóm tắt

Từ 25/11/2026 tác tử **không được loại hẳn tín hiệu**: ca tác tử cho là bình thường được giữ ở trạng thái "cần xác minh". Chỉ playbook tất định được loại các ca rõ ràng bình thường. Từ 26/11/2026 thêm **chốt chặn bằng chứng mỏng** (`log_anomaly.weak_evidence`): ca chỉ có một request chứa "../", hoặc chỉ có "thiết bị mới + IP mới + người nhận mới" mà không thêm người thụ hưởng, không rút gần hết số dư, thì không được tự "xác nhận"; vẫn là cảnh báo nhưng ở "cần xác minh". Số đo với mô hình thật ngày 26/11/2026:

| Bộ | Vụ tấn công | Cấu hình | Vụ bắt được | Precision | Recall | F1 | Nhóm "xác nhận" đúng |
|---|---|---|---|---|---|---|---|
| Bộ phát triển | 107 | Chỉ rule | 107/107 | 0,52 | 1,00 | 0,69 | |
| | | Rule + tác tử | 107/107 | 0,73 | 1,00 | 0,85 | 106/106 |
| Bộ kiểm định | 76 | Chỉ rule | 76/76 | 0,70 | 1,00 | 0,82 | |
| | | Rule + tác tử | 76/76 | 0,73 | 1,00 | 0,85 | 98/98 |
| Bộ kiểm tra | 71 | Chỉ rule | 71/71 | 0,66 | 1,00 | 0,79 | |
| | | Rule + tác tử | 71/71 | 0,72 | 1,00 | 0,84 | 90/92 |
| Bộ AD | 56 | Chỉ rule | 56/56 | 0,63 | 1,00 | 0,77 | |
| | | Rule + tác tử | 56/56 | 0,63 | 1,00 | 0,77 | 48/53 |

- Mục tiêu là recall ≥ 0,95 và precision ≥ 0,80. **Recall đạt 1,00 trên cả bốn bộ; precision chưa đạt trên bộ nào** (0,63–0,73).
- Cột "nhóm xác nhận đúng" là sau chốt chặn bằng chứng mỏng. Bộ kiểm tra đo lại với mô hình thật ngày 27/11/2026 bằng code hiện tại; bộ kiểm định có 2 ca tính lại từ kết luận đã lưu (`python eval/recompute_weak_guard.py` → `eval/results/results-weak-guard.md`). Chốt chặn chỉ chuyển ca "xác nhận" sang "cần xác minh", nên precision, recall không đổi.
- **Đánh đổi của cách mới.** Trước đây tác tử được loại khi hai tác tử cùng chắc là bình thường; precision cao hơn một chút (0,75 / 0,78 / 0,72) nhưng tác tử loại nhầm vụ thật (1 vụ ở bộ kiểm định, 3 vụ ở bộ kiểm tra). Nay không vụ nào rule đã bắt bị loại, nhưng precision bằng đúng cấu hình rule + playbook: tác tử không còn lọc thêm cảnh báo nhầm, mà chia cảnh báo thành nhóm "xác nhận" (có đề xuất xử lý, có popup) và nhóm "cần xác minh" (không có), kèm giải thích và câu hỏi cho chuyên viên.
- Số của cách mới được tính lại từ kết luận mô hình đã lưu của các lượt đo thật, không gọi lại mô hình: `python eval/recompute_no_dismiss.py` → `eval/results/results-no-dismiss.md`. Dòng "trước" trong file đó khớp số đã công bố, là phép kiểm cho cách tính lại.

### Bộ phát triển

`make eval`, đo lại ngày 26/11/2026 sau khi mở rộng rule (kết quả không đổi so với 24/11): 49.122 dòng, 107 vụ tấn công thuộc 10 loại, 144 ca khó hợp lệ (quên mật khẩu, merchant gửi lại IPN, đổi điện thoại, thu quỹ chung, đổi wifi sang 4G, gõ nhầm OTP, mạng công ty dùng chung IP, quản trị viên làm việc bình thường).

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | Tín hiệu bình thường bị giữ |
|---|---|---|---|---|
| Chỉ rule | 0,52 (0,46–0,59) | 1,00 (0,97–1,00) | 0,69 | 100% |
| Rule + playbook | 0,73 (0,66–0,80) | 1,00 (0,97–1,00) | 0,85 | 40% |
| Rule + tác tử, tác tử được loại (cách cũ) | 0,75 (0,68–0,82) | 1,00 (0,97–1,00) | 0,86 | 36% |
| **Rule + tác tử, tác tử không được loại (đang dùng)** | **0,73** | **1,00** | **0,85** | **40%** |

| Kết luận (đang dùng) | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có đề xuất hành động) | 106 | 0 |
| Cần xác minh | 2 | 38 |
| Loại (do playbook) | 0 | 58 |

Nhóm "xác nhận" đúng 106/106; phần báo thừa nằm ở nhóm "cần xác minh". Chi tiết: `eval/results/results-nvidia-dataset.md`.

### Bộ kiểm định

`eval/gen_holdout.py`, sinh ngày 24/11/2026: 26.554 dòng, 76 vụ, 70 ca khó; cường độ, nhịp độ, số IP và số tiền rút ngẫu nhiên. Đo lại ngày 26/11/2026 với rule mở rộng và chốt chặn bằng chứng mỏng:

| Cấu hình | Precision (KTC 95%) | Recall (KTC 95%) | F1 | Tín hiệu bình thường bị giữ |
|---|---|---|---|---|
| Chỉ rule | 0,70 (0,62–0,77) | 1,00 (0,95–1,00) | 0,82 | 100% |
| Rule + playbook | 0,73 (0,66–0,80) | 1,00 (0,95–1,00) | 0,85 | 85% |
| **Rule + tác tử (đang dùng)** | **0,73 (0,66–0,80)** | **1,00 (0,95–1,00)** | **0,85** | **85%** |

| Kết luận (đang dùng) | Thực tế là tấn công | Thực tế là bình thường |
|---|---|---|
| Xác nhận (có đề xuất hành động) | 98 | 0 |
| Cần xác minh | 14 | 41 |
| Loại (do playbook) | 0 | 7 |

- Rule mở rộng thêm 4 tín hiệu bình thường (người đi xa đổi máy rồi chuyển cho người nhận mới), nên precision giảm từ 0,75 xuống 0,73.
- Lượt đo đầu sau khi mở rộng rule có 4 ca bình thường bị "xác nhận": 2 ca một request có "../" trong tham số redirect, 2 ca người đi xa đổi máy. Chốt chặn bằng chứng mỏng chuyển cả 4 sang "cần xác minh". Bảng trên là sau chốt chặn: lượt đo lại với mô hình thật đã gỡ 2 ca "../", 2 ca đổi máy được tính lại từ kết luận đã lưu (`eval/results/results-weak-guard.md`).
- Bộ này đã dùng khi chọn ngưỡng và khi đặt chốt chặn, nên không phải kết quả độc lập. Chi tiết: `eval/results/results-nvidia-holdout.md`.

### Bộ kiểm tra và so sánh cấu hình

`eval/blind-v2/` sinh ngày 25/11/2026 sau khi sửa rule, bằng hạt giống mới, rồi đóng băng (SHA-256 trong `eval/blind-v2/README.md`). Lượt đo ngày 25/11 là kết quả độc lập: rule sót 5 vụ (recall 0,93). **Ngày 26/11, theo yêu cầu bắt đủ của PO, nhóm đã xem 5 vụ sót và mở rộng rule** (chiếm tài khoản từ thiết bị mới và IP mới tới người nhận mới; dò chậm vào một tài khoản từ nhiều IP trong 6 giờ; tách IP rải nhiều tài khoản khỏi IP nhắm một tài khoản). Từ đây số của bộ này không còn độc lập. `python eval/run_benchmark.py eval/blind-v2/blind-v2.jsonl`, đo lại ngày 27/11/2026 với code hiện tại: 34.077 dòng, 71 vụ, 88 ca khó, 158 tín hiệu.

| Cấu hình | Vụ bắt được | Precision (KTC 95%) | Recall (KTC 95%) | F1 | Tín hiệu bình thường bị giữ | Chuyển chuyên viên |
|---|---|---|---|---|---|---|
| Chỉ rule | 71/71 | 0,66 (0,58–0,73) | 1,00 (0,95–1,00) | 0,79 | 100% | 0% |
| Rule + playbook | 71/71 | 0,72 (0,64–0,79) | 1,00 (0,95–1,00) | 0,84 | 74% | 0% |
| Một tác tử (không phản biện) | 64/71 | 0,88 (0,81–0,93) | 0,90 (0,81–0,95) | 0,89 | 24% | 1% |
| **Đa tác tử, không được loại (đang dùng)** | **71/71** | **0,72 (0,64–0,79)** | **1,00 (0,95–1,00)** | **0,84** | **74%** | **33%** |
| Đa tác tử + supervisor điều tra | 71/71 | 0,73 (0,65–0,79) | 1,00 (0,95–1,00) | 0,84 | 72% | 30% |

- Một tác tử báo nhầm ít nhất nhưng tự loại 7 vụ thật; đó là lý do dùng đa tác tử và không cho tác tử tự loại.
- Nhóm "xác nhận" đúng 90/92; 2 ca bình thường còn bị xác nhận nhầm, hành động vẫn chờ người đủ thẩm quyền duyệt.
- **Supervisor điều tra chưa giảm được việc cho chuyên viên:** trên 52 ca cần xác minh, nó kết luận 5 ca, đúng 2 (3 ca bình thường bị kết luận là tấn công); 47 ca vẫn chuyển chuyên viên. Lượt đo ngày 26/11 cho 7/48 ca, đúng 5: kết quả dao động giữa các lượt. Vì vậy supervisor chỉ dùng để gom bằng chứng khi người bấm, không tự quyết.
- Phản biện bằng mô hình lớn chưa đo vì chưa cấu hình `LLM_MODEL_LARGE`.
- Chi tiết: `eval/results/benchmark-nvidia-blind-v2.md`. Bộ v1 (`eval/blind/`, đo trước khi sửa rule) không còn được coi là bộ kiểm tra vì nhóm đã biết số vụ sót theo loại.

### Số đo khác

| Số đo | Kết quả | File |
|---|---|---|
| Từ lúc tấn công tới khi sự cố hiện trên dashboard (11 kịch bản) | 2,1–22,6 giây, trung vị 11,0 giây; 9/11 dưới 15 giây | `eval/results/latency-nvidia.md` |
| Trích advisory văn bản bằng mô hình (15 bản tin) | 13/15, đạt mục tiêu 13/15 | `eval/results/results-advisory-nvidia.md` |
| Trích advisory bằng quy tắc dự phòng | 15/15, nhưng quy tắc được viết khi nhìn thấy chính 15 bản tin này nên không phải thước đo công bằng | `eval/results/results-advisory-off.md` |

---

## 6. Kiểm thử

| Lệnh | Nội dung |
|---|---|
| `make test` | 234 test với LLM giả: đơn vị, schema, API đầu cuối từng kịch bản, duyệt và phòng ngừa, tách workspace, phân quyền, cách lách rule, chống prompt injection và XSS, chế độ suy giảm khi mô hình lỗi, chạy đồng thời, supervisor điều tra, dự phòng không cần mô hình, ba đội duyệt theo thẩm quyền, kịch bản AD và endpoint, IOC, vòng đời vá lỗ hổng |
| `make e2e` | E2E trình duyệt 11 bước: đăng nhập, lỗ hổng, tấn công từ ngoài, phát hiện, duyệt, tải file, API, đặt lại. Đặt biến `E2E_PASSWORD` |
| `python tests/e2e_admin.py` | E2E trình duyệt 13 bước: điều hướng, phân quyền, quản trị, xác minh rồi duyệt theo ba đội, hỏi log |
| `python tests/gen_test_docs.py` | Sinh lại tài liệu BA và kiểm thử từ kết quả chạy thật |
| `make eval` | Precision / recall / F1 có khoảng tin cậy trên bộ phát triển (cần `NVIDIA_API_KEY`) |
| `python eval/recompute_no_dismiss.py` | Tính lại số đo khi tác tử không được loại, từ kết luận đã lưu |
| `python eval/run_benchmark.py <bộ log>` | So các cấu hình rule, playbook, một tác tử, đa tác tử, supervisor |
| `make eval-advisory` | Trích advisory từ 15 bản tin |
| `python eval/measure_latency.py` | Đo thời gian từ tấn công tới sự cố (server phải đang chạy) |
| `python eval/analyze_misses.py <bộ log>` | Liệt kê vụ rule bỏ sót; từ chối chạy trên bộ kiểm tra |
| `python tests/load_test.py --password …` | Nhiều người dùng cùng lúc |
| `make lint` | ruff |

Lượt chạy ngày 27/11/2026: 234 test tự động, E2E 11/11 và 13/13, tổng 258 ca kiểm thử đều PASS, 46/46 tiêu chí nghiệm thu đạt. Kế hoạch, tiêu chí Given/When/Then, danh mục ca, ma trận truy vết và báo cáo ở [`tests/`](tests/README.md); yêu cầu và user story ở [`ba/`](ba/).

---

## 7. API công khai

Tạo API key trong tab **API**, rồi gọi:

```bash
# Đẩy log (tối đa 1.000 dòng mỗi lần). Trả 202 và xử lý nền; thêm ?wait=true để chờ kết quả
curl -X POST $BASE/api/v1/logs -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"logs":[{"ts":"2026-11-23T08:00:00Z","ip":"198.18.0.9","user":"a","endpoint":"/api/login","method":"POST","status":401}]}'

# Đẩy SBOM của một tài sản
curl -X POST $BASE/api/v1/sbom -H "X-API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"asset_name":"Shop API","components":[{"name":"lodash","version":"4.17.20","ecosystem":"npm"}]}'

# Lấy danh sách sự cố
curl $BASE/api/v1/incidents -H "X-API-Key: $KEY"
```

Giới hạn 60 request/phút mỗi key. Tài liệu đầy đủ ở `/docs` (OpenAPI).

---

## 8. Cấu hình

Đặt trong `.env` (mẫu ở `.env.example`). **Không commit `.env`.**

| Biến | Ý nghĩa | Mặc định |
|---|---|---|
| `SECRET_KEY` | Khóa ký token đăng nhập | bắt buộc đổi |
| `NVIDIA_API_KEY` / `NVIDIA_API_KEYS` | Một key, hoặc nhiều key cách nhau dấu phẩy | trống = LLM giả |
| `LLM_MODEL` / `LLM_MODEL_LARGE` | Mô hình thường; mô hình lớn cho bước điều phối và supervisor khi độ tin cậy thấp (trống = dùng mô hình thường) | `nvidia/nemotron-3.5-lightning-30b-a3b` / trống |
| `LLM_MODE` | `fake` để ép dùng LLM giả, `off` để tắt LLM | trống |
| `LLM_RPM` | Số request/phút tối đa tới LLM | 30 |
| `LLM_TIMEOUT` / `LLM_CONNECT_TIMEOUT` / `LLM_CALL_BUDGET` | Timeout đọc, timeout kết nối, trần thời gian một lần gọi (giây) | 30 / 5 / 45 |
| `LLM_MAX_RETRIES` / `LLM_CB_FAILURES` / `LLM_CB_COOLDOWN` | Số lần thử lại; số lỗi liên tiếp để ngắt mạch; thời gian nghỉ (giây) | 2 / 4 / 60 |
| `DETECT_LLM_DEADLINE` | Luồng phát hiện chờ mô hình tối đa bao nhiêu giây (0 = chờ tới khi trả lời) | 20 |
| `LLM_PRICE_IN_PER_M` / `LLM_PRICE_OUT_PER_M` | Đơn giá USD / 1 triệu token để ước tính chi phí | 0 (không hiện) |
| `DEMO_USERNAME` / `DEMO_PASSWORD` / `JUDGE_COUNT` | Tài khoản giám khảo và số tài khoản | `giamkhao` / – / 3 |
| `LEAD_USERNAME` / `LEAD_PASSWORD` | Quản lý, trưởng nhóm ATTT (trống mật khẩu thì dùng `OPS_PASSWORD`) | `lead_sec_ops` |
| `INVESTIGATOR_USERNAME` / `INVESTIGATOR_PASSWORD` | Đội điều tra (trống mật khẩu thì dùng `OPS_PASSWORD`) | `soc_investigator` |
| `OPS_USERNAME` / `OPS_PASSWORD` | Đội giám sát | `devops` |
| `TRIAL_ENABLED` | Cho tự tạo workspace dùng thử | `false` |
| `TRAFFIC_ENABLED` | Sinh traffic nền cho ví mẫu | `true` |
| `SIMULATE_API_ENABLED` | API mô phỏng tấn công nội bộ, chỉ cho test tự động | `false` |
| `WORKSPACE_TTL_DAYS` / `LOG_RETENTION_DAYS` | Thời gian giữ workspace dùng thử (0 = không hết hạn); số ngày giữ log thô | 0 / 3 |
| `DATABASE_URL` | PostgreSQL khi chạy online | SQLite `backend/secops.db` |
| `CORS_ORIGINS` | Nguồn được gọi API | `*` |
| `SECOPS_URL` / `ATTACK_ALLOWED_HOSTS` | Bảng điều khiển tấn công: địa chỉ SecOps, host ngoài máy cục bộ được phép nhắm tới | `http://127.0.0.1:8000` / trống |
| `TRUSTED_PROXIES` | IP proxy được tin để đọc `X-Forwarded-For` (ngoài loopback và mạng nội bộ) | trống |

---

## 9. Quy trình vận hành

| Tài liệu | Nội dung |
|---|---|
| [`docs/sop-incident-handling.md`](docs/sop-incident-handling.md) | SOP-01 xử lý sự cố: vai trò, mức ưu tiên P1–P4 theo điểm rủi ro, các bước tiếp nhận → truy vết → xác minh → duyệt → đóng, đối chiếu khái niệm ITIL 4 |
| [`docs/sop-vulnerability-and-rules.md`](docs/sop-vulnerability-and-rules.md) | SOP-02 quản lý lỗ hổng, SOP-03 thay đổi luật phát hiện |
| [`docs/business-continuity-plan.md`](docs/business-continuity-plan.md) | BCP: chức năng quan trọng, phụ thuộc, RTO/RPO, năm kịch bản gián đoạn, diễn tập |

Mốc thời gian trong SOP và RTO/RPO trong BCP là giả định của nhóm, chưa thử với đội trực thật. Tài liệu không tuyên bố tuân thủ ITIL, PCI DSS hay SOX. Khoảng trống lớn nhất BCP ghi nhận: chưa có sao lưu cơ sở dữ liệu định kỳ.

---

## 10. Cấu trúc dự án

Thư mục xếp theo trình tự làm việc: yêu cầu → thiết kế → mã nguồn → kiểm thử → đánh giá → nộp bài.

```
ba/            1. YÊU CẦU   thể lệ · project-plan.md · requirements.md · user-stories.md · business-rules.md
docs/          2. THIẾT KẾ  architecture.md · architecture/ · security-review.md · security-checklist.md · runbook.md
                  VẬN HÀNH  sop-incident-handling.md · sop-vulnerability-and-rules.md · business-continuity-plan.md
backend/       3. MÃ NGUỒN  máy chủ FastAPI
  app/agents/    detect (15 rule: web, AD, endpoint, IOC) · log_anomaly (playbook, tác tử phân tích, tác tử phản biện, chốt chặn bằng chứng mỏng) · exposure · threat_intel ·
                 rule_coverage · rule_author · tuning · orchestrator · pipeline (LangGraph) · investigator · confidence · wording
  app/knowledge/ kho tri thức 45 mục · tìm kiếm BM25
  app/llm/       client NVIDIA (giới hạn tần suất, xoay key, kiểm schema, timeout, ngắt mạch) · fake (LLM giả cho test)
  app/api/       dashboard · admin · investigate · graph · observability · ops · tải file · API công khai /api/v1
  app/intel/     đồng bộ CISA KEV + OSV · so khớp phiên bản · CVSS v3.1
  app/target/    ví mẫu · middleware ghi log và chặn · seed · traffic nền · kịch bản tấn công
  app/parsers/   file phụ thuộc (npm, PyPI, Maven, Go) · file log (JSONL, Nginx/Apache, CSV, định dạng lạ)
  app/           evidence_graph · response_options · telemetry · feedback · log_query · actions (chỉ chạy sau khi duyệt)
  tests/         pytest
web/                        dashboard Next.js (static export)
rules/                      kho rule Sigma
attacker/                   công cụ tấn công thử, chương trình riêng (console.py cổng 8800, run.py dòng lệnh)
tests/         4. KIỂM THỬ  test-plan · acceptance-criteria · test-cases · traceability-matrix · test-report · E2E trình duyệt
eval/          5. ĐÁNH GIÁ  bộ sinh log · dataset (bộ phát triển) · holdout (bộ kiểm định) · blind-v2/ (bộ kiểm tra) · dev2/ (bộ phân tích lỗi rule) · run_eval · run_benchmark · results/
demo/          6. NỘP BÀI   kịch bản quay video tự động
submission/                 slides.html · huong-dan.html · build.py → dist/
schemas/ · samples/ · CHAY-DEMO.bat · TAN-CONG-DEMO.bat · QUAY-DEMO.bat · Makefile · Dockerfile · docker-compose.yml · .env.example
```

Tài liệu BA và kiểm thử nối với nhau bằng mã `FR`/`NFR` → `US` → `AC` → ca kiểm thử; ma trận ở [`tests/traceability-matrix.md`](tests/traceability-matrix.md).

---

## 11. Nguyên tắc an toàn

- **Người quyết định.** `actions.execute` chỉ được gọi từ endpoint duyệt; mọi duyệt hay từ chối vào audit log chỉ ghi thêm.
- **Hành động giới hạn theo loại tấn công.** Ví dụ sự cố dò mật khẩu chỉ được đề xuất chặn IP, không khóa tài khoản của nạn nhân.
- **Không chạm vào tài khoản khách.** Đội SOC không đăng nhập hay giữ mật khẩu của khách; mọi thao tác ở lớp hệ thống (IP, phiên, chính sách).
- **Không tin IP do client tự khai.** `X-Forwarded-For` chỉ được đọc khi kết nối đến từ proxy tin cậy, lấy phần tử bên phải nhất.
- **Log tải lên không điều khiển ví.** Sự cố từ log tải lên hoặc đẩy qua API chỉ có phân tích, không sinh đề xuất thao tác lên ví mẫu.
- **Không có cửa sau tạo tấn công.** Ở bản nộp API mô phỏng nội bộ trả 404; tấn công thử chỉ đến từ bảng điều khiển bên ngoài.
- **Log là dữ liệu không tin cậy.** Prompt ghi rõ không được làm theo nội dung log; chuỗi giống câu lệnh bị lược trước khi gửi LLM; tín hiệu có chuỗi như vậy không bao giờ được tự động loại. Công cụ của supervisor đều chỉ đọc, tham số kiểm theo schema.
- **Chống XSS.** Dashboard không dùng `dangerouslySetInnerHTML` hay `innerHTML`; báo cáo xuất ra được escape.
- **Tách workspace.** Mọi truy vấn lọc theo workspace.
- **Chống bịa.** Output LLM kiểm bằng schema; phiên bản phải có trong văn bản gốc; mã bằng chứng phải có thật.
- **Bí mật.** Key chỉ nằm trong `.env`; CI chạy gitleaks; bản zip nộp bài tự kiểm không có key.

Chi tiết: [`docs/security-checklist.md`](docs/security-checklist.md).

---

## 12. Giới hạn đã biết

**Dữ liệu và phạm vi**
- Bộ đánh giá và ngưỡng do nhóm tự thiết kế, chưa thử trên log thật của một ví điện tử.
- Ngưỡng phòng ngừa, hạn vá, hệ số chấm điểm phương án ứng phó là giá trị nhóm đặt cho demo, chưa đối chiếu chính sách nội bộ của MoMo hay hiệu chỉnh trên dữ liệu thật.
- Hệ thống không viện dẫn văn bản pháp lý hay tiêu chuẩn tuân thủ (PCI DSS, quy định của NHNN) vì nhóm chưa đọc được bản gốc.
- Bảng điều khiển tấn công chạy trên máy cục bộ; trên bản online cần tải mã nguồn về để tấn công thử.

**Phát hiện**
- Precision chưa đạt mục tiêu 0,80 trên cả bốn bộ đo (0,63–0,73; đánh đổi theo hướng bắt tối đa). Không còn bộ đo độc lập: muốn có số độc lập phải sinh bộ mới.
- Chiếm tài khoản bằng mật khẩu đã lộ: nay bắt được khi đăng nhập từ thiết bị mới và IP mới rồi chuyển cho người nhận chưa từng chuyển, nhưng chỉ ở mức "cần xác minh" vì người đi xa đổi máy trông y hệt. Kẻ gian dùng thiết bị hoặc IP quen, hoặc chuyển cho người nhận cũ, thì vẫn lọt; cần dữ liệu ngoài log như vân tay thiết bị hay lịch sử vị trí.
- Dò chậm vào một tài khoản: bắt được khi có ≥ 10 lần sai từ ≥ 5 IP trong 6 giờ; dò từ 1–4 IP với dưới 15 lần sai mỗi giờ vẫn lọt, để không báo nhầm người gõ sai lẻ tẻ.
- Kerberoasting rất chậm bằng vé AES (dưới 8 dịch vụ trong 10 phút) và vé giả dùng lại trên chính máy đã xin TGT vẫn lọt.
- R-EXPLOIT dựa vào chữ ký payload; body chỉ quét khi là JSON dưới 16 KB, 600 ký tự đầu.
- OTP: chỉ thấy dò và dội mã qua log của ví, chưa thấy SIM swap hay chuyển hướng tin nhắn ở nhà mạng.
- App bị can thiệp: dựa vào chuỗi thiết bị và cờ toàn vẹn do app gửi lên, có thể bị giả mạo; cần chứng thực thiết bị phía máy chủ.
- Lộ khóa IPN của merchant thì chữ ký vẫn đúng, R-IPN không bắt được; cần đối soát với cổng thanh toán.
- Tài khoản nhận tiền lừa đảo chỉ nhìn từ phía người gửi trong ví; phát hiện phiên bị đánh cắp cần log có mã phiên.

**Tác tử AI**
- Từ khi tác tử không được tự loại, tác tử không còn làm tăng precision so với rule + playbook; khoảng 30% tín hiệu trên bộ kiểm tra phải chuyển chuyên viên xác minh. Báo nhầm dồn vào VPN doanh nghiệp và quỹ gia đình.
- Supervisor điều tra chỉ kết luận 5/52 ca cần xác minh trên bộ kiểm tra và đúng 2; nó giúp gom bằng chứng, chưa giúp tự quyết. Mô hình lớn hơn có thể khác nhưng chưa được đo.
- Chốt chặn bằng chứng mỏng làm người trực phải tự xem thêm vài ca (một request có "../", đổi máy và IP rồi chuyển cho người lạ) thay vì có sẵn đề xuất.
- Tác tử phản biện làm số lần gọi LLM ở vùng xám tăng gấp đôi; với key miễn phí bị giới hạn tần suất, một phần tín hiệu phải chờ hỏi lại và trong lúc chờ được giữ thành cảnh báo.
- Trích advisory bằng mô hình đạt đúng 13/15, chưa có dư; quy tắc dự phòng có thể trích được ít hơn trên bản tin lạ.

---

## 13. Dữ liệu, nguồn mở, công cụ AI

### Dữ liệu (thể lệ Điều 12.4)

| Loại | Nguồn | Phạm vi |
|---|---|---|
| Người dùng ví, merchant, giao dịch, log của ví mẫu | Sinh giả bằng `backend/app/target/seed.py` và `traffic.py`, seed cố định | 500 người dùng, 20 merchant; tên và số điện thoại ngẫu nhiên |
| Lỗ hổng | CISA KEV (`github.com/cisagov/kev-data`), OSV.dev | Dữ liệu công khai; snapshot trong `backend/data/` |
| Bộ đánh giá | Sinh giả bằng các script trong `eval/`; 15 advisory trong `eval/advisories.json` theo mô tả công khai của NVD | Không chứa dữ liệu cá nhân |
| File người dùng tải lên | Do người dùng cung cấp | Chỉ nằm trong workspace của người tải |
| Thông tin sản phẩm MoMo | momo.vn/hoi-dap, github.com/momo-wallet/payment | Hạn mức, luồng OTP, định dạng chữ ký thanh toán |

Không dùng dữ liệu thật của MoMo hay của khách hàng MoMo.

### Tài sản có sẵn (thể lệ Điều 12.5)

Toàn bộ mã trong repo được viết từ 23/11/2026, không có mã nào viết trước cuộc thi.

Thành phần bên thứ ba dùng theo giấy phép của chúng: FastAPI (MIT), SQLAlchemy (MIT), Pydantic (MIT), LangGraph (MIT), APScheduler (MIT), httpx (BSD-3), Next.js (MIT), React (MIT), lucide-react (ISC), font Be Vietnam Pro (OFL), Playwright (Apache-2.0), dữ liệu CISA KEV (CC0), OSV (CC-BY 4.0). Model ngôn ngữ dùng qua API của NVIDIA (build.nvidia.com); cần kiểm lại điều khoản sử dụng cho sản phẩm dự thi.

### Công nghệ

- Backend: Python, FastAPI, SQLAlchemy, Pydantic, LangGraph, APScheduler, httpx.
- Cơ sở dữ liệu: PostgreSQL (online), SQLite (local).
- Dashboard: Next.js 14, React 18.
- Khung tham chiếu: MITRE ATT&CK, OWASP API Security Top 10 2023, Sigma, NIST SP 800-61r3, CVSS v3.1, CISA KEV.
- Test và hạ tầng: pytest, Playwright, Render, Vercel, GitHub Actions, gitleaks.

### Công cụ AI dùng để phát triển

**Claude Code** (Anthropic), đóng vai các role BA, Tech Lead, AI Engineer, Backend/Frontend Dev, QA, DevOps, Tech Writer. Định nghĩa từng role nằm trong `.claude/agents/`.
