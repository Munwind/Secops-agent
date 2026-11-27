# Kế hoạch duy trì hoạt động (BCP)

| Mục | Nội dung |
|---|---|
| Phạm vi | Hệ thống đa tác tử SecOps, bản triển khai demo (Render, Vercel, NVIDIA NIM) và bản chạy trên máy cục bộ |
| Người chịu trách nhiệm | Trưởng nhóm ATTT (quyết định), DevOps của nhóm (thực hiện) |
| Phiên bản | 1.0, 25/11/2026 |

> **Phạm vi của tài liệu.** Kế hoạch cho bản demo của nhóm, không phải BCP của một đơn vị vận hành ví điện tử. Mục 4 phân biệt rõ hai loại nội dung: **cơ chế đã có trong code** (kiểm chứng được bằng test hoặc đọc code) và **mục tiêu, giả định** (chưa đo trên hệ thống thật). Mục 6 liệt kê những gì còn thiếu.

## 1. Chức năng quan trọng

| # | Chức năng | Nếu gián đoạn thì |
|---|---|---|
| F1 | Phát hiện tấn công trên log | Không ai biết đang bị tấn công |
| F2 | Duyệt và thực hiện hành động lên ví (chặn IP, khóa tài khoản, hủy phiên) | Biết nhưng không chặn được |
| F3 | Nhật ký kiểm toán | Mất bằng chứng cho rà soát |
| F4 | Đối chiếu lỗ hổng | Không biết lỗ hổng mới nào dính tới mình |
| F5 | Phân tích của tác tử AI (phân loại, phản biện, tóm tắt) | Báo nhầm tăng, người trực phải đọc nhiều hơn |

Thứ tự ưu tiên khi khôi phục: F2, F1, F3, rồi F4, F5.

## 2. Phụ thuộc

| Phụ thuộc | Chức năng bị ảnh hưởng |
|---|---|
| Máy chủ ứng dụng (Render, hoặc máy cục bộ) | Tất cả |
| Cơ sở dữ liệu (PostgreSQL trên Render, SQLite khi chạy cục bộ) | Tất cả |
| NVIDIA NIM (mô hình ngôn ngữ) | F5, và phần dịch câu hỏi của tính năng hỏi log |
| CISA KEV, OSV.dev | F4 |
| Vercel (giao diện bản online) | Giao diện bản online; bản cục bộ do máy chủ phục vụ luôn giao diện |

## 3. Mục tiêu khôi phục (giả định của nhóm)

| Chức năng | RTO (thời gian khôi phục tối đa) | RPO (dữ liệu được phép mất) |
|---|---|---|
| F1, F2 | 15 phút | log của khoảng thời gian gián đoạn |
| F3 | 15 phút | 0, nhật ký không được mất |
| F4 | 24 giờ | không đáng kể, đồng bộ lại từ nguồn |
| F5 | không đặt mốc, hệ thống vẫn chạy khi thiếu F5 | không áp dụng |

Mốc 15 phút lấy theo mục tiêu diễn tập dựng lại trong `docs/runbook.md`. **RPO 0 cho nhật ký hiện chưa đạt được** vì chưa có sao lưu, xem mục 6.

## 4. Kịch bản gián đoạn

### 4.1. Mô hình ngôn ngữ không trả lời (hết quota, lỗi 429, 5xx, mất mạng)

**Cơ chế đã có trong code:**
- Nhiều API key dùng xoay vòng; key lỗi 401/403 bị loại, lỗi 5xx thì thử lại.
- Không có câu trả lời hợp lệ thì dùng kết quả của luật và playbook. Ca rõ ràng vẫn được kết luận; ca chưa rõ vẫn giữ thành cảnh báo, không bị bỏ.
- Sự cố gắn nhãn chờ phân tích; một tác vụ nền phân tích lại khi mô hình trả lời được.
- Hỏi log bằng ngôn ngữ tự nhiên chuyển sang bộ đọc câu hỏi theo từ khóa; nhân viên vẫn sửa bộ lọc và chạy được.
- Duyệt và thực hiện hành động (F2) không cần mô hình.

**Người trực làm gì:** tiếp tục SOP-01 như bình thường, đọc kỹ bằng chứng hơn vì không có phần phân tích của tác tử. Báo DevOps kiểm tra key và quota.

### 4.2. Không tải được CISA KEV hoặc OSV.dev

**Cơ chế đã có trong code:** dùng bản lưu có sẵn trong dự án (`backend/data/kev_snapshot.json`, `osv_snapshot.json`); lần đồng bộ sau thành công thì cập nhật lại.

**Người trực làm gì:** không cần làm gì gấp. Nếu kéo dài quá 24 giờ, kiểm tra thủ công các lỗ hổng nghiêm trọng mới công bố trên trang CISA KEV.

### 4.3. Máy chủ ứng dụng hoặc cơ sở dữ liệu ngừng

**Cơ chế đã có:** UptimeRobot theo dõi `/health` và báo qua email, điện thoại (`docs/runbook.md` mục 4). Dựng lại từ đầu theo runbook mục 2–3, mục tiêu dưới 15 phút.

**Trong lúc chờ:** không phát hiện và không chặn được qua SecOps. Đội ATTT xử lý trực tiếp trên hệ thống gốc của đơn vị theo quy trình khẩn cấp của đơn vị.

**Lưu ý dữ liệu:** dựng lại cơ sở dữ liệu mới thì mất sự cố, đề xuất và nhật ký cũ (xem mục 6).

### 4.4. Lộ API key hoặc tài khoản

1. Trưởng nhóm thu hồi API key ở màn API, hoặc xóa, đổi vai tài khoản ở màn Người dùng và phân quyền.
2. Đổi khóa của mô hình ngôn ngữ và `SECRET_KEY` trong cấu hình máy chủ, khởi động lại (mọi phiên đăng nhập cũ mất hiệu lực).
3. Xem nhật ký kiểm toán để tìm thao tác lạ trong khoảng thời gian bị lộ.

### 4.5. Hệ thống báo nhầm hàng loạt

1. Trưởng nhóm nâng ngưỡng thông báo ở màn Cài đặt để giảm tải cho người trực.
2. Chuyên viên loại báo nhầm kèm lý do; luật báo nhầm nhiều sẽ được hệ thống đề nghị chỉnh ngưỡng (SOP-03).
3. Không tắt hẳn luật phát hiện khi chưa có trưởng nhóm duyệt.

## 5. Diễn tập

| Diễn tập | Cách làm | Tần suất (đề xuất) |
|---|---|---|
| Mô hình ngôn ngữ không trả lời | Chạy hệ thống với `LLM_MODE=off`, thực hiện một kịch bản tấn công, kiểm tra vẫn có sự cố và duyệt được | Mỗi quý |
| Dựng lại máy chủ | Theo `docs/runbook.md` mục 6, bấm giờ | Mỗi quý |
| Lộ API key | Tạo key thử, thu hồi, kiểm tra key không còn gọi được | Mỗi quý |

Bộ test tự động đã có ca cho tình huống mô hình không trả lời (sự cố chờ phân tích lại) và cho thu hồi API key.

## 6. Còn thiếu

- **Chưa có sao lưu cơ sở dữ liệu định kỳ.** Mất cơ sở dữ liệu là mất sự cố, đề xuất và nhật ký kiểm toán. Đây là khoảng trống lớn nhất của kế hoạch.
- Log thô chỉ giữ 3 ngày (`LOG_RETENTION_DAYS`) để vừa gói miễn phí; số liệu theo ngày được cộng dồn trước khi xóa.
- Chỉ có một máy chủ, chưa có bản dự phòng chạy song song.
- Các mốc RTO, RPO chưa được đo trên hệ thống thật.
