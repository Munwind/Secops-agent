# Kế hoạch kiểm thử

## 1. Mục tiêu

Xác nhận hệ thống đáp ứng các user story trong [`ba/user-stories.md`](../ba/user-stories.md) theo tiêu chí nghiệm thu ở [`acceptance-criteria.md`](acceptance-criteria.md), và phát hiện sớm lỗi khi sửa code.

## 2. Phạm vi

Trong phạm vi:

- Luật phát hiện và các cách lách luật đã biết.
- Luồng xử lý sự cố: phát hiện, gom sự cố, chấm điểm, đề xuất, duyệt, thực thi trên ví mẫu, phòng ngừa.
- Quản lý lỗ hổng, tải dữ liệu, API công khai.
- Phân quyền, người dùng, hồ sơ, cài đặt.
- An toàn của chính hệ thống: giả mạo IP, chèn HTML, chuỗi ra lệnh cho mô hình trong log.
- Giao diện: luồng chính, điều hướng, biểu đồ.

Ngoài phạm vi của bộ test tự động:

- Độ chính xác của phát hiện (precision, recall). Phần này đo riêng bằng `make eval` với mô hình thật, kết quả ở `eval/results/results-nvidia.md`.
- Chất lượng câu chữ do mô hình sinh ra.
- Log thật của một ví điện tử. Toàn bộ dữ liệu là giả lập.

## 3. Cấp độ kiểm thử

| Cấp độ | Công cụ | Kịch bản | Mô hình ngôn ngữ |
|---|---|---|---|
| Đơn vị | pytest | `backend/tests/test_unit.py`, `test_rule_evasion.py`, một phần `test_soc_gaps.py` | Không dùng |
| Hợp đồng API và luồng đầu cuối qua API | pytest + TestClient | `backend/tests/test_e2e.py`, `test_trace_mule_hijack.py`, `test_review_fixes.py`, `test_reports.py`, `test_roles.py`, `test_admin.py` | LLM giả, kết quả cố định |
| Đầu cuối trên trình duyệt | Playwright | `tests/e2e_browser.py`, `tests/e2e_admin.py` | LLM giả hoặc thật |
| Đánh giá mô hình | `eval/run_eval.py` | bộ phát triển, bộ kiểm định, bộ kiểm tra | Mô hình thật |
| Kiểm tải, chạy dài | `tests/load_test.py`, `tests/soak_fp.py` | chạy tay | Tùy |

## 4. Môi trường

- Máy cục bộ, Windows, Python 3.10, SQLite. Test pytest dùng cơ sở dữ liệu riêng và LLM giả nên không cần mạng.
- E2E trình duyệt cần server đang chạy ở `http://127.0.0.1:8000` (`CHAY-DEMO.bat`). Tấn công thử gửi qua `attacker/run.py`, là request thật vào ví mẫu.
- Tài khoản: `lead_sec_ops` (trưởng nhóm ATTT), `devops` (chuyên viên giám sát), `giamkhao` (giám khảo, vai trưởng nhóm).

## 5. Điều kiện bắt đầu và kết thúc

Bắt đầu một lượt kiểm thử khi code build được và `ruff check` không báo lỗi.

Một lượt được coi là đạt khi:

1. Mọi ca pytest PASS.
2. Mọi bước E2E trình duyệt PASS.
3. Mọi tiêu chí nghiệm thu ở trạng thái Đạt trong `acceptance-criteria.md`.
4. Không còn ca kiểm thử nào chưa nối với tiêu chí nghiệm thu.

Mục tiêu về độ chính xác (recall ≥ 0,95, precision ≥ 0,80) được theo dõi riêng trong `ba/requirements.md`; hiện precision chưa đạt và được ghi rõ ở đó.

## 6. Quy trình

1. Sửa code, viết hoặc sửa test đi kèm.
2. Chạy `make test`.
3. Bật server, chạy `python tests/e2e_browser.py` và `python tests/e2e_admin.py`.
4. Chạy `python tests/gen_test_docs.py` để sinh lại tiêu chí, danh mục ca, ma trận truy vết và báo cáo.
5. Nếu thêm tính năng: thêm user story vào `tests/spec_data.py`, thêm tiêu chí vào danh sách `AC` trong `tests/gen_test_docs.py`, rồi sinh lại.

## 7. Rủi ro và giới hạn

- LLM giả trả kết quả cố định, nên test tự động không bắt được lỗi do mô hình thật trả lời khác đi. Phần đó dựa vào `make eval`.
- E2E trình duyệt phụ thuộc thời gian phát hiện; máy chậm có thể làm bước chờ thông báo quá hạn.
- Bộ đánh giá do nhóm tự dựng, chưa có bộ kiểm tra do người ngoài viết.
