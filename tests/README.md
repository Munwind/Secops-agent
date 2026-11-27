# Kiểm thử

Thư mục này chứa tài liệu kiểm thử và các kịch bản kiểm thử chạy trên trình duyệt. Test tự động cấp đơn vị và API nằm ở `backend/tests/`.

## Tài liệu

| File | Nội dung | Cách cập nhật |
|---|---|---|
| [`test-plan.md`](test-plan.md) | Kế hoạch kiểm thử: phạm vi, cấp độ, môi trường, điều kiện bắt đầu và kết thúc | Viết tay |
| [`acceptance-criteria.md`](acceptance-criteria.md) | Tiêu chí nghiệm thu dạng Given / When / Then, kèm trạng thái | Sinh tự động |
| [`test-cases.md`](test-cases.md) | Danh mục ca kiểm thử: mã ca, tiêu chí, kịch bản thực thi, mục đích, kết quả | Sinh tự động |
| [`traceability-matrix.md`](traceability-matrix.md) | Ma trận truy vết: yêu cầu → user story → tiêu chí → ca kiểm thử | Sinh tự động |
| [`test-report.md`](test-report.md) | Báo cáo kết quả lượt chạy gần nhất | Sinh tự động |

Tài liệu BA đi kèm: [`ba/requirements.md`](../ba/requirements.md) và [`ba/user-stories.md`](../ba/user-stories.md).

## Kịch bản kiểm thử (test script)

| File | Loại | Số ca | Cần gì để chạy |
|---|---|---|---|
| `backend/tests/test_*.py` | pytest: đơn vị, hợp đồng API, luồng đầu cuối qua API | xem `test-cases.md` | Không cần mạng, dùng LLM giả |
| `tests/e2e_browser.py` | Playwright: luồng chính trên trình duyệt | 11 bước | Server đang chạy |
| `tests/e2e_admin.py` | Playwright: điều hướng, phân quyền, quản trị, quy trình xác minh rồi duyệt, hỏi log bằng ngôn ngữ tự nhiên | 12 bước | Server đang chạy |
| `tests/load_test.py` | Kiểm tải, chạy tay | - | Server đang chạy |
| `tests/soak_fp.py` | Chạy dài để đếm báo nhầm trên traffic nền, chạy tay | - | Server đang chạy |

Quy ước đặt tên: test pytest là `test_<nhóm>.py` với hàm `test_<hành vi mong đợi>`; kịch bản trình duyệt là `e2e_<phạm vi>.py`; tài liệu là chữ thường nối bằng gạch ngang.

## Cách chạy

```bash
make test                                   # pytest
python tests/e2e_browser.py                 # cần CHAY-DEMO.bat đang chạy
python tests/e2e_admin.py
python tests/gen_test_docs.py               # chạy pytest rồi sinh lại toàn bộ tài liệu
```

`gen_test_docs.py` đọc `tests/spec_data.py` (user story, yêu cầu), danh sách tiêu chí nghiệm thu trong chính nó, kết quả pytest, và hai báo cáo E2E trong `tests/reports/e2e/`. Trạng thái "Đạt" trong tài liệu luôn đến từ kết quả chạy thật.

Mã định danh: `FR` yêu cầu chức năng, `NFR` yêu cầu phi chức năng, `US` user story, `AC` tiêu chí nghiệm thu, `TC` ca pytest, `E2E` bước luồng chính trên trình duyệt, `UI` bước điều hướng và quản trị trên trình duyệt.
