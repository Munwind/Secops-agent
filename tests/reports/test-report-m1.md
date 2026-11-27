# Báo cáo test mốc M1 (QA · R7)

- Ngày chạy: 23/11/2026, tầng **T1** (local, LLM giả). Máy Windows, Python 3.10, Node 22.
- Chưa chạy T2 (NVIDIA thật) và T3 (online): chưa có `NVIDIA_API_KEY`, chưa có tài khoản Render/Vercel.
- Lệnh: `make lint`, `make test`, `make e2e`, `make eval`, `make eval-advisory`.

## Tổng hợp

| Kiểm tra | Kết quả |
|---|---|
| Lint (ruff) | PASS |
| `make test` trên SQLite | **33/33 PASS** |
| `make test` trên PostgreSQL 16 (pgserver) | **32/32 PASS** (chạy trước khi thêm test thứ 33) |
| E2E trình duyệt 11 bước (plan mục 11) | **11/11 PASS**, ảnh chụp từng bước và video: `docs/test-report-e2e/` |
| Build dashboard (`tsc` + `next build`) | PASS |
| `make eval` (LLM giả) | Chạy trọn luồng; số liệu KHÔNG dùng cho slide (xem dưới) |
| `make eval-advisory` (LLM giả) | Chạy trọn luồng; LLM giả chỉ đúng 1/15, cần NVIDIA thật để đo |

## Theo story

| Story | Kết quả T1 | Bằng chứng |
|---|---|---|
| US-0.1 CI/CD | Chưa kiểm được | Có `.github/workflows/ci.yml` (gitleaks, ruff, pytest, eval, build web, deploy hook); cần repo GitHub + tài khoản Render/Vercel |
| US-0.2 Schema chung | PASS | `backend/app/schemas.py`, `schemas/*.schema.json`; `test_llm_output_validation` (hành động ngoài tập cố định bị từ chối) |
| US-0.3 Workspace dùng thử | PASS | Tạo trong ~1,3–2,8 s (< 60 s); tách dữ liệu `test_workspace_isolation`; giới hạn IP `test_trial_rate_limit`; PO đổi 23/11: workspace dùng lâu dài (`WORKSPACE_TTL_DAYS=0`); vẫn có `cleanup_expired` nếu bật hạn |
| US-0.4 Tài khoản test + khóa 5 lần | PASS | `test_fixed_account_has_sample_incident`, `test_login_lockout` |
| US-1.1 MoMo thu nhỏ + log JSON | PASS | Mọi request `/momo/{ws}/…` ghi `LogEvent` (middleware) |
| US-1.2 IPN HMAC-SHA256 | PASS (giả lập) | Sai chữ ký / sai tiền / replay bị từ chối và ghi lý do; retry hợp lệ trả 204 idempotent. Chưa nối MoMo sandbox thật (ADR-6) |
| US-1.3 Traffic nền | PASS | 500 người dùng, 20 merchant, seed 42; nhịp ngày/đêm; `TRAFFIC_ENABLED` |
| US-1.4 SBOM mẫu | PASS | 6 tài sản, ≥ 3 CVE trong KEV (Log4Shell, Spring4Shell, Struts S2-045, Tomcat CVE-2025-24813, jQuery CVE-2020-11023); không có phát hiện sai trên okhttp/gson/Alamofire |
| US-2.1 4 kịch bản | PASS | Mỗi kịch bản < 30 s (0,4–5 s); 10 lần/giờ `test_simulation_rate_limit` |
| US-2.2 Không bắn ra ngoài | PASS | `test_simulator_never_uses_network` |
| US-3.1 Threat Intel | Một phần | Đồng bộ KEV (GitHub mirror vì cisa.gov chặn bot từ máy này) + OSV online thành công; snapshot trong repo. Kiểm tay 20 CVE và trích advisory ≥ 13/15 cần NVIDIA thật |
| US-4.1 Exposure | PASS (phần tất định) | Điểm ưu tiên, hạn vá, hướng xử lý; hướng xử lý AI thật cần NVIDIA |
| US-4.2 Tải file phụ thuộc | PASS | `samples/package.json` → lodash, axios, jquery…; dayjs sạch không bị báo; file lạ báo lỗi tiếng Việt |
| US-5.1 Log Anomaly | PASS luồng | Sự cố chiếm tài khoản hiện trên dashboard sau **1,4 s** (< 15 s). Traffic nền 9 phút × 4 workspace: **0 cảnh báo sai**, 29 tín hiệu rule báo nhầm được agent loại trừ (`tests/soak_fp.py`). Chưa chạy đủ 30 phút |
| US-5.3 Tải file log | PASS | Nginx mẫu → sự cố IP 45.155.205.233, người quên mật khẩu 14.177.20.31 bị loại trừ; định dạng lạ → agent đề xuất ánh xạ, người dùng xác nhận |
| US-6.1 Gộp sự cố | PASS | Rủi ro 93 cho kịch bản chiếm tài khoản (≥ 70) |
| US-6.2 Đề xuất hành động | PASS | Khóa tạm + cảnh báo người dùng + chặn IP, có lý do và id log bằng chứng |
| US-7.1 Duyệt / từ chối | PASS | Chặn IP có hiệu lực < 5 s (`test_block_ip_brute_force`); từ chối bắt buộc lý do; nhật ký không sửa/xóa |
| US-7.2 Cảnh báo người dùng ví | PASS | Tab Khách hàng & merchant và khối Phía khách hàng trong sự cố: user0042 đã khóa tạm, hủy phiên, đã nhận cảnh báo (đội ATTT không đăng nhập vào tài khoản khách) |
| US-7.3 Đặt lại demo | PASS | < 10 s, giữ dữ liệu nền và lỗ hổng, hoàn tiền giao dịch kẻ tấn công |
| US-8.1 Rule Coverage (SHOULD) | PASS tối thiểu | 5 rule Sigma; hiện "đã có rule / chưa có rule" theo kỹ thuật và CVE |
| US-9.1 Báo cáo PCI DSS (SHOULD) | PASS | Xuất Markdown có 6.3.3 và 10.4.1.1 |
| US-10.1 Dashboard | PASS | Các màn tổng quan, lỗ hổng, tài sản, sự cố, chờ duyệt, nhật ký; cập nhật qua SSE |
| US-12.1 API công khai | PASS | `/api/v1/logs`, `/sbom`, `/incidents`, `/findings`; 401 khi sai key, 429 khi > 60/phút; OpenAPI ở `/docs` |

## `make eval` với LLM giả (chỉ kiểm luồng)

47.413 dòng log, 51 vụ tấn công, 110 ca khó. Rule lọc ra 122 tín hiệu.

| Cấu hình | Precision | Recall |
|---|---|---|
| Chỉ rule thống kê | 0,42 | 1,00 |
| Rule + agent (LLM giả) | 0,88 | 1,00 |

LLM giả là bộ luật viết tay, nên con số này **không** chứng minh gì về AI. Bảng thật phải chạy lại với NVIDIA. Mục tiêu precision ≥ 0,90 hiện chưa đạt ngay cả với LLM giả (7 ca "quên mật khẩu" trùng IP NAT bị báo nhầm); theo plan, báo PO trước khi chỉnh.

## Lỗi đã sửa trong mốc

| Mức | Lỗi | Sửa |
|---|---|---|
| High | Lần đo đầu: 4 cảnh báo sai trong 7 phút. Chu kỳ 3 giây phân loại tín hiệu "quên mật khẩu" khi mới có các lần sai, chưa có lần đăng nhập thành công, và không phân loại lại | Khi đặc trưng tín hiệu thay đổi thì phân loại lại (tối đa 3 lần); nếu hóa ra bình thường thì đóng sự cố, hủy đề xuất đang chờ, ghi nhật ký `auto_dismiss`. Test: `test_forgot_password_retriaged_across_ticks` |

## Lỗi / việc còn mở

| Mức | Nội dung | Owner |
|---|---|---|
| High (chặn M1) | Chưa có số đo với NVIDIA thật (US-3.1, 5.2); cần PO cấp `NVIDIA_API_KEY` | PO → AI Engineer |
| High (chặn M1) | Chưa deploy online (US-0.1, NFR-1, NFR-7); cần PO tạo repo GitHub, tài khoản Render, Vercel | PO → DevOps |
| Medium | Chưa có test tải k6/Locust (NFR-2), làm ở M2 | QA |
| Low | IP client có thể bị giả nếu không đi qua Cloudflare (xem security-checklist) | Security |

## Cập nhật 23/11 chiều: chạy với NVIDIA thật (tầng T2)

Model: `nvidia/nemotron-3.5-lightning-30b-a3b`, tắt chế độ suy nghĩ (`LLM_EXTRA_BODY`). Model cũ `meta/llama-3.3-70b-instruct` đã bị NVIDIA gỡ (410). Đã thử glm-5.3-flash, gemma-4-31b, mistral-large-4: đúng JSON nhưng mỗi lần gọi mất 40–85 giây, không đạt mục tiêu phát hiện dưới 15 giây.

| Kiểm tra | Kết quả |
|---|---|
| `make eval`: chỉ rule | precision 0,42 · recall 1,00 · 71 báo sai |
| `make eval`: rule + agent (NVIDIA) | **precision 0,94 · recall 1,00 · 3 báo sai** (mục tiêu ≥ 0,90 / ≥ 0,85: ĐẠT) |
| `make eval-advisory` (NVIDIA) | 12/15 ở lần đầu; 11/15 sau khi thêm lớp chống bịa phiên bản. **CHƯA ĐẠT ≥ 13/15** |
| E2E trình duyệt 11 bước (NVIDIA) | **11/11 PASS**; phát hiện chiếm tài khoản sau 5,6–7,1 giây, rủi ro 83–98 |

Lưu ý trung thực: prompt phân loại (playbook SOC) được viết lại sau khi thấy lần chạy đầu chỉ đạt precision 0,46. Ví dụ trong prompt dùng số liệu khác bộ đánh giá, nhưng vẫn có rủi ro khớp quá mức với bộ đánh giá. Cần kiểm thêm bằng log thật do thành viên 2 thu thập.


## Cập nhật 23/11 tối: bản cuối trên máy (NVIDIA thật)

| Kiểm tra | Kết quả |
|---|---|
| Test tự động (unit, contract, API) | **43/43 PASS** |
| E2E trình duyệt 11 bước, đăng nhập bằng tài khoản cấp sẵn | **11/11 PASS**; phát hiện chiếm tài khoản sau 5,6–18 giây tùy mức giới hạn quota NVIDIA |
| Test tải 3 giám khảo cùng lúc (mỗi người một workspace) | 0 lỗi · API p95 237 ms · sự cố mới sau TB 11,7 s, chậm nhất 19,7 s (mục tiêu 15 s: **một phần**) |
| Traffic nền 30 phút (lần đo trước bản sửa prompt OTP) | 9 cảnh báo sai trên 3 workspace, đều là ca "đổi điện thoại thật". **Không đạt**. Nguyên nhân: câu về OTP trong prompt; đã sửa, đo lại ở dòng dưới |
| Video demo tự động (`QUAY-DEMO.bat`) | 2 phút 13 giây, 10 bước |

**Thay đổi lớn từ lần cập nhật trước**
- Bỏ "Dùng thử"; 3 tài khoản giám khảo, mỗi tài khoản một workspace; tài khoản `devops` vận hành.
- Hàng "Chờ duyệt" gom 4 loại quyết định: xử lý sự cố, rule mới do tác tử soạn (US-8.2), chỉnh ngưỡng rule theo tỷ lệ báo nhầm, lỗ hổng KEV quá hạn. Tab Lỗ hổng có quyết định giao vá / đã vá / chấp nhận rủi ro có hạn (KEV tối đa 30 ngày).
- Nghiệp vụ: hạn mức ví 100 triệu/tháng, OTP khi chuyển trên 10 triệu/lần, trên 20 triệu/ngày hoặc trên thiết bị mới; tạo thanh toán merchant theo định dạng mã mẫu chính thức của MoMo; "dò ID đơn hàng" đổi thành "dò mã giao dịch"; dò mật khẩu chỉ chặn IP, không khóa tài khoản nạn nhân.
- API `/api/v1/logs` trả 202 ngay, phân tích chạy nền (`?wait=true` để chờ).
- Nhiều API key NVIDIA (`NVIDIA_API_KEYS`): key bị 429 nghỉ 60 giây, chuyển key khác.

**Hạn chế còn mở**
- Key NVIDIA hiện tại bị giới hạn mạnh sau một ngày test nhiều (11/24 lời gọi bị 429 trong 4 phút). Khi bị giới hạn, sự cố vẫn hiện bằng kết quả rule, bản phân tích của tác tử cập nhật sau.
- Trích bản tin bảo mật: 11–12/15, chưa đạt 13/15. Model lớn hơn (mistral-large) trên gói free bị quá thời gian chờ ở mọi lời gọi (0/15).
- Chưa deploy online.
