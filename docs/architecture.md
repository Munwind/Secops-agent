# Kiến trúc MoMo SecOps Agents

Sơ đồ tổng thể: `docs/architecture/kien-truc-secops-agents.png`. Bản triển khai khác sơ đồ ở một điểm: chưa có VPS nên chạy trên free tier (plan mục 10). Toàn bộ backend gộp vào **một** web service Render, dashboard là trang tĩnh trên Vercel.

```
Trình duyệt ──HTTPS──► Dashboard (Next.js static, Vercel) ──fetch/SSE──► Backend FastAPI (Render, 1 service)
Hệ thống ngoài ──HTTPS + X-API-Key──► /api/v1/*                          │
CISA KEV, OSV.dev ──JSON (mỗi giờ, có snapshot)──► intel/sync.py          │
                                                                           ▼
            ┌───────────────────── LangGraph pipeline (agents/pipeline.py) ─────────────────────┐
            │ load → detect (rule thống kê, tất định) → triage (LLM) → persist → correlate       │
            │                                     Orchestrator (LLM) → ActionProposal (chờ duyệt)│
            └────────────────────────────────────────────────────────────────────────────────────┘
                          ▲ log JSON                    │ đọc/ghi                    ▲ thực thi sau khi duyệt
            MoMo thu nhỏ (/momo/{ws}/…, middleware ghi log)  ◄──── Postgres (tách theo workspace_id)
            traffic nền + mô phỏng tấn công: gọi TRONG TIẾN TRÌNH qua httpx.ASGITransport
```

## Thành phần và thư mục

| Thành phần | Mã nguồn | Ghi chú |
|---|---|---|
| Schema chung (US-0.2) | `backend/app/schemas.py`, `schemas/*.schema.json` | Pydantic; mọi output LLM validate theo schema, sai thì từ chối và ghi log (`llm/client.py`) |
| LLM client | `backend/app/llm/client.py` | Chuẩn OpenAI, NVIDIA `integrate.api.nvidia.com`; hàng đợi chung `LLM_RPM`=30 req/phút, backoff khi 429/5xx, cache LRU theo prompt; `LLM_MODE=fake` dùng `llm/fake.py` |
| Threat Intel Agent | `agents/threat_intel.py`, `intel/sync.py` | KEV (cisa.gov, dự phòng GitHub `cisagov/kev-data`, dự phòng snapshot), OSV querybatch; tóm tắt tiếng Việt < 60 từ; trích advisory văn bản |
| Exposure Agent | `agents/exposure.py`, `intel/versions.py`, `intel/cvss.py` | So khớp tất định; LLM chỉ viết hướng xử lý |
| Log Anomaly Agent | `agents/detect.py` (rule), `agents/log_anomaly.py` (LLM) | Hai tầng; LLM không thấy `attack_id` |
| Orchestrator | `agents/orchestrator.py` | Gộp sự cố, rủi ro, chuỗi tấn công, đề xuất hành động trong tập cố định |
| Rule Coverage | `agents/rule_coverage.py`, `rules/*.yml` | Sigma; tag `attack.tXXXX`, `cve.XXXX-YYYY` |
| Thực thi sau duyệt | `actions.py` | Chỉ gọi từ API duyệt; agent không gọi |
| MoMo thu nhỏ | `target/momo.py`, `target/middleware.py`, `target/seed.py` | 500 người dùng, 20 merchant, seed cố định; IPN ký HMAC-SHA256 theo cách ký của MoMo |
| Mô phỏng / traffic | `target/simulator.py`, `target/traffic.py` | Đích cố định `http://momo-mini.internal` qua ASGITransport, không mở socket |
| Tác vụ nền | `scheduler.py` | APScheduler trong cùng tiến trình: detect 3s, traffic 10s, intel 1h, AI backfill 2 phút, dọn dẹp 6h |

## Công thức và ngưỡng (tất định)

**Điểm ưu tiên lỗ hổng (0–100)** (`vuln_score.py`, mỗi lỗ hổng có bảng cách tính) = CVSS × 6 (tối đa 60) + 20 nếu có trong CISA KEV + 10 nếu `internet_facing` + 10 nếu `payment_flow` + 15 nếu log cho thấy đang bị dò đúng CVE đó (`exploit_seen`) + EPSS của FIRST: 10 nếu ≥ 0,5, 5 nếu ≥ 0,1 (ngưỡng nhóm đặt; FIRST không có ngưỡng chính thức) + mức chỉnh tác tử Exposure gợi ý (−15..+15), chỉ cộng khi Đội điều tra hoặc Quản lý ATTT chấp nhận. EPSS tra qua API cho đúng các CVE đang có, không đóng gói bản sao. CVSS lấy từ vector CVSS v3 của OSV (tính theo đặc tả v3.1); thiếu vector thì quy đổi nhãn GHSA (CRITICAL 9,5 · HIGH 7,5 · MODERATE 5,5 · LOW 3).

**Hạn vá**: mốc là ngày công bố advisory (xấp xỉ ngày có bản vá, vì OSV không có ngày phát hành bản vá).
- Có trong KEV: max(ngày công bố, ngày vào KEV) + **7 ngày** (giả định của đội).
- CVSS ≥ 7: + **30 ngày** (giả định của đội).
- Còn lại: + 90 ngày.

**Rule thống kê (`agents/detect.py`)**

| Rule | Điều kiện lọc ra tín hiệu | ATT&CK mặc định |
|---|---|---|
| R-BRUTE | ≥ 5 lần đăng nhập thất bại từ một IP, các lần cách nhau ≤ 5 phút | T1110 |
| R-IPN | Từ một IP trong cụm ≤ 10 phút: ≥ 2 IPN sai chữ ký/lệch tiền, hoặc ≥ 2 IPN gửi lặp | T1657 (Financial Theft) |
| R-ENUM | Một người dùng (hoặc IP) truy cập ≥ 10 ID tài nguyên khác nhau trong cụm ≤ 2 phút, ≥ 30% bị 401/403/404 | T1213 (OWASP API1:2023 BOLA) |
| R-ATO | Đăng nhập thành công từ thiết bị mới hoặc máy giả lập, trong 15 phút có thêm người thụ hưởng và chuyển tiền | T1078 (+ T1657 ở mức sự cố) |
| R-EXPLOIT | Request chứa payload khai thác (Log4Shell, Spring4Shell, path traversal, SQLi, XSS) trong đường dẫn, query hoặc User-Agent; gom theo IP trong 10 phút | T1190 |

Ngưỡng cố ý thấp để không bỏ sót; LLM loại các ca khó (quên mật khẩu, retry IPN hợp lệ, đổi điện thoại thật). Tín hiệu bị loại vẫn lưu với `status=dismissed` để kiểm tra lại.

**Gộp sự cố**: phát hiện mới gộp vào sự cố đang mở nếu trùng IP, tài khoản hoặc merchant và `last_seen` của sự cố ≥ `first_seen` của phát hiện − 10 phút. Log tải lên chỉ gộp trong cùng file.

**Điểm rủi ro sự cố (0–100)** = max theo mức độ (thấp 25, trung bình 45, cao 65, nghiêm trọng 80) + 5 × (số phát hiện − 1, tối đa 10) + 5 nếu loại tấn công chạm luồng thanh toán + 3 nếu có lỗ hổng liên quan trên tài sản thanh toán + 15 nếu đang bị dò đúng CVE tài sản còn dính + 5 nếu đánh vào hạ tầng định danh (AD) hoặc dữ liệu máy chủ + 5 nếu chuỗi đi qua nhiều lớp (ví → hạ tầng nội bộ) + `risk_adjust` của Orchestrator (−5..+10); chặn ở 100. Sự cố mà mọi phát hiện đều "cần xác minh" có điểm cố định 30.

## Xử lý khi LLM bận (NFR-3)

Hàng đợi chung tối đa `LLM_RPM`/phút. Khi hết lượt hoặc NVIDIA trả 429 sau 3 lần thử: tầng rule vẫn tạo phát hiện với `ai_status=pending`, dashboard hiện "AI đang bận, kết quả sẽ cập nhật"; Orchestrator dùng bộ đề xuất tất định dự phòng. Job `ai_backfill` bổ sung tóm tắt CVE và hướng xử lý dần.

## Tách workspace (NFR-8)

Mọi bảng nghiệp vụ có `workspace_id`; token dashboard chứa `ws` + `aid` ký HMAC; API key ánh xạ đúng một workspace. Riêng bảng `vulnerabilities` dùng chung (dữ liệu công khai). Test: `test_workspace_isolation`.

## ADR

- **ADR-1 Một service trên Render free.** 750 giờ/tháng chỉ đủ một service chạy 24/7, nên API, agent, MoMo thu nhỏ và tác vụ nền chạy chung tiến trình. Ping `/health` mỗi 10 phút để không ngủ.
- **ADR-2 Mô phỏng trong tiến trình.** Bộ mô phỏng gọi MoMo thu nhỏ qua `httpx.ASGITransport`, nên về mặt kỹ thuật không thể gửi request ra mạng (US-2.2).
- **ADR-3 Dashboard static export.** Next.js `output: export` để deploy Vercel và để backend phục vụ cùng `web/out` khi chạy `docker compose up` (một URL).
- **ADR-4 So khớp lỗ hổng tất định.** LLM không quyết định gói nào bị ảnh hưởng; chỉ viết hướng xử lý và trích advisory văn bản.
- **ADR-5 SQLite cho local, Postgres cho online.** Cùng mã SQLAlchemy; bộ test chạy được trên cả hai.
- **ADR-6 IPN giả lập.** Chưa có tài khoản MoMo sandbox: IPN được sinh đúng định dạng và cách ký HMAC-SHA256 của MoMo (`target/momo.py:ipn_signature`). Khi có tài khoản, chỉ cần trỏ IPN URL của sandbox vào `/momo/{ws}/merchant/ipn` và cấu hình access/secret key của merchant.

## Lớp phòng ngừa (sau khi duyệt)

Phát hiện xong mới chặn thì luôn chậm một nhịp. Vì vậy tác tử điều phối đề xuất kèm biện pháp phòng ngừa, trưởng nhóm ATTT duyệt thì bật cho cả workspace (bảng `prevention_policies`, tắt được trong tab Luật phát hiện):

| Biện pháp | Kích hoạt khi | Cơ chế trên ví mẫu | Căn cứ |
|---|---|---|---|
| Vá ảo | Có `exploit_attempt` mang CVE mà tài sản đang dính | middleware trả 403 cho request khớp chữ ký của CVE đó | MITRE T1190 M1050 Exploit Protection; vá thật vẫn theo M1051 |
| Siết đăng nhập theo IP | Có `brute_force` | IP sai > 10 lần / 5 phút bị khóa đăng nhập 15 phút (429) | MITRE T1110 M1036; OWASP API2:2023 |
| Thời gian chờ với người thụ hưởng mới | Có `account_takeover` | Chặn chuyển > 2 triệu đ tới người thụ hưởng thêm trong 30 phút | MITRE T1657 M1018; OWASP API6:2023 |

Ngưỡng của biện pháp là giá trị đội đặt cho bản demo, chưa đối chiếu chính sách nội bộ MoMo.

## Chống lách rule (bổ sung 23/11/2026)

| Cách lách | Rule cũ | Đã vá |
|---|---|---|
| Botnet xoay IP, mỗi IP 1–2 lần sai vào cùng một tài khoản | R-BRUTE chỉ gom theo IP nên lọt | Gom thêm theo tài khoản: ≥ 5 lần sai từ ≥ 3 IP trong 15 phút |
| Dò chậm theo đợt, các đợt cách nhau > 5 phút | Cụm bị cắt nên lọt | ≥ 15 lần sai từ một IP trong 1 giờ |
| Một IPN giả cho mỗi IP | Cần ≥ 2 IPN sai từ một IP | 1 IPN sai chữ ký là đủ (cổng thật không gửi sai chữ ký) |
| BOLA thật, API trả 200 | Cần ≥ 30% bị từ chối | ≥ 25 mã khác nhau trong cụm thì báo dù không bị từ chối |
| Dò mã chậm, mỗi lần cách nhau > 2 phút | Lọt | ≥ 20 mã khác nhau trong 1 giờ |
| Chiếm tài khoản, rút về người thụ hưởng đã lưu | Cần có thêm người thụ hưởng mới | Thiết bị/IP mới và chuyển ≥ 50% số dư là đủ |
| Mã hóa URL kép, Log4Shell làm rối `${${lower:j}ndi:`, payload ở Referer/X-Api-Version/username | Lọt | Giải mã tới 3 lớp, gỡ lớp lồng, quét thêm header và tên đăng nhập |
| Command injection, SSRF tới metadata, template injection | Chưa có chữ ký | Đã thêm |
| Nới ngưỡng qua đề xuất chỉnh ngưỡng | Tối đa gấp 3 mặc định | Tối đa gấp 2 |

Test: `backend/tests/test_rule_evasion.py` (9 cách lách). Bộ đánh giá có thêm 22 vụ tấn công lách ngưỡng.


## Ngưỡng điều chỉnh ngày 24/11/2026 (PO chọn hướng "bắt tối đa")

| Luật | Ngưỡng cũ | Ngưỡng hiện tại |
|---|---|---|
| R-ATO | chuyển ≥ 80% số dư sau khi đăng nhập thiết bị mới | chuyển ≥ 50% số dư; máy đã root hoặc app bị can thiệp tính như máy giả lập |
| R-MULE | ≥ 3 người gửi tới một tài khoản trong 24 giờ | ≥ 2 người gửi |
| R-HIJACK | cùng phiên từ ≥ 2 IP trong 30 phút sau đăng nhập | trong 12 giờ (thời gian sống của phiên) |
| R-OTP | ≥ 3 lần nhập sai hoặc ≥ 5 lần yêu cầu gửi trong 10 phút | ≥ 2 lần nhập sai hoặc ≥ 3 lần yêu cầu gửi |
| R-RATE | (luật mới) | ≥ 100 request từ một IP trong 60 giây, không tính IPN |
| R-ADMIN | ≥ 3 lần bị từ chối | tài khoản thường bị từ chối dù chỉ 1 lần; hoặc quản trị viên gọi ≥ 30 lần trong 10 phút |

Từ 25/11/2026 tác tử không được loại hẳn tín hiệu nào: ca tác tử cho là bình thường được giữ ở trạng thái "cần xác minh" (`log_anomaly.AGENT_MAY_DISMISS`, mặc định tắt). Chỉ playbook tất định được loại các ca rõ ràng bình thường. Trước đó, quy tắc này chỉ áp cho R-HIJACK và R-MULE có từ 3 người gửi.
Cái giá là báo thừa tăng: xem số đo ở README mục 5.

## Bổ sung ngày 26/11/2026

**Ba tier SOC.** Vai `analyst` = Đội giám sát, `investigator` = Đội điều tra, `lead` = Quản lý ATTT (`api/deps.py`: `TIER_OF`, `require_tier2`).
Thẩm quyền duyệt (`tier_policy.py`, PO chốt 27/11/2026): Đội giám sát tự duyệt việc nhẹ, hoàn tác được (cảnh báo khách, báo merchant, chặn IP,
vô hiệu phiên) ở sự cố rủi ro dưới ngưỡng thông báo (mặc định 60); Đội điều tra duyệt việc ảnh hưởng khách hàng (khóa tạm tài khoản, chặn nhận tiền,
vá ảo, siết đăng nhập, chờ người nhận mới) và việc của Đội giám sát khi rủi ro từ ngưỡng trở lên; Quản lý ATTT duyệt việc tác động hạ tầng (tài khoản AD,
cô lập máy, đổi khóa krbtgt) cùng các quyết định quản lý. Việc vượt thẩm quyền thì chuyển lên; API trả 403 nếu duyệt vượt quyền.
Hàng đợi: `new` (Đội giám sát) → `triaged` (Đội giám sát đánh dấu true positive, chờ Đội điều tra) → `escalated` (chờ Quản lý ATTT). Người đủ thẩm quyền duyệt ngay ở hàng đợi của mình.
False positive đóng ở Đội giám sát hoặc Đội điều tra, bắt buộc ghi lý do. Workspace không có tài khoản Đội điều tra thì Đội giám sát chuyển thẳng Quản lý ATTT.

**Vòng đời vá** (`patch_flow.py`): mới → đã giao → Dev/Test → chờ CR → Production → chờ quét lại → đã đóng. Chỉ đóng khi quét lại SBOM
không còn bản lỗi; quét lại mà chưa sửa thì quay về bước trước. Không vá được: ghi biện pháp tạm (vá ảo, WAF, IPS, firewall); không có biện pháp
thì chuyển quản lý quyết. Zero-day không đặt hạn nhưng phải có biện pháp tạm. Khung tham chiếu: NIST SP 800-40r4.

**IOC** (`intel/ioc.py`, `agents/ioc_rule.py`): đồng bộ abuse.ch Feodo Tracker và SSLBL (CC0) mỗi giờ, có bản dự phòng; IOC riêng do Đội điều tra trở lên thêm,
có thời hạn, ghi nhật ký. R-IOC so IP, chứng chỉ, tên miền, URL, hash, User-Agent trong log với IOC còn hiệu lực. Chạy ngoài ứng dụng mà chưa có bảng IOC thì bỏ qua.

**Rule hạ tầng (AD và endpoint mẫu)**

| Rule | Điều kiện | ATT&CK |
|---|---|---|
| R-KERBEROAST | Một tài khoản xin vé RC4 cho ≥ 4 tài khoản dịch vụ (hoặc ≥ 8 dịch vụ bất kể mã hóa) trong 10 phút; hoặc tài khoản người dùng thường (không phải tài khoản dịch vụ) xin vé RC4 cho ≥ 3 tài khoản dịch vụ trong 1 giờ | T1558.003 |
| R-DCSYNC | Quyền sao chép thư mục (event 4662, DS-Replication-Get-Changes / -All) bị dùng bởi tài khoản hoặc máy không phải DC | T1003.006 |
| R-TICKET | Vé TGT có thời hạn vượt chính sách miền (10 giờ, gia hạn 7 ngày); hoặc vé dịch vụ xin từ máy mà DC chưa cấp TGT cho tài khoản đó trong 10 giờ (không có 4768), rồi tài khoản đăng nhập đặc quyền (4672) vào máy đích trong 5 phút | T1558.001 |
| R-RANSOM | Đổi tên hoặc mã hóa tệp hàng loạt kèm xóa bản sao bóng, tắt khôi phục | T1486, T1490 |

**Mở rộng để mỗi bộ đo bắt đủ (PO yêu cầu 26/11/2026).** Sau khi xem các vụ rule sót ở bộ kiểm tra và bộ AD (hai bộ này từ đó không còn độc lập):
- R-ATO: thêm nhánh đăng nhập từ thiết bị mới **và** IP mới, trong 15 phút chuyển tới người nhận chưa từng chuyển.
- R-BRUTE: dò phân tán chậm ≥ 10 lần sai vào một tài khoản từ ≥ 5 IP trong 6 giờ; dò chia qua nhiều IP thêm cửa sổ 6 giờ / 20 tài khoản, tách IP rải nhiều tài khoản khỏi IP chỉ nhắm một tài khoản.
- R-KERBEROAST và R-TICKET: hai nhánh "chậm" và "không có TGT" ở bảng trên.

**Chốt chặn bằng chứng mỏng** (`log_anomaly.weak_evidence`): tín hiệu chỉ có một request chứa "../" không kèm CVE, hoặc R-ATO chỉ dựa vào
thiết bị mới + IP mới + người nhận mới (không thêm người thụ hưởng, không rút ≥ 50% số dư, không phải máy giả lập hay app bị can thiệp),
không được playbook hay tác tử tự xác nhận; vẫn là cảnh báo ở trạng thái "cần xác minh" kèm câu hỏi cho người trực. Trên bốn bộ đo, các ca bị
chốt chặn này hạ xuống đều là ca bình thường (`eval/recompute_weak_guard.py`).

**Thực thi hạ tầng sau khi Quản lý ATTT duyệt** (thẩm quyền của Quản lý ATTT) (chỉ trên môi trường mẫu, `actions.py`): vô hiệu tài khoản AD, đặt lại mật khẩu, cô lập máy, đổi khóa krbtgt.
Cổng `/momo/{ws}/lab/...` chỉ ghi log giả lập theo danh sách lệnh cố định, không chạy lệnh thật.
