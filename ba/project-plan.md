# ba/project-plan.md · MoMo SecOps Agents: team Claude Code

> Trạng thái: **ĐANG TRIỂN KHAI** (bắt đầu code 23/11 theo yêu cầu của PO). Tiến độ thực tế và các thay đổi so với bản nháp: **mục 13** ở cuối file.
> Cập nhật: 23/11/2026 (bản 4: **hạn nộp thật là 23:59 ngày 03/12/2026** theo thể lệ, lịch đã dồn lại, xem mục 12. Bản 3: đội 2 người, chưa có VPS nên deploy free tier, LLM dùng API free của NVIDIA; thêm mục 10 hạ tầng và mục 11 test end-to-end). Dựa trên [Phương án hệ thống](https://claude.ai/artifact/KczqdHcwMP2xsrYu7p4kkM) và [Kế hoạch thực thi](https://claude.ai/artifact/MzKvLzhYqC4ryLjCwue1Ty).

---

## 0. Yêu cầu sản phẩm của BTC và cách plan đáp ứng

BTC yêu cầu: (1) sản phẩm cụ thể, dùng được trực tuyến, **không chỉ là bản trình diễn hay mẫu thử**; (2) giám khảo **tự truy cập và tự dùng**, không phụ thuộc máy local của đội; (3) **AI là thành phần cốt lõi** tạo ra giá trị.

Rủi ro lớn nhất của bản plan trước: nếu giám khảo chỉ bấm nút tấn công vào "MoMo thu nhỏ" do đội dựng, sản phẩm dễ bị xem là bản trình diễn. Vì vậy bản này đổi như sau:

| Yêu cầu | Plan đáp ứng thế nào | Story |
|---|---|---|
| Dùng thật, không chỉ demo | Giám khảo đưa **dữ liệu của chính họ** vào: dán hoặc tải file phụ thuộc (`package.json`, `requirements.txt`, `pom.xml`, `go.mod`) và file log; hệ thống phân tích thật trên dữ liệu đó. "MoMo thu nhỏ" chỉ còn là môi trường mẫu để thử nhanh | US-4.2, US-5.3 (nâng lên MUST) |
| Hình thức ứng dụng **và** API | Ngoài web app có **API công khai** có API key: gửi log, gửi SBOM, lấy sự cố. Một hệ thống thật có thể đẩy log vào | E12 (mới) |
| Giám khảo tự dùng | ~~Tự tạo workspace dùng thử~~ (PO bỏ 23/11). Giám khảo **đăng nhập bằng tài khoản được cấp** trong PDF hướng dẫn; workspace dùng lâu dài, không hết hạn | US-0.3 (đổi), US-0.4 |
| Không phụ thuộc máy local | Toàn bộ chạy trên hạ tầng đám mây miễn phí (Render + Vercel, mục 10), LLM qua API NVIDIA; có ping giữ server thức, giám sát uptime, diễn tập dựng lại; video quay trên bản online | NFR-1, 6, 7 |
| AI là lõi | Mỗi epic ghi rõ **AI làm gì** và **bỏ AI thì mất gì**; có thí nghiệm so sánh "chỉ rule" với "có agent" và đưa số vào slide | Bảng dưới, US-5.2 |

**AI làm gì trong từng phần**

| Phần | AI làm gì | Bỏ AI thì mất gì |
|---|---|---|
| Threat Intel | Đọc advisory dạng văn bản tự do, trích sản phẩm, khoảng phiên bản, điều kiện khai thác; tóm tắt tiếng Việt | Chỉ dùng được nguồn đã có cấu trúc; advisory văn bản bỏ qua |
| Exposure | Hiểu file phụ thuộc lạ, suy ra tài sản đó nằm ở đâu trong luồng thanh toán, viết hướng xử lý cụ thể (nâng bản nào, tạm giảm thiểu thế nào) | Chỉ ra danh sách CVE thô, analyst tự đọc |
| Log Anomaly | Phân loại sự kiện đáng ngờ, đọc log định dạng lạ của giám khảo, gắn ATT&CK, giải thích bằng tiếng Việt | Chỉ có ngưỡng cứng, bỏ sót ca tinh vi và báo sai ca "người thật quên mật khẩu" |
| Orchestrator | Gộp tín hiệu từ nhiều agent thành một sự cố, suy luận chuỗi tấn công, đề xuất hành động kèm lý do | Analyst nhận hàng trăm cảnh báo rời |
| Rule Coverage | Đối chiếu kỹ thuật tấn công với kho rule, soạn rule mới (COULD) | Không biết chỗ hổng trong giám sát |

Phần tất định (so khớp phiên bản, kiểm chữ ký IPN, ngưỡng thống kê) vẫn viết bằng code thường để kết quả đúng và rẻ; AI làm phần cần hiểu ngữ cảnh, đọc văn bản và suy luận.

## 1. Mô hình team

Claude Code đóng vai cả team. Mỗi role là một **subagent** (file `.claude/agents/<role>.md` trong repo), có phạm vi, quyền và đầu ra riêng. Anh là **Product Owner (PO)**: người duy nhất được duyệt phạm vi, chốt mốc và nghiệm thu.

Nguyên tắc chung:

- Một việc chỉ có **một role sở hữu**. Role khác review, không sửa thay.
- Không role nào tự nghiệm thu việc của chính mình. Dev làm, QA kiểm, anh duyệt.
- Mọi thay đổi đi qua Pull Request (PR) vào nhánh `main`. `main` luôn deploy được.
- Việc không thể hoàn tác (tạo tài khoản dịch vụ, nâng gói trả phí, mua tên miền, nộp bài lên BTC, gửi gì ra ngoài) **chỉ làm khi anh đồng ý**.

## 2. Các role

| # | Role | Sở hữu | Đầu ra chính | Không được làm |
|---|---|---|---|---|
| R1 | **PO (anh)** | Phạm vi, ưu tiên, nghiệm thu cuối | Duyệt plan, duyệt từng mốc M1–M3, quyết định cắt giảm | |
| R2 | **BA (Business Analyst)** | Yêu cầu, user story, tiêu chí nghiệm thu, kịch bản demo | `docs/requirements/`, backlog, kịch bản demo theo giây | Viết code sản phẩm |
| R3 | **Tech Lead / Architect** | Kiến trúc, schema dữ liệu, chuẩn code, review PR | `docs/architecture.md`, `schemas/`, ADR (ghi quyết định kỹ thuật) | Merge PR chưa qua QA |
| R4 | **AI Engineer** | 4 agent + Orchestrator (LangGraph), prompt, kho rule, bộ đánh giá | `agents/`, `rules/`, `eval/` | Sửa MoMo thu nhỏ |
| R5 | **Backend Dev** | MoMo thu nhỏ, tích hợp MoMo sandbox/IPN, sinh dữ liệu, mô phỏng tấn công, API cho dashboard | `target/`, `simulator/`, `api/` | Sửa prompt agent |
| R6 | **Frontend Dev** | Dashboard SOC, luồng duyệt, màn cảnh báo người dùng | `web/` | Gọi LLM trực tiếp từ trình duyệt |
| R7 | **QA / Tester** | Kế hoạch test, test tự động, test E2E, báo lỗi | `tests/`, `tests/reports/test-report-mx.md` | Sửa code để test qua |
| R8 | **DevOps** | Docker, CI/CD, Render/Vercel, giám sát, sao lưu | `infra/`, `.github/workflows/`, runbook | Đưa secret vào repo |
| R9 | **Security Reviewer** | Rà bảo mật chính sản phẩm (secret, phân quyền, bộ mô phỏng không bắn ra ngoài) | Checklist bảo mật mỗi mốc | |
| R10 | **Tech Writer / Pitch** | README, PDF hướng dẫn 1 trang, slide 10 trang, kịch bản và phụ đề video | `submission/` | |

Ghi chú: video MP4 cần quay màn hình thật. Claude Code viết kịch bản, chuẩn bị dữ liệu, chạy sẵn hệ thống và có thể tự động hóa thao tác bằng Playwright để quay; anh hoặc đội cần kiểm tra và dựng bản cuối.

## 2b. Hai người thật trong đội làm gì

Claude Code làm các role R2–R10. Hai thành viên giữ những việc chỉ người thật làm được hoặc phải chịu trách nhiệm:

| Người | Việc |
|---|---|
| **Anh (PO)** | Duyệt story và mốc; UAT ở M1, M2, M3; tạo và giữ tài khoản Render, Vercel, NVIDIA, GitHub; quyết định cắt phạm vi; nộp bài |
| **Thành viên 2** | Làm "giám khảo thử" độc lập: dùng sản phẩm chỉ theo PDF hướng dẫn và báo chỗ khó hiểu; tìm log và file phụ thuộc thật (dự án cá nhân, mã nguồn mở) để thử US-4.2, 5.3; quay và lồng tiếng video |
| **Cả hai** | Thuyết trình chung kết, trả lời hỏi đáp; mỗi tối 15 phút xem checklist và báo cáo test của mốc |

## 3. Quy trình làm việc

```
BA viết story + tiêu chí  →  PO duyệt (Definition of Ready)
        →  Tech Lead tách task, chốt schema
        →  Dev làm trên nhánh feature/<story-id>, viết unit test
        →  PR: Tech Lead review code, Security Reviewer review nếu chạm auth/secret/simulator
        →  QA chạy test theo tiêu chí nghiệm thu → PASS / FAIL kèm bằng chứng
        →  merge main → DevOps deploy tự động lên Render + Vercel
        →  QA smoke test trên bản online
        →  PO nghiệm thu theo mốc
```

**Definition of Ready (story được phép làm):** có user story, có tiêu chí nghiệm thu dạng Given/When/Then, có độ ưu tiên (MUST/SHOULD/COULD), không phụ thuộc story chưa xong.

**Definition of Done (story được tính xong):**
1. Code đã merge `main`, CI xanh (lint, type check, unit test).
2. Tất cả tiêu chí nghiệm thu của story PASS, QA có bằng chứng (log test, ảnh chụp hoặc output).
3. Chạy được trên bản online, không chỉ trên máy local.
4. Không có secret trong code, không lỗi mức Critical/High còn mở.
5. README hoặc tài liệu liên quan đã cập nhật.

**Mức ưu tiên:** MUST = thuộc MVP, thiếu là không nộp được. SHOULD = làm sau khi MUST xong. COULD = stretch, cắt đầu tiên.

**Mức lỗi:** Critical (demo không chạy, lộ secret) chặn merge và chặn mốc · High (sai kết quả agent, luồng chính hỏng) chặn mốc · Medium/Low ghi lại, sửa khi có thời gian.

## 4. Persona

| Persona | Là ai | Cần gì |
|---|---|---|
| **Analyst ATTT (L1)** | Người trực giám sát an ninh của MoMo | Biết ngay lỗ hổng nào đánh trúng hệ thống, sự cố nào đang xảy ra, kèm bằng chứng |
| **Trưởng nhóm ATTT** | Người duyệt hành động có tác động | Duyệt/từ chối đề xuất chặn, rule mới; có nhật ký để kiểm toán |
| **Người dùng ví** | Khách hàng MoMo (mô phỏng) | Được cảnh báo khi tài khoản có dấu hiệu bị chiếm |
| **Merchant** | Shop tích hợp cổng thanh toán (mô phỏng) | Được báo khi có callback IPN giả mạo nhắm vào mình |
| **Giám khảo** | Người chấm cuộc thi | Tự đăng nhập, tự bấm thử, hiểu sản phẩm trong 5 phút |

## 5. Epic, user story và tiêu chí nghiệm thu

Ký hiệu: `US-<epic>.<số>` · [MUST/SHOULD/COULD] · Owner · Mốc.

### E0. Nền tảng và hạ tầng

**US-0.1** [MUST] · DevOps · M0 (24/11)
*Là thành viên đội, tôi muốn push lên `main` là hệ thống tự deploy lên bản online, để ai cũng đưa được bản mới lên mà không phụ thuộc một máy.*
- Given một commit mới trên `main`, When CI chạy xong, Then bản mới chạy trên `https://<app>.onrender.com` (backend) và `https://<app>.vercel.app` (dashboard) trong vòng 10 phút.
- Given CI có test fail, When push, Then không deploy và bản cũ vẫn chạy.
- HTTPS hợp lệ; không có API key nào trong repo (kiểm bằng `gitleaks` trong CI).

**US-0.2** [MUST] · Tech Lead · M0
*Là dev, tôi muốn có schema chung cho sự kiện log, lỗ hổng, sự cố, đề xuất hành động, để các agent và dashboard nói cùng một ngôn ngữ.*
- Có file schema (Pydantic + JSON Schema) cho: `LogEvent`, `Vulnerability`, `Asset`, `Finding`, `Incident`, `ActionProposal`, `AuditEntry`.
- Mọi output của agent được validate theo schema; output sai schema bị từ chối và ghi lỗi.

**US-0.3** [MUST] · Backend · M1 · **PO đổi 23/11:** tắt nút "Dùng thử" (`TRIAL_ENABLED=false`), bắt buộc đăng nhập; workspace không hết hạn (`WORKSPACE_TTL_DAYS=0`). Chức năng tạo workspace vẫn còn trong code, bật lại được bằng biến môi trường.
*(Bản cũ) Là giám khảo, tôi muốn tự tạo một workspace dùng thử chỉ bằng một nút bấm, để tự dùng sản phẩm mà không cần hỏi đội.*
- Given trang chủ, When bấm "Dùng thử", Then trong dưới 60 giây có workspace riêng đã nạp sẵn dữ liệu mẫu (MoMo thu nhỏ, lỗ hổng, traffic nền) và vào thẳng dashboard với vai "Trưởng nhóm ATTT".
- Dữ liệu, sự cố, chặn IP, file tải lên của workspace này không hiện ở workspace khác (test tự động với 2 workspace).
- ~~Workspace tự hết hạn sau 7 ngày~~ (PO bỏ 23/11); giới hạn số workspace mỗi IP mỗi ngày để chống lạm dụng (khi bật lại dùng thử).

**US-0.4** [MUST] · Backend · M1
*Là giám khảo, tôi muốn có sẵn tài khoản test trong PDF hướng dẫn, để vẫn vào được nếu luồng tự tạo gặp lỗi.*
- Given tài khoản test và mật khẩu trong PDF, When đăng nhập, Then vào workspace cố định đã có sẵn ít nhất 1 sự cố mẫu.
- Có 2 tài khoản trong workspace cố định: `giamkhao` (cho BTC) và `devops` (vận hành, toàn quyền). Mật khẩu đặt bằng `DEMO_PASSWORD`, `OPS_PASSWORD` trong `.env`.
- Sai mật khẩu phải báo rõ "Sai tên đăng nhập hoặc mật khẩu"; mất kết nối máy chủ phải báo bằng tiếng Việt.
- Sai mật khẩu 5 lần thì khóa 5 phút (chính sản phẩm cũng phải an toàn).

### E1. MoMo thu nhỏ (hệ thống mục tiêu)

**US-1.1** [MUST] · Backend · M1
*Là analyst, tôi muốn có một hệ thống ví điện tử thu nhỏ đang chạy thật, để agent có cái để bảo vệ.*
- Có: đăng nhập, xem số dư, chuyển tiền, thêm người thụ hưởng, trang quản trị.
- Mọi request ghi một dòng log JSON đúng schema `LogEvent` (thời gian, user, IP, thiết bị, endpoint, kết quả, độ trễ) vào Postgres.

**US-1.2** [MUST] · Backend · M1
*Là merchant, tôi muốn shop của mình thanh toán qua MoMo sandbox và nhận IPN, để luồng thanh toán giống thật.*
- Given đơn hàng mới, When thanh toán trên MoMo sandbox, Then shop nhận IPN, kiểm chữ ký HMAC-SHA256 và cập nhật trạng thái đơn.
- IPN sai chữ ký, sai số tiền hoặc gửi lại (replay) bị từ chối và ghi log với lý do.
- Nếu chưa có tài khoản sandbox kịp: giả lập IPN đúng định dạng và cách ký của MoMo, ghi rõ trong README.

**US-1.3** [MUST] · Backend · M1
*Là analyst, tôi muốn hệ thống luôn có traffic bình thường, để dashboard luôn "sống" và agent phải phân biệt được bình thường với bất thường.*
- Script sinh khoảng 500 người dùng, 20 merchant (tên giả), seed cố định.
- Traffic nền chạy liên tục theo nhịp ngày/đêm; tắt bật được bằng biến môi trường.

**US-1.4** [MUST] · Backend + Tech Lead · M1
*Là analyst, tôi muốn có danh sách tài sản (SBOM) của MoMo thu nhỏ, để biết lỗ hổng nào ảnh hưởng mình.*
- File SBOM khai báo: app Android/iOS, API gateway, backend, trang thanh toán web (payUrl), kèm thư viện và phiên bản; mỗi tài sản có cờ `internet_facing`, `payment_flow`.
- Có ít nhất 3 phiên bản trùng CVE thật trong CISA KEV, **chỉ khai báo**, server thật vẫn chạy bản đã vá.

### E2. Mô phỏng tấn công

**US-2.1** [MUST] · Backend · M1
*Là giám khảo, tôi muốn bấm nút "Mô phỏng tấn công" và chọn kịch bản, để thấy hệ thống phản ứng thế nào.*
- 4 kịch bản: (a) dò mật khẩu hàng loạt, (b) giả mạo IPN, (c) dò ID đơn hàng qua API, (d) đăng nhập từ máy giả lập rồi đổi người thụ hưởng và chuyển tiền.
- Mỗi kịch bản chạy xong trong dưới 30 giây; mỗi dòng log tấn công có nhãn ẩn `attack_id` mà agent không đọc được.
- Mỗi tài khoản giới hạn 10 lần bấm mỗi giờ.

**US-2.2** [MUST] · Backend + Security Reviewer · M1
*Là BTC, tôi muốn chắc rằng bộ mô phỏng không thể dùng để tấn công hệ thống khác.*
- Không có ô nhập mục tiêu; đích được cố định trong code vào địa chỉ nội bộ của MoMo thu nhỏ.
- Test tự động xác nhận không có request nào đi ra ngoài mạng nội bộ docker.

### E3. Threat Intel Agent

**US-3.1** [MUST] · AI Engineer · M1
*Là analyst, tôi muốn thấy lỗ hổng mới nhất từ nguồn uy tín, tóm tắt tiếng Việt, để không phải đọc tiếng Anh dài.*
- Đồng bộ CISA KEV và OSV mỗi giờ vào DB; có snapshot trong repo dùng khi nguồn lỗi.
- Mỗi lỗ hổng có: mã CVE, sản phẩm, phiên bản, CVSS, đã bị khai thác chưa (KEV), tóm tắt tiếng Việt dưới 60 từ, link nguồn.
- Given 20 CVE mẫu, Then QA kiểm tay: 100% mã CVE, phiên bản khớp nguồn; tóm tắt không bịa thông tin ngoài nguồn.
- **Phần AI:** với advisory chỉ có văn bản (không có trường phiên bản), agent trích được sản phẩm và khoảng phiên bản bị ảnh hưởng. Given 15 advisory văn bản có đáp án, Then trích đúng ≥ 13/15.

**US-3.2** [COULD] · AI Engineer · sau M2
*Thêm NVD, GitHub Advisory, cảnh báo NCSC, tin trojan ngân hàng.*

### E4. Exposure Agent

**US-4.1** [MUST] · AI Engineer · M1
*Là analyst, tôi muốn biết lỗ hổng nào đánh trúng tài sản của mình và phải vá trước ngày nào, để ưu tiên đúng việc.*
- So khớp lỗ hổng với SBOM theo tên gói và khoảng phiên bản (logic tất định, không dùng LLM cho việc so khớp).
- Điểm ưu tiên gộp 4 yếu tố: CVSS, có trong KEV, `internet_facing`, `payment_flow`; công thức ghi trong `docs/architecture.md`.
- Mỗi phát hiện có đồng hồ hạn vá: 30 ngày với lỗ hổng nghiêm trọng hoặc cao, 7 ngày nếu có trong KEV (đều là giả định của đội; bản đầu của kế hoạch dẫn PCI DSS 6.3.3, đã gỡ ngày 24/11/2026 vì chưa xác minh được văn bản gốc).
- Given SBOM có 3 phiên bản dính CVE, Then cả 3 được phát hiện, không có phát hiện sai trên các gói còn lại.
- **Phần AI:** mỗi phát hiện có hướng xử lý tiếng Việt cụ thể: nâng lên phiên bản nào, nếu chưa nâng được thì giảm thiểu tạm thế nào, và vì sao tài sản này quan trọng với luồng thanh toán.

**US-4.2** [MUST] · AI Engineer + Frontend · M2
*Là giám khảo, tôi muốn dán hoặc tải file phụ thuộc của dự án mình lên, để thấy sản phẩm phân tích dữ liệu thật chứ không chỉ dữ liệu mẫu.*
- Hỗ trợ `package.json`, `package-lock.json`, `requirements.txt`, `pom.xml`, `go.mod`; file tối đa 1 MB.
- Given một file `package.json` có thư viện dính CVE đã biết, When tải lên, Then trong dưới 60 giây có danh sách lỗ hổng đánh trúng, điểm ưu tiên, hạn vá và hướng xử lý.
- File lạ hoặc sai định dạng: báo lỗi rõ ràng bằng tiếng Việt, không treo.
- File tải lên chỉ nằm trong workspace của người tải, xóa khi workspace hết hạn.

### E5. Log Anomaly Agent

**US-5.1** [MUST] · AI Engineer · M1
*Là analyst, tôi muốn agent phát hiện tấn công trong log trong vài giây, kèm bằng chứng, để tôi tin và hành động được.*
- Hai tầng: rule thống kê lọc trước (tần suất, ngưỡng), LLM chỉ phân loại sự kiện đáng ngờ.
- Mỗi phát hiện có: loại tấn công, kỹ thuật MITRE ATT&CK, mức độ, danh sách dòng log làm bằng chứng (id thật trong DB), giải thích tiếng Việt.
- Given chạy kịch bản tấn công, When log xuất hiện, Then phát hiện hiện trên dashboard trong dưới 15 giây.
- Given 30 phút traffic nền không có tấn công, Then không quá 2 cảnh báo sai.

**US-5.2** [MUST] · AI Engineer + QA · M2
*Là giám khảo, tôi muốn thấy con số độ chính xác, để biết agent không chỉ chạy được trong demo.*
- Bộ đánh giá: file log cố định khoảng 50.000 dòng, khoảng 2% tấn công, có ca khó (người thật quên mật khẩu, merchant gửi lại IPN hợp lệ).
- Script `make eval` in ra precision, recall cho từng loại tấn công và thời gian phát hiện trung bình.
- Mục tiêu (PO chốt lại 23/11: "báo thừa còn hơn bỏ sót"): recall ≥ 0,95 và precision ≥ 0,80 trên tổng thể. Mục tiêu ban đầu là precision ≥ 0,90, recall ≥ 0,85. Không đạt thì báo PO trước khi chỉnh, không chỉnh bộ dữ liệu cho đẹp số.
- **Chứng minh AI là lõi:** cùng bộ dữ liệu, chạy 2 cấu hình "chỉ rule thống kê" và "rule + agent". Bảng so sánh precision, recall, đặc biệt trên ca khó, đưa thẳng vào slide. Nếu agent không hơn rule thì báo PO ngay.

**US-5.3** [MUST] · AI Engineer + Frontend · M2
*Là giám khảo, tôi muốn dán hoặc tải file log của mình lên, để thấy agent phân tích log thật.*
- Hỗ trợ JSON lines, log truy cập Nginx/Apache, CSV có dòng tiêu đề; tối đa 5 MB hoặc 20.000 dòng.
- Với định dạng chưa biết, agent tự nhận diện các trường (thời gian, IP, người dùng, endpoint, kết quả) và hiện cho người dùng xác nhận trước khi phân tích.
- Given file log Nginx mẫu có dò mật khẩu, When tải lên, Then trong dưới 2 phút có phát hiện kèm dòng log làm bằng chứng.

### E6. Orchestrator và sự cố

**US-6.1** [MUST] · AI Engineer · M1
*Là analyst, tôi muốn các phát hiện liên quan được gộp thành một sự cố có dòng thời gian, để không bị ngợp cảnh báo.*
- Gộp phát hiện cùng IP, tài khoản hoặc merchant trong cửa sổ 10 phút thành một `Incident`.
- Sự cố có: dòng thời gian, điểm rủi ro 0–100, tài khoản và merchant bị ảnh hưởng, lỗ hổng liên quan (nếu có), tóm tắt tiếng Việt.

**US-6.2** [MUST] · AI Engineer · M2
*Là trưởng nhóm ATTT, tôi muốn Orchestrator đề xuất hành động cụ thể kèm lý do, để tôi chỉ cần duyệt.*
- Mỗi sự cố có 1–3 `ActionProposal` thuộc tập cố định: chặn IP, khóa tạm tài khoản, vô hiệu phiên, gửi cảnh báo người dùng, báo merchant.
- Mỗi đề xuất có lý do và trỏ tới bằng chứng. Agent **không tự thực thi** đề xuất nào.

**US-6.3** [COULD] · sau M2 · *Chat hỏi đáp về sự cố ("vì sao chặn IP này?").*

### E7. Luồng duyệt và phản ứng

**US-7.1** [MUST] · Frontend + Backend · M2
*Là trưởng nhóm ATTT, tôi muốn duyệt hoặc từ chối đề xuất, và khi duyệt thì hệ thống làm thật.*
- Given đề xuất "chặn IP", When bấm Duyệt, Then MoMo thu nhỏ chặn IP đó (request tiếp theo từ IP trả 403) trong dưới 5 giây.
- Bấm Từ chối phải nhập lý do.
- Mọi lần duyệt/từ chối ghi `AuditEntry`: ai, lúc nào, đề xuất nào, bằng chứng nào. Nhật ký không sửa, không xóa được qua giao diện.

**US-7.2** [MUST] · Frontend · M2
*Là người dùng ví, tôi muốn nhận cảnh báo khi tài khoản có dấu hiệu bị chiếm, để kịp đổi mật khẩu.*
- Given đề xuất "gửi cảnh báo người dùng" được duyệt, Then tài khoản đó thấy thông báo trong app ví demo, nội dung tiếng Việt dễ hiểu, không lộ chi tiết kỹ thuật.

**US-7.3** [MUST] · Backend · M1
*Là giám khảo, tôi muốn bấm "Đặt lại demo" để đưa hệ thống về trạng thái đầu.*
- Xóa sự cố, đề xuất, chặn IP do phiên demo tạo; giữ nguyên dữ liệu nền và lỗ hổng; xong trong dưới 10 giây.

### E8. Rule Coverage Agent

**US-8.1** [COULD] · AI Engineer · chỉ khi M2 xong sớm
*Là analyst, tôi muốn biết kỹ thuật tấn công liên quan đã có rule phát hiện chưa, để biết chỗ hổng trong giám sát.*
- Kho rule YAML theo định dạng Sigma; mỗi rule gắn kỹ thuật ATT&CK.
- Với mỗi lỗ hổng đánh trúng và mỗi sự cố, hiện "đã có rule X" hoặc "chưa có rule".
- Dashboard hiện tỷ lệ phủ: số kỹ thuật liên quan tuần này có rule / tổng số.

**US-8.2** [COULD] · AI Engineer · sau M2
*Agent soạn rule Sigma mới, chạy thử trên bộ log đánh giá, báo tỷ lệ báo sai; rule chỉ vào kho sau khi được duyệt.*

### E9. Compliance và báo cáo

**US-9.1** [COULD] · AI Engineer · chỉ khi M2 xong sớm
*Là trưởng nhóm ATTT, tôi muốn xuất báo cáo sự cố, để dùng làm bằng chứng khi rà soát và kiểm toán.* (Bản đầu yêu cầu gắn điều khoản PCI DSS; đã bỏ ngày 24/11/2026 vì chưa xác minh được văn bản gốc.)
- Xuất PDF hoặc Markdown: tóm tắt, dòng thời gian, bằng chứng, hành động đã duyệt, nhật ký kiểm toán.
- Nội dung điều khoản chỉ dùng câu đã có nguồn trong tài liệu phương án, không bịa.

### E10. Dashboard

**US-10.1** [MUST] · Frontend · M1
*Là giám khảo, tôi muốn trong 1 màn hình thấy tình hình an ninh tổng quan, để hiểu sản phẩm ngay.*
- Màn tổng quan: số lỗ hổng đánh trúng, sự cố đang mở, đề xuất chờ duyệt, tỷ lệ phủ rule (khi có E8).
- Các màn: Lỗ hổng, Tài sản, Sự cố (chi tiết + dòng thời gian), Chờ duyệt, Nhật ký.
- Phát hiện mới tự hiện qua SSE, không cần tải lại trang.
- Chạy tốt trên Chrome desktop 1366px trở lên; tiếng Việt đầy đủ.

### E12. API công khai

**US-12.1** [MUST] · Backend + AI Engineer · M2
*Là kỹ sư hệ thống của một merchant hay một đội ATTT, tôi muốn đẩy log và SBOM vào qua API, để hệ thống thật của tôi dùng được SecOps Agents mà không cần mở giao diện.*
- Mỗi workspace có API key, tạo và thu hồi được trong giao diện.
- Endpoint: `POST /api/v1/logs` (tối đa 1.000 dòng mỗi lần), `POST /api/v1/sbom`, `GET /api/v1/incidents`, `GET /api/v1/findings`.
- Có trang tài liệu API (OpenAPI/Swagger) và ví dụ `curl` chạy được ngay trong PDF hướng dẫn.
- Log gửi qua API đi đúng luồng như log của MoMo thu nhỏ: sự cố hiện trên dashboard của workspace đó trong dưới 15 giây.
- Sai hoặc thiếu API key trả 401; vượt 60 request mỗi phút trả 429.

### E11. Sản phẩm nộp bài

**US-11.1** [MUST] · Tech Writer + DevOps · M3 (03/12, nộp trước 12:00)
- **PDF hướng dẫn:** đúng 1 trang A4, có link, tài khoản test, 5 bước thử.
- **Source .zip + README:** giải nén trên máy sạch, `cp .env.example .env` rồi `docker compose up` là chạy; README có đủ các mục thể lệ yêu cầu: cách chạy; công nghệ; **Tài sản có sẵn** (thư viện, mã nguồn mở kèm giấy phép, bộ rule CRS/Sigma nếu dùng); **nguồn dữ liệu** (CISA KEV, OSV: công khai; người dùng và log: dữ liệu giả do đội sinh; file giám khảo tải lên: chỉ dùng để phân tích, xóa khi workspace hết hạn); **công cụ AI đã dùng** (Claude Code để viết code, model NVIDIA trong sản phẩm); không có secret.
- **Slide PDF:** tối đa 10 trang theo khung trong kế hoạch thực thi, số đo lấy từ `make eval` thật.
- **Video MP4:** dưới 2 phút 50 giây, quay trên bản online, có phụ đề.

## 6. Yêu cầu phi chức năng

| Mã | Yêu cầu | Cách kiểm |
|---|---|---|
| NFR-1 | Hệ thống online 24/7 từ lúc nộp đến hết TechDay 11/12 (thể lệ Điều 10.4), không bắt giám khảo chờ server thức dậy | UptimeRobot (hoặc cron-job.org) gọi `/health` mỗi 10 phút để Render không ngủ, đồng thời báo về điện thoại khi lỗi |
| NFR-2 | 5 giám khảo dùng cùng lúc không lỗi (giới hạn bởi 40 request/phút của NVIDIA, mục 10) | Test tải bằng k6 hoặc Locust |
| NFR-3 | Không vượt giới hạn API NVIDIA; khi bị 429 hệ thống vẫn chạy | Hàng đợi LLM chung tối đa 30 request/phút, thử lại có backoff, cache; bị chặn thì chỉ chạy tầng rule và hiện "AI đang bận, kết quả sẽ cập nhật" |
| NFR-4 | Không secret trong repo, không dữ liệu thật của MoMo hay người thật | gitleaks trong CI; Security Reviewer rà |
| NFR-5 | Mọi kết luận của agent có bằng chứng truy được | QA lấy mẫu 20 kết luận, 100% có link bằng chứng tồn tại |
| NFR-6 | Dựng lại toàn bộ trên tài khoản Render/Vercel mới trong dưới 15 phút (có `render.yaml`) | DevOps diễn tập 1 lần trước M2 |
| NFR-7 | Không phụ thuộc máy local của đội: mọi thành phần (web, agent, DB, cron đồng bộ lỗ hổng) chạy trên Render/Vercel; LLM qua API NVIDIA | QA tắt hết máy của đội, chạy UAT từ một mạng khác |
| NFR-8 | Workspace của các giám khảo tách biệt hoàn toàn | Test tự động: dữ liệu workspace A không đọc được từ workspace B, kể cả qua API |

## 7. Kế hoạch test (QA)

| Lớp test | Công cụ | Khi nào chạy | Ngưỡng |
|---|---|---|---|
| Unit test | pytest, vitest | Mỗi PR | Logic tất định (so khớp SBOM, điểm ưu tiên, kiểm chữ ký IPN, gộp sự cố) phủ ≥ 80% |
| Contract test | Pydantic / JSON Schema | Mỗi PR | 100% output agent đúng schema |
| Test agent | Bộ case cố định + `make eval` | Mỗi PR chạm `agents/` | Precision/recall không giảm quá 0,02 so với lần trước |
| E2E | Playwright | Mỗi lần deploy | 4 kịch bản demo chạy trọn từ bấm nút đến cảnh báo người dùng |
| Smoke test bản online | Script curl + Playwright | Sau mỗi deploy | Đăng nhập, dashboard, 1 kịch bản tấn công |
| Test tải | k6 / Locust | M2 | NFR-2 |
| Rà bảo mật | Checklist R9 | M1, M2 | Không lỗi Critical/High |
| UAT | Anh đóng vai giám khảo | M1, M2, M3 | Anh tự chạy hết kịch bản theo PDF hướng dẫn mà không cần hỏi |

QA ghi kết quả mỗi mốc vào `tests/reports/test-report-mx.md`: story nào PASS/FAIL, bằng chứng, lỗi còn mở.

## 8. Cổng nghiệm thu theo mốc

| Mốc | Ngày | Story phải PASS | Người nghiệm thu | Nếu không đạt |
|---|---|---|---|---|
| **M0** Khởi động | 24/11 | US-0.1, 0.2 | Tech Lead, anh xem | Lùi việc E1 một ngày |
| **M1** Bản nộp được | 28/11 (nộp thử lên BTC) | US-0.3, 0.4; toàn bộ MUST của E1, E2, E3; US-4.1, 5.1, 6.1, 7.3, 10.1 | Anh (UAT) | Dừng việc mới, cả team sửa luồng chính; cắt kịch bản tấn công còn 2 |
| **M2** Chốt tính năng | 01/12 | US-4.2, 5.2, 5.3, 6.2, 7.1, 7.2, 12.1; SHOULD nếu kịp; NFR-1 đến 8 | Anh (UAT) | Cắt SHOULD trước; nếu vẫn trễ thì giữ US-4.2 và 5.3, lùi E12 xuống chỉ còn `POST /api/v1/logs` |
| **M3** Nộp bài | 03/12 trước 12:00 | US-11.1 | Anh duyệt từng file trước khi nộp | Bản M1 đã nộp ngày 28/11 vẫn là bài hợp lệ |
| **M4** Khóa bản | từ 00:00 04/12 | Tắt auto-deploy, gắn tag `v1.0`, không đổi code đến hết 11/12 | DevOps, anh xem | |

Sau M2 chỉ sửa lỗi, không thêm tính năng. **Sau 23:59 ngày 03/12 không được sửa code, slide hay bản đang chạy ở link đã nộp** (thể lệ Điều 10.5, 31.4); chỉ được giữ cho nó chạy (khởi động lại service, gia hạn ping).

## 9. Cần anh confirm trước khi triển khai

- [x] **Mô hình role** ở mục 2 *(PO cho triển khai 23/11; đã tạo `.claude/agents/*.md` cho 9 role)* (10 role, anh là PO) có ổn không, có cần thêm hay gộp role nào.
- [x] **Phạm vi MUST/SHOULD/COULD** ở mục 5, đặc biệt: Rule Coverage để SHOULD, soạn rule tự động để COULD.
- [x] **Thay đổi theo yêu cầu BTC (mục 0):** *(đã làm; riêng workspace dùng thử thì PO bỏ, thay bằng tài khoản cấp sẵn)* nâng "giám khảo tải file phụ thuộc và log của mình" lên MUST, thêm API công khai, thêm workspace dùng thử tự tạo. Phần này làm khối việc tuần 2 tăng; để bù, em đề xuất giữ Rule Coverage ở mức tối thiểu.
- [x] **Ngưỡng nghiệm thu** của agent: recall ≥ 0,95, precision ≥ 0,80 (PO chốt lại 23/11, thay cho precision ≥ 0,90 và recall ≥ 0,85), phát hiện trong dưới 15 giây. Mốc 15 giây hiện **đạt một phần**: đo bằng mô hình thật ngày 25/11/2026 được 2,1–22,6 giây, trung vị 11,0 giây, 9/11 kịch bản dưới 15 giây (`eval/results/latency-nvidia.md`).
- [x] **Chi phí:** không trả tiền. Deploy free tier (mục 10), LLM dùng API key free của NVIDIA. *(anh đã trả lời 23/11)*
- [ ] **Tài khoản free tier:** anh tạo tài khoản Render và Vercel bằng GitHub (không cần thẻ), em hướng dẫn từng bước khi tới M0.
- [x] **Cho em chạy thử thật:** *(PO cấp key NVIDIA 23/11; lưu trong `.env`, không commit. Nên đổi key vì key đã từng nằm trong `.env.example` và trong chat)* mở mạng tới NVIDIA, CISA, OSV và thêm API key làm secret (mục 11).
- [ ] **GitHub repo:** anh tạo repo trống rồi báo em tên để em gắn vào (em không tự tạo repo được).
- [ ] **MoMo sandbox:** *(đang dùng IPN giả lập đúng định dạng và cách ký của MoMo, ADR-6)* anh hoặc đội đăng ký tài khoản developer, hay dùng IPN giả lập ngay từ đầu.
- [x] **Đội 2 người.** *(anh đã trả lời 23/11)*
- [ ] **4 việc theo thể lệ (mục 12):** xác nhận cả 2 đủ điều kiện dự thi, chọn Trưởng nhóm, đăng ký đội trước 27/11, gửi 3 câu hỏi cho BTC trước 27/11.
- [ ] **Đổi tên sản phẩm** để không dùng nhãn hiệu MoMo trong tên.
- [x] **Hạn nộp:** 23:59:59 ngày 03/12/2026, theo thể lệ. *(23/11)*
- [ ] **Ai là người thứ hai** (để chia việc ở mục 2b).

Anh trả lời từng mục (hoặc "ok hết") là em bắt đầu từ M0: dựng repo, tạo các file `.claude/agents/*.md` cho từng role, và schema chung.

## 10. Hạ tầng miễn phí và giới hạn API NVIDIA

Chưa có VPS và không trả phí, nên hệ thống chạy trên free tier. Điều kiện của từng dịch vụ (đã kiểm ngày 23/11/2026, nguồn ở cuối mục):

| Thành phần | Dịch vụ | Giới hạn free | Cách xử lý |
|---|---|---|---|
| Dashboard | **Vercel Hobby** | Không cần thẻ; dùng phi thương mại | Next.js deploy thẳng từ GitHub |
| Backend + agent + MoMo thu nhỏ + tác vụ nền | **Render free web service** | Không cần thẻ; 512 MB RAM, 0,1 CPU; ngủ sau 15 phút không có truy cập, thức dậy mất khoảng 1 phút; 750 giờ mỗi tháng cho cả workspace | **Gộp tất cả vào một service** (một tháng 24/7 khoảng 720 giờ, chỉ đủ cho một service). Tác vụ nền (đồng bộ lỗ hổng, traffic nền) chạy trong cùng tiến trình bằng APScheduler. Ping `/health` mỗi 10 phút để không ngủ |
| Database | **Render Postgres free** | 1 GB, hết hạn sau 30 ngày (rồi 14 ngày ân hạn) | Tạo ngày 24/11 thì hết hạn khoảng 24/12, đủ qua TechDay. Xóa log cũ hơn 3 ngày để dưới 1 GB |
| LLM | **NVIDIA API (build.nvidia.com), chuẩn OpenAI** | Nhiều người dùng báo khoảng **40 request/phút** và lỗi 429 khi dồn; NVIDIA chưa công bố chính thức, chưa rõ có trần theo ngày không | Một hàng đợi LLM chung, tối đa 30 request/phút; rule lọc trước nên mỗi kịch bản tấn công chỉ tốn 3–8 lần gọi; cache tóm tắt CVE; gom nhiều dòng log vào một lần gọi |
| Giám sát | UptimeRobot hoặc cron-job.org free | | Giữ Render thức và báo lỗi |

**Hệ quả cần chấp nhận:** RAM 512 MB không chạy nổi traffic nền dày, nên traffic nền giảm còn vài sự kiện mỗi giây; bộ đánh giá 50.000 dòng chạy offline bằng `make eval` (trên máy hoặc trong môi trường của Claude), không chạy trên Render. Tên miền dùng tên miễn phí `*.onrender.com`, `*.vercel.app`.

**Chọn model NVIDIA:** mỗi agent gọi qua một lớp `llm_client` chuẩn OpenAI, đổi model bằng biến môi trường.
**Đã chốt 23/11:** `nvidia/nemotron-3.5-lightning-30b-a3b`, tắt chế độ suy nghĩ (`LLM_EXTRA_BODY`), khoảng 1–6 giây mỗi lần gọi. `meta/llama-3.3-70b-instruct` đã bị gỡ (410). Đã thử glm-5.3-flash, gemma-4-31b, mistral-large-4: trả JSON được nhưng mất 40–85 giây mỗi lần, không đạt mục tiêu phát hiện dưới 15 giây.

**Phương án dự phòng nếu Render không ổn:** Google Cloud Run hoặc Oracle Cloud Always Free (đều cần thẻ tín dụng). Không dùng máy của đội làm server vì trái yêu cầu BTC.

Nguồn: [Render, Platforms with a real free tier 2026](https://render.com/articles/platforms-with-a-real-free-tier-for-developers-in-2026), [SnapDeploy, State of free hosting (kiểm 09/2026)](https://snapdeploy.dev/state-of-free-hosting), [NVIDIA forum, NIM rate limits for multi-agent testing](https://forums.developer.nvidia.com/t/request-for-guidance-on-nvidia-nim-rate-limits-for-multi-agent-testing/373380).

## 11. Test end-to-end đến bước cuối

Mục tiêu: Claude tự chạy được toàn bộ luồng, từ lúc giám khảo bấm "Dùng thử" đến lúc người dùng ví nhận cảnh báo, và anh xem được bằng chứng.

**Ba tầng chạy thử**

| Tầng | Chạy ở đâu | LLM | Dùng để |
|---|---|---|---|
| T1 · Local giả lập | Môi trường cloud của Claude, `docker compose up` (Postgres + backend + dashboard) | **LLM giả** trả lời theo kịch bản cố định | Test luồng, giao diện, schema mỗi PR; không tốn quota NVIDIA |
| T2 · Local thật | Như T1 | **NVIDIA thật** | Chạy `make eval`, đo precision/recall, thử model |
| T3 · Online | Render + Vercel | NVIDIA thật | Smoke test sau mỗi deploy, UAT, quay video |

LLM giả chỉ dùng để kiểm luồng code. Mọi con số đưa vào slide phải lấy từ T2 hoặc T3 với NVIDIA thật.

**Kịch bản E2E chính (Playwright, chạy ở cả T1 và T3)**

1. Mở trang chủ, đăng nhập tài khoản được cấp → dashboard có tài sản và lỗ hổng mẫu. *(đổi 23/11, trước là bấm "Dùng thử")*
2. Mở tab Lỗ hổng → có ít nhất 1 lỗ hổng đánh trúng cổng thanh toán, có đồng hồ hạn vá.
3. Bấm "Mô phỏng tấn công" → "Đăng nhập máy giả lập rồi đổi người thụ hưởng".
4. Trong 30 giây có sự cố mới, mức rủi ro ≥ 70, có dòng log làm bằng chứng và tài khoản bị ảnh hưởng.
5. Mở sự cố → có đề xuất "khóa tạm tài khoản" và "gửi cảnh báo người dùng" kèm lý do.
6. Bấm Duyệt cả hai → nhật ký duyệt có 2 dòng; đăng nhập tài khoản ví đó → bị chặn và thấy cảnh báo tiếng Việt.
7. Tải lên `package.json` mẫu có thư viện dính CVE → có phát hiện và hướng xử lý.
8. Tải lên file log Nginx mẫu có dò mật khẩu → có phát hiện.
9. Gọi `POST /api/v1/logs` bằng API key của workspace → sự cố hiện trên dashboard.
10. Bấm "Đặt lại demo" → workspace về trạng thái đầu.
11. Mở workspace thứ hai → không thấy dữ liệu của workspace thứ nhất. *(Khi đã tắt dùng thử, bước này kiểm bằng test tự động `test_workspace_isolation`.)*

Lặp 3 kịch bản tấn công còn lại ở bước 3–6. Mỗi lần chạy lưu video Playwright, ảnh chụp từng bước và log vào `tests/reports/test-report-mx.md` để anh xem lại mà không cần tự bấm.

**(Đã giải quyết 23/11: chạy trên máy của PO, có mạng tới NVIDIA, OSV, GitHub; CISA chặn bot nên KEV lấy qua bản sao chính thức `github.com/cisagov/kev-data`.)** Ghi chú cũ, **điều kiện để em chạy được T2 và kiểm T3 từ môi trường của em:** hiện môi trường cloud của em bị chặn mạng tới `integrate.api.nvidia.com`, `www.cisa.gov`, `api.osv.dev` và `api.render.com` (đã thử ngày 23/11, bị proxy trả 403). Anh cần tạo cloud environment cho project, thêm các domain này vào Allowed domains, và thêm API key NVIDIA làm biến môi trường secret (không dán key vào chat). Hướng dẫn: [Cloud environments, Network access](https://code.claude.com/docs/en/cloud-environments#network-access). Khi chưa mở, em vẫn làm và test được T1, còn T2, T3 chờ anh mở.

## 12. Đối chiếu thể lệ cuộc thi (bản 1.0, 13/11/2026)

**Kết luận:** sản phẩm và hồ sơ nộp trong plan **đạt yêu cầu về nội dung**, nhưng plan cũ **sai hạn nộp**: thể lệ ghi 23:59:59 ngày 03/12/2026, plan cũ nhắm 07/12. Bản này đã dồn lịch. Có thêm 4 việc anh phải làm ngoài phần code.

| Điều | Thể lệ yêu cầu | Plan | Xử lý |
|---|---|---|---|
| 4, 5 | Sinh viên 18–23 tuổi, quốc tịch Việt Nam; không làm việc cho MoMo dưới bất kỳ hình thức nào (kể cả thực tập, cộng tác viên) | Chưa kiểm | **Anh xác nhận** cả 2 người đủ điều kiện |
| 6 | Đội 2–3 người, có 1 Trưởng nhóm; tên đội không vi phạm nhãn hiệu | Đạt (2 người) | **Anh chọn Trưởng nhóm**. Tên sản phẩm "MoMo SecOps Agents" có chữ MoMo: em đề xuất đổi thành tên riêng, ví dụ "SecOps Agents for e-wallet", và chỉ nói "thiết kế cho MoMo" trong slide |
| 7 | **Đăng ký đội trước 23:59:59 ngày 27/11/2026** trên techday.momo.vn | Chưa có | **Trưởng nhóm đăng ký ngay**, chậm nhất 25/11 để còn thời gian sửa nếu bị báo không hợp lệ |
| 10.1 | **Hạn nộp 23:59:59 ngày 03/12/2026**, nộp muộn không chấm | Sai (07/12) | Đã sửa: M1 28/11, M2 01/12, nộp cuối 03/12 trước 12:00 |
| 10.3 | Nộp nhiều lần được, BTC chấm bản gần nhất trước hạn | Chưa dùng | **Nộp thử bản M1 ngày 28/11** để có bài hợp lệ phòng sự cố |
| 10.4 | BTC truy cập, dùng được sản phẩm và sản phẩm phải chạy **đến hết ngày TechDay 11/12** | Đạt một phần | Render Postgres tạo 24/11 hết hạn khoảng 24/12, đủ. Ping giữ Render thức đến 11/12; kiểm quota 750 giờ/tháng không hết trước 11/12 |
| 10.5, 31.4 | Sau hạn **không được sửa code, slide, hay cập nhật bản đang chạy** ở link đã nộp | Sai (plan cũ còn sửa lỗi 08–10/12) | Thêm M4 khóa bản: tắt auto-deploy, tag `v1.0`, file .zip đúng bằng tag đó. Dữ liệu lỗ hổng vẫn tự đồng bộ vì đó là tính năng, không phải sửa code; **em đề xuất hỏi BTC để chắc** |
| 12.1 | Mô hình AI được phép do đề thi quy định | Brief không cấm | Hỏi BTC kèm câu hỏi ở dòng dưới |
| 12.2, 28.3 | Dùng thư viện, model, dataset có sẵn nếu có quyền hợp pháp; tuân thủ giấy phép mã nguồn mở | Đạt | README liệt kê giấy phép. **Cần kiểm điều khoản API free của NVIDIA** có cho dùng trong sản phẩm dự thi công khai không |
| 12.4 | README ghi rõ dữ liệu cá nhân, dữ liệu doanh nghiệp: nguồn, phạm vi, căn cứ | Đạt một phần | Đã thêm vào US-11.1: dữ liệu giả, nguồn công khai, file tải lên bị xóa khi hết hạn. Không dùng dữ liệu thật của MoMo |
| 12.5, 28.1, 31.1, 31.7 | Không nộp sản phẩm làm trước cuộc thi; Tài sản có sẵn phải khai trong README, không khai thì coi như làm trong cuộc thi | Đạt | Repo mới tạo sau 20/11; README có mục Tài sản có sẵn |
| 13 | Câu hỏi làm rõ đề gửi techday@mservice.com.vn **trước 23:59:59 ngày 27/11** | Chưa có | **Anh gửi 3 câu hỏi** ở cuối mục này |
| 15.3, 19.2 | Vào chung kết thì **đủ thành viên có mặt trực tiếp tại TP.HCM ngày 11/12**, tự trả chi phí; thuyết trình dựa trên bài đã nộp | Đạt (2b) | Cả 2 người phải đi; slide nộp ngày 03/12 là slide thuyết trình |
| 18 | Chấm theo 3 tiêu chí: **Sáng tạo**; **Chất lượng và mức độ hoàn thiện** (chạy ổn định, người dùng trải nghiệm trực tiếp, hoàn thiện tính năng và trải nghiệm); **Tiềm năng tác động** (mở rộng quy mô lớn, số người hưởng lợi) | Đạt một phần | Xem bảng dưới |
| 28.4 | Khai báo công cụ AI đã dùng | Đạt | README ghi Claude Code và model NVIDIA |
| 28.6, 31.3 | Không chia sẻ mã nguồn cho đội khác trong thời gian thi | Chưa nêu | GitHub repo để **private** đến hết 11/12 |
| 31.2 | Người ngoài đội không trực tiếp xây sản phẩm | Cần lưu ý | Claude Code là công cụ AI, được khai báo theo 28.4. Nhưng cả 2 người phải hiểu kiến trúc và code để trả lời giám khảo; em sẽ viết `docs/architecture.md` và tập hỏi đáp với anh |
| 31.5 | Cấm tấn công hệ thống của BTC hoặc đội khác | Đạt (US-2.2) | Bộ mô phỏng chỉ bắn vào MoMo thu nhỏ của đội; **kịch bản giả mạo IPN chỉ bắn vào shop của đội, không bao giờ gửi tới MoMo sandbox** |

**Ba tiêu chí chấm và chỗ plan cần mạnh hơn**

| Tiêu chí | Plan đang có | Rủi ro | Bổ sung |
|---|---|---|---|
| Sáng tạo | Multi-agent cho vận hành an ninh, hạn vá theo mức độ và KEV, con người duyệt, nối với cảnh báo người dùng | Giám khảo thấy giống công cụ SOC sẵn có | Slide 1–3 nhấn điểm khác: agent tự đọc dữ liệu lạ của người dùng, đi đến tận cảnh báo cho người dùng ví |
| Chất lượng và hoàn thiện | E2E 11 bước, tài khoản dùng thử tự tạo | **Free tier**: Render 0,1 CPU, NVIDIA 40 request/phút; ít nhất 3 giám khảo chấm độc lập (Điều 19.1) có thể dùng cùng lúc | Ưu tiên ổn định hơn số tính năng: cắt Rule Coverage và Compliance xuống COULD; test tải 5 người cùng lúc; mọi màn có trạng thái chờ và thông báo lỗi tiếng Việt |
| Tiềm năng tác động | Bối cảnh MoMo 30 triệu người dùng, khoảng 70 ngân hàng | Chưa có con số tác động | Slide 9: mỗi sự cố bắt sớm bảo vệ bao nhiêu tài khoản; cách mở rộng cho merchant và các ví khác qua API |

**3 câu hỏi gửi BTC trước 27/11** (email techday@mservice.com.vn):
1. Đội dùng API LLM bên thứ ba (NVIDIA) trong sản phẩm có được không?
2. Sau hạn nộp, sản phẩm tự đồng bộ dữ liệu lỗ hổng công khai mỗi giờ (không đổi code) có bị coi là "cập nhật sản phẩm" không?
3. Ngoài video tối đa 3 phút, slide tối đa 10 trang, PDF 1 trang và .zip có README, có giới hạn dung lượng file hay yêu cầu gì khác về định dạng không?

**Lịch mới (11 ngày, 23/11 đến 03/12)**

| Ngày | Claude Code (các role) | Anh và thành viên 2 | Kết quả cuối ngày |
|---|---|---|---|
| T2 23/11 | Chốt plan sau khi anh duyệt | Duyệt plan; tạo GitHub repo private | Plan được duyệt |
| T3 24/11 | Repo, schema, CI, deploy Render + Vercel, MoMo thu nhỏ bản đầu | Tạo tài khoản Render, Vercel; **đăng ký đội** | M0: push là lên online |
| T4 25/11 | Threat Intel, Exposure, sinh dữ liệu và traffic nền | Gửi 3 câu hỏi cho BTC | Lỗ hổng thật hiện trên dashboard |
| T5 26/11 | Log Anomaly, bộ mô phỏng 4 kịch bản, workspace dùng thử | Thành viên 2 gom file log, file phụ thuộc thật để thử | Bấm tấn công thì có cảnh báo |
| T6 27/11 | Orchestrator gộp sự cố, dashboard đủ màn, Đặt lại demo | Hạn chót đăng ký và hỏi BTC | Chạy trọn câu chuyện demo |
| T7 28/11 | Sửa lỗi, E2E trên bản online, README và PDF bản nháp | UAT; **nộp thử bản M1** | **M1** |
| CN 29/11 | Luồng duyệt thực thi thật, cảnh báo người dùng, tải file phụ thuộc | Thử như giám khảo | Duyệt là hệ thống làm |
| T2 30/11 | Tải file log, API công khai tối thiểu, bộ đánh giá, so "chỉ rule" và "có agent" | Thử với dữ liệu thật | Có số precision/recall |
| T3 01/12 | Test tải, sửa lỗi, đánh bóng giao diện | UAT | **M2: chốt tính năng** |
| T4 02/12 | Slide, kịch bản và phụ đề video, README, PDF bản cuối | Quay và dựng video; tập thuyết trình lần 1 | Đủ 4 file |
| T5 03/12 | Kiểm từng file, E2E lần cuối | **Nộp trước 12:00** | **M3: nộp bài** |
| 04–11/12 | Không đổi code; theo dõi uptime | Tập thuyết trình, chuẩn bị hỏi đáp; 08/12 xem kết quả | M4 khóa bản; 11/12 TechDay |

Nguồn: Thể lệ cuộc thi MoMo Tech Contest do anh gửi ngày 23/11/2026 (PDF 10 trang, phiên bản 1.0).

## 13. Tiến độ thực tế và thay đổi (cập nhật 23/11/2026)

**Quyết định mới của PO**
- Tên sản phẩm: **Hệ thống đa tác tử SecOps** (đổi ở `web/lib/brand.ts`).
- Bỏ "Dùng thử"; bắt buộc đăng nhập; workspace dùng lâu dài.
- Câu chữ giao diện theo giọng trang chính thức, tránh nói quá; được dùng cụm "đa tác tử".
- Video demo: chạy tự động bằng `QUAY-DEMO.bat` (phụ đề tiếng Việt, xuất MP4 khoảng 2 phút 44 giây vào `demo/output/`).

**Chạy trên máy:** `CHAY-DEMO.bat` (1 click: cài, build, bật server, mở trình duyệt tại http://127.0.0.1:8000).

| Mốc | Story | Trạng thái 23/11 |
|---|---|---|
| M0 | US-0.1 CI/CD | Có `ci.yml`, `render.yaml`, `Dockerfile`; **chưa chạy** vì chưa có repo GitHub, tài khoản Render/Vercel |
| M0 | US-0.2 Schema | Xong |
| M1 | US-0.3, 0.4, E1, E2, US-3.1, 4.1, 5.1, 6.1, 7.3, 10.1 | Xong ở local; US-3.1 phần trích bản tin bảo mật đạt 13/15 (đo lại 25/11/2026, mục tiêu 13/15) |
| M2 | US-4.2, 5.2, 5.3, 6.2, 7.1, 7.2, 12.1 | Xong ở local. US-5.2 với NVIDIA thật: precision 0,94, recall 1,00 (chỉ rule: 0,42) |
| M2 | SHOULD: US-8.1, 9.1 | Xong mức tối thiểu |
| sau M2 | COULD: US-8.2 tác tử soạn rule | Xong: soạn rule Sigma nháp, chạy thử trên log 24 giờ, chỉ vào kho khi trưởng nhóm duyệt |
| M2 | NFR-1, 6, 7 (online 24/7, dựng lại < 15 phút, không phụ thuộc máy đội) | **Chưa làm**: cần deploy |
| M2 | NFR-2 test tải | Đã chạy `tests/load_test.py`: 3 giám khảo 0 lỗi, sự cố sau TB 11,7 s (chậm nhất 19,7 s) |
| M3 | US-11.1 nộp bài | **Đã có bản nháp đủ 4 file** trong `submission/dist/` (`python submission/build.py`): PDF hướng dẫn 1 trang, slide 10 trang, video MP4, mã nguồn .zip. Link online điền khi đã deploy |

**Hạn theo thể lệ (mục 12):** đăng ký đội trước 27/11; gửi câu hỏi cho BTC trước 27/11; **nộp bài trước 23:59:59 ngày 03/12** (đội nhắm trước 12:00); sau hạn không sửa code, không cập nhật bản đang chạy.

**Đã làm theo mục 12:** tên sản phẩm không chứa chữ MoMo; hệ thống mục tiêu gọi là "ví mẫu"; README có mục Dữ liệu (12.4) và Tài sản có sẵn (12.5); câu chữ tránh nói quá.

**Việc còn lại theo thứ tự ưu tiên**
1. PO tạo repo GitHub + tài khoản Render, Vercel → deploy, chạy `make e2e` trên bản online (NFR-1, 6, 7; US-0.1). Yêu cầu BTC "không phụ thuộc máy local" chỉ đạt sau bước này.
2. PO đổi key NVIDIA.
3. ~~Quyết định cho phần trích bản tin bảo mật~~: đo lại 25/11/2026 bằng mô hình thật được 13/15, đạt mục tiêu.
4. Thu log và file phụ thuộc thật (thành viên 2) để kiểm agent ngoài bộ đánh giá nội bộ: prompt phân loại được chỉnh sau lần đo đầu nên có rủi ro khớp quá mức.
5. Test tải k6/Locust (NFR-2), chạy 30 phút traffic nền với NVIDIA thật (US-5.1).
6. PDF hướng dẫn, slide, đóng gói .zip (US-11.1).
7. Việc của người trong đội theo mục 12: xác nhận điều kiện dự thi, chọn Trưởng nhóm, đăng ký đội, gửi 3 câu hỏi cho BTC, để repo private, kiểm điều khoản API NVIDIA.

**Cập nhật 23/11 tối (theo yêu cầu PO trong ngày):** hàng "Chờ duyệt" gom 4 loại quyết định SecOps; tác tử soạn rule và đề xuất chỉnh ngưỡng; quyết định lỗ hổng (giao vá, đã vá, chấp nhận rủi ro có hạn); quy tắc nghiệp vụ ví theo Thông tư 23/2019 và QĐ 2345; luồng tạo thanh toán merchant theo mã mẫu chính thức của MoMo; nhiều API key; giao diện theo tinh thần TechDay, logo riêng. **Không** gắn logo MoMo vào sản phẩm (Điều 6 thể lệ về nhãn hiệu), trừ khi BTC cho phép bằng văn bản.
