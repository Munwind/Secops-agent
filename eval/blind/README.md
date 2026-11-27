# Bộ kiểm tra giữ lại (blind set)

`blind.jsonl` là bộ log thứ ba của Log Anomaly, dùng cho `eval/run_benchmark.py` (so sánh cấu hình tác tử).

## Nguồn gốc, nói thẳng

- Sinh bằng `eval/gen_blind.py`, tức **vẫn là bộ sinh của chính nhóm**. Người viết bộ sinh biết các rule có những loại nào và
  biết ngưỡng của chúng. Đây **không** phải bộ do bên độc lập soạn, và không phải log thật.
- Khác hai bộ cũ: seed mới (`90312026`), ngày khác (07/12/2026), 3.000 người dùng, tỷ lệ traffic nền khác, số vụ mỗi loại khác nhau,
  khoảng tham số rộng hơn (vd dò mật khẩu 3–60 lần, nhịp tới 10 phút, tối đa 12 IP), và vài biến thể chưa có ở hai bộ cũ
  (IPN đúng chữ ký nhưng lệch tiền, ATO chuyển nhiều lần nhỏ, dò mã giao dịch nhảy cóc, OTP đổi IP liên tục, cào API qua `/api/search`;
  ca khó: ví gia đình, VPN doanh nghiệp, mạng trường đại học, quản trị viên trực ca đêm).
- Sinh **một lần** ngày 25/11/2026, rồi đóng băng. Bộ sinh không được chỉnh sau khi đã xem kết quả đo.

## Cam kết khi dùng

- Không dùng bộ này để chỉnh rule, ngưỡng, playbook, prompt hay luật gộp của tác tử phản biện. Nếu sau này có chỉnh dựa trên lỗi
  thấy ở bộ này, bộ này mất tính "giữ lại" và phải ghi rõ điều đó cạnh mọi con số, giống cách README ghi cho bộ holdout.
- Không sinh lại file với tham số khác. Nếu cần bộ mới, tạo bộ khác với seed khác và ghi lại ở đây.
- Kiểm tra file chưa bị đổi: SHA-256 phải đúng như dưới (bộ đánh giá in 16 ký tự đầu trong báo cáo).

## Thông số

| Mục | Giá trị |
|---|---|
| File | `eval/blind/blind.jsonl` |
| SHA-256 | `6f3ce92e86caab313d53ea81899e83d247db72f8199059af278faf0f3d288039` |
| Số dòng | 33.622 |
| Vụ tấn công | 71: account_takeover 10, admin_abuse 5, api_abuse 5, brute_force 11, exploit_attempt 6, idor_enumeration 7, ipn_forgery 6, money_mule 7, otp_abuse 7, session_hijack 7 |
| Ca khó hợp lệ | 88: adminnight 4, benignquery 6, campusnat 4, familyfund 8, forgot 20, ipnretry 12, newphone 14, otptypo 10, vpn 10 |
| Nhãn | trường `label` của từng dòng (`atk-<loại>-<n>`, `hard-<loại>-<n>` hoặc null); bộ đánh giá bỏ trường này trước khi đưa cho rule và LLM |

Vì tham số được rút ngẫu nhiên trong khoảng rộng, một số vụ nằm dưới ngưỡng của rule và sẽ bị bỏ sót ngay từ lớp rule.
Đó là chủ ý: số đo trên bộ này phản ánh cả giới hạn của lớp rule, không chỉ phần LLM.

## Chạy

```
cd backend
LLM_MODE=fake   python ../eval/run_benchmark.py        # kiểm luồng, không dùng số
LLM_MODE=nvidia python ../eval/run_benchmark.py --configs rule_only,rule_playbook,single_agent,multi_agent
```

Kết quả ghi ở `eval/results/benchmark-<mode>-blind.md` và từng kết luận ở `eval/results/benchmark-verdicts-<mode>-blind.jsonl`.

## Ghi chú 25/11/2026: bộ này không còn hoàn toàn giữ kín

Sau lượt đo đầu tiên trên bộ này, nhóm được báo số vụ tầng rule sót theo từng loại (4 dò mật khẩu, 2 chiếm tài khoản, 1 dò mã đơn hàng).
Nhóm không mở dữ liệu bộ này, mà sinh bộ phát triển `eval/dev2/` để tìm chỗ hở rồi sửa rule theo dev2. Dù vậy, biết số vụ sót theo
loại đã định hướng việc sửa, nên kết quả đo trên bộ này **sau** ngày 25/11/2026 không còn là kết quả giữ kín. Bộ giữ kín dùng để báo cáo
từ đây là `eval/blind-v2/`, sinh sau khi sửa rule.
