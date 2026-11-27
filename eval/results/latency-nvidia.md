# Thời gian từ lúc tấn công tới khi sự cố hiện trên dashboard

- Thời điểm: 25/11/2026 16:20 · LLM: **nvidia** · 1 lượt × 11 kịch bản · máy chạy demo của nhóm, server và kẻ tấn công cùng máy
- Đồng hồ bắt đầu khi tiến trình tấn công khởi động, dừng khi /api/incidents có sự cố mới (hỏi mỗi 0,5 giây). Gồm thời gian tấn công đủ ngưỡng rule, chu kỳ phát hiện và thời gian chờ LLM.

| Kịch bản | Lượt | Thời gian (s) |
|---|---|---|
| brute_force | 1 | 5.9 |
| account_takeover | 1 | 12.8 |
| rooted_takeover | 1 | 7.3 |
| otp_bombing | 1 | 11.0 |
| session_hijack | 1 | 2.1 |
| money_mule | 1 | 12.7 |
| ipn_forgery | 1 | 7.4 |
| exploit_scan | 1 | 15.2 |
| idor | 1 | 11.0 |
| api_scraping | 1 | 8.0 |
| admin_probe | 1 | 22.6 |

**11/11 lượt có sự cố.** Nhỏ nhất 2.1s · trung vị 11.0s · P95 22.6s · lớn nhất 22.6s.
