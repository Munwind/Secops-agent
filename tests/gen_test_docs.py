"""Sinh tài liệu kiểm thử trong thư mục tests/ từ chính kết quả chạy, để tài liệu không lệch với code.

Chạy: python tests/gen_test_docs.py            (tự chạy pytest rồi sinh tài liệu)
      python tests/gen_test_docs.py --junit f   (dùng file JUnit XML có sẵn)

Sinh ra:
  ba/requirements.md        yêu cầu chức năng và phi chức năng
  ba/user-stories.md        user story theo vai, nối tới tiêu chí nghiệm thu
  tests/acceptance-criteria.md   tiêu chí nghiệm thu (Given / When / Then), mỗi tiêu chí nối tới các ca kiểm thử
  tests/test-cases.md            danh mục ca kiểm thử: mã, tiêu chí, kịch bản (test script), mục đích, kết quả
  tests/traceability-matrix.md   ma trận truy vết: yêu cầu → user story → tiêu chí → ca kiểm thử
  tests/test-report.md           báo cáo kết quả lượt chạy gần nhất
Nguồn: tests/spec_data.py (user story, yêu cầu) và danh sách AC trong file này.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BT = ROOT / "backend" / "tests"
OUT = ROOT / "tests"

# Tiêu chí nghiệm thu. tests: tên hàm test (khớp phần đầu), "UI-xx" là bước của tests/e2e_admin.py, "E2E-xx" là bước của tests/e2e_browser.py.
AC = [
    ("AC-01", "Quản lý lỗ hổng", "Đối chiếu thư viện và xếp thứ tự vá",
     "Tài sản có thư viện nằm trong dải phiên bản bị ảnh hưởng của một lỗ hổng đã công bố",
     "Hệ thống quét danh sách thư viện",
     "Lỗ hổng hiện đúng trên tài sản đó, có điểm ưu tiên theo công thức (CVSS, KEV, mức phơi nhiễm, luồng thanh toán) và hạn vá",
     ["test_version_compare", "test_ranges", "test_cvss", "test_priority_formula", "test_deps_parsers", "test_trial_workspace_and_exposure", "E2E-02"]),
    ("AC-02", "Quản lý lỗ hổng", "Quyết định với lỗ hổng",
     "Một lỗ hổng đang mở trên tài sản", "Trưởng nhóm xác nhận đã vá hoặc tạm chấp nhận rủi ro có lý do và thời hạn",
     "Trạng thái lỗ hổng đổi theo, quyết định được ghi vào nhật ký, hết hạn chấp nhận thì mở lại được",
     ["test_vulnerability_decisions"]),
    ("AC-03", "Dữ liệu và API", "Tải dữ liệu của đơn vị",
     "Người dùng có file thư viện hoặc file log của hệ thống mình", "Tải file lên ở màn Dữ liệu của bạn",
     "Hệ thống nhận dạng định dạng, phân tích và trả phát hiện; định dạng lạ thì hỏi lại cách ánh xạ cột trước khi phân tích",
     ["test_upload_package_json", "test_upload_nginx_log", "test_upload_unknown_format_needs_confirmation", "test_log_formats", "E2E-07", "E2E-08"]),
    ("AC-04", "Phát hiện", "Dò mật khẩu",
     "Một hoặc nhiều IP thử sai mật khẩu nhiều lần, kể cả dò chậm hoặc chia ra nhiều IP",
     "Log đăng nhập được phân tích",
     "Có cảnh báo dò mật khẩu và đề xuất chặn IP; người dùng thật quên mật khẩu không bị kết luận là tấn công; không đề xuất khóa tài khoản nạn nhân",
     ["test_rule_brute_and_forgot_password", "test_block_ip_brute_force", "test_forgot_password_retriaged_across_ticks", "test_distributed_credential_stuffing",
      "test_slow_brute_force", "test_distributed_brute_latest_window_kept", "test_brute_force_never_locks_victim_accounts"]),
    ("AC-05", "Phát hiện", "Giả mạo thông báo thanh toán (IPN)",
     "Kẻ gian gửi IPN sai chữ ký hoặc lệch số tiền tới merchant", "Log IPN được phân tích",
     "Chỉ một IPN giả cũng tạo cảnh báo; IPN hợp lệ gửi lại của cổng thanh toán không bị báo",
     ["test_ipn_signature_deterministic", "test_rule_ipn", "test_single_forged_ipn_is_enough", "test_other_scenarios[ipn_forgery", "test_create_payment_flow"]),
    ("AC-06", "Phát hiện", "Dò mã giao dịch",
     "Một tài khoản lần lượt xem nhiều mã giao dịch không phải của mình", "Log tra cứu giao dịch được phân tích",
     "Có cảnh báo dò mã giao dịch, kể cả khi API trả 200 hoặc dò chậm trong một giờ",
     ["test_rule_enum", "test_bola_returning_200_is_detected", "test_slow_enumeration_over_an_hour", "test_other_scenarios[idor"]),
    ("AC-07", "Phát hiện", "Chiếm tài khoản",
     "Có đăng nhập từ thiết bị mới, máy giả lập hoặc máy đã root, rồi thêm người nhận và chuyển phần lớn số dư",
     "Chuỗi sự kiện của tài khoản được phân tích",
     "Có sự cố chiếm tài khoản rủi ro cao kèm đề xuất khóa tạm và cảnh báo chủ tài khoản; chuyển khoản nhỏ từ IP mới không bị báo; không biết số dư thì không kết luận rút sạch",
     ["test_rule_ato", "test_account_takeover_full_flow", "test_ato_drain_to_existing_beneficiary", "test_ato_new_ip_only_small_transfer_not_flagged",
      "test_ato_without_balance_is_not_drain", "test_rooted_device_counts_like_emulator", "E2E-03", "E2E-04", "E2E-05"]),
    ("AC-08", "Phát hiện", "Dò khai thác lỗ hổng web",
     "Request chứa payload khai thác ở URL, header hoặc body JSON, kể cả mã hóa nhiều lớp", "Log request được phân tích",
     "Có cảnh báo dò khai thác; nếu tài sản đang dính đúng lỗ hổng đó thì điểm rủi ro tăng; tìm kiếm bình thường không bị báo; mật khẩu và OTP trong body được che trước khi ghi log",
     ["test_rule_exploit_signatures", "test_exploit_double_encoding_and_log4j_obfuscation", "test_exploit_no_false_positive_on_normal_search",
      "test_exploit_payload_in_json_body_is_detected_and_secrets_masked", "test_exploit_scan_links_vulnerable_asset"]),
    ("AC-09", "Phát hiện", "Tài khoản nhận tiền lừa đảo",
     "Từ hai người trở lên chuyển tiền vào cùng một tài khoản trong 24 giờ", "Log chuyển tiền được phân tích",
     "Có cảnh báo tài khoản nhận tiền đáng ngờ; sau khi duyệt, chuyển tiếp vào tài khoản đó bị chặn; đợt thứ hai không bị che bởi cửa sổ cũ",
     ["test_mule_rule_needs_two_distinct_senders", "test_money_mule_scenario_blocks_recipient_after_approval", "test_mule_second_wave_not_hidden_by_old_window"]),
    ("AC-10", "Phát hiện", "Đánh cắp phiên đăng nhập",
     "Cùng một phiên đăng nhập xuất hiện từ IP hoặc thiết bị khác", "Log theo mã phiên được phân tích",
     "Có cảnh báo đánh cắp phiên; IP của chính chủ tài khoản không bị đề xuất chặn",
     ["test_hijack_rule_same_session_other_ip_and_device", "test_session_hijack_scenario_detected_and_victim_ip_not_blocked"]),
    ("AC-11", "Phát hiện", "OTP, tần suất API, trang quản trị",
     "Có dò hoặc dội mã OTP, một IP gọi API quá dày, hoặc tài khoản thường gọi trang quản trị", "Log tương ứng được phân tích",
     "Mỗi trường hợp có cảnh báo đúng loại; gõ nhầm OTP một lần, IPN của cổng thanh toán và quản trị viên làm việc bình thường không bị báo",
     ["test_otp_rule_guessing_and_bombing_but_not_single_typo", "test_rate_rule_ignores_gateway_ipn_and_needs_100_per_minute",
      "test_admin_rule_denied_probe_and_normal_admin_use", "test_new_scenarios_are_detected_end_to_end"]),
    ("AC-12", "Tác tử AI", "AI được kiểm soát",
     "Mô hình ngôn ngữ trả kết quả sai định dạng, không trả lời, hoặc log chứa chuỗi cố ra lệnh cho mô hình",
     "Hệ thống phân loại tín hiệu",
     "Đầu ra sai schema bị loại và thử lại; ca rõ ràng do luật trong code quyết định; hai tác tử không thống nhất thì để “cần xác minh”; tín hiệu có chuỗi ra lệnh không bao giờ bị tự động loại; test không gọi mạng",
     ["test_llm_output_validation", "test_playbook_overrides_llm_on_clear_cases", "test_key_pool_failover", "test_pending_findings_are_retriaged",
      "test_adversarial_review_three_way_verdict", "test_needs_validation_incident_has_no_actions_and_fixed_risk",
      "test_prompt_injection_in_log_cannot_dismiss_signal", "test_simulator_never_uses_network"]),
    ("AC-13", "Sự cố", "Điểm rủi ro giải thích được",
     "Một sự cố vừa được tạo", "Người trực mở sự cố",
     "Có bảng các thành phần cộng điểm, tổng các thành phần đúng bằng điểm rủi ro",
     ["test_incident_has_risk_breakdown_summing_to_risk"]),
    ("AC-14", "Sự cố", "Duyệt rồi mới thực hiện",
     "Sự cố có đề xuất xử lý đang chờ", "Trưởng nhóm duyệt hoặc từ chối",
     "Chỉ sau khi duyệt ví mới khóa tài khoản, chặn IP, gửi cảnh báo; từ chối phải có lý do; duyệt hai lần cùng lúc thì lần sau bị báo xung đột; mọi quyết định có tên người duyệt trong nhật ký",
     ["test_reject_requires_reason", "test_double_approve_conflicts_and_records_approver", "test_customer_status_after_approval", "test_wallet_business_rules", "E2E-06"]),
    ("AC-15", "Ngăn chặn", "Biện pháp phòng ngừa",
     "Trưởng nhóm đã duyệt một biện pháp phòng ngừa", "Kiểu tấn công đó lặp lại",
     "Payload khai thác bị vá ảo chặn; IP sai mật khẩu nhiều bị siết; chuyển khoản lớn tới người nhận mới phải chờ, kể cả khi chia nhỏ hoặc không lưu người nhận",
     ["test_virtual_patch_blocks_exploit_after_approval", "test_login_throttle_after_approval", "test_beneficiary_cooldown_blocks_fast_cashout",
      "test_cooldown_blocks_unsaved_recipient_and_split_transfers"]),
    ("AC-16", "Truy vết", "Truy vết và xuất dấu hiệu",
     "Đã có sự cố liên quan tới một IP hoặc tài khoản", "Người trực tra đối tượng đó ở màn Truy vết",
     "Thấy hoạt động, đối tượng liên hệ và các sự cố liên quan; xuất được danh sách dấu hiệu; không thấy dữ liệu của đơn vị khác",
     ["test_trace_pivots_and_ioc_export", "test_trace_is_workspace_isolated"]),
    ("AC-17", "Luật phát hiện", "Luật nháp và chỉnh ngưỡng",
     "Có kỹ thuật tấn công chưa có luật, hoặc một luật báo nhầm nhiều", "Tác tử soạn luật nháp hoặc đề nghị chỉnh ngưỡng",
     "Luật nháp được chạy thử trên log trước khi duyệt; chỉ khi trưởng nhóm duyệt thì luật hoặc ngưỡng mới có hiệu lực",
     ["test_rule_author_draft_backtest_and_approve", "test_rule_tuning_suggestion_and_apply"]),
    ("AC-18", "Báo cáo", "Xuất báo cáo sự cố",
     "Có sự cố trong hệ thống", "Người dùng xuất báo cáo từng sự cố hoặc báo cáo tổng hợp",
     "Báo cáo in được, có tóm tắt, bằng chứng, hành động đã quyết định; nội dung lấy từ log được escape nên payload không chạy được",
     ["test_report_html_escapes_payloads", "test_summary_counts", "test_report_endpoints"]),
    ("AC-19", "Quản trị", "Phân quyền",
     "Có tài khoản trưởng nhóm ATTT (lead_sec_ops) và tài khoản chuyên viên giám sát (devops)", "Mỗi tài khoản thực hiện thao tác xem và thao tác quyết định",
     "Đội giám sát xem, truy vết, xuất báo cáo được; thao tác vượt thẩm quyền (duyệt việc nặng, đặt lại demo, tạo API key, tắt phòng ngừa) bị máy chủ từ chối (403) và giao diện không hiện nút; luôn còn ít nhất một trưởng nhóm; đổi vai có hiệu lực ngay",
     ["test_analyst_cannot_approve_reset_or_create_key", "test_analyst_can_view_but_not_decide", "test_fixed_accounts_roles", "test_accounts_roles_and_last_lead_guard", "UI-07"]),
    ("AC-20", "Quản trị", "Người dùng, hồ sơ, cài đặt",
     "Trưởng nhóm đang đăng nhập", "Thêm người dùng bằng email công ty, xem hồ sơ, đổi ngưỡng thông báo",
     "Không phải nhập mật khẩu khi thêm người dùng, hệ thống sinh mật khẩu tạm hiện một lần; hồ sơ có tên, vai trò, email, bảng quyền; người dùng tự đổi mật khẩu; ngưỡng thông báo lưu được trong khoảng 30–100",
     ["test_profile_and_password", "test_settings_threshold", "UI-03", "UI-04", "UI-05", "UI-08"]),
    ("AC-21", "Nền tảng", "Tài khoản, phiên và tách dữ liệu",
     "Nhiều đơn vị (workspace) cùng dùng hệ thống", "Người dùng đăng nhập, dùng sai mật khẩu nhiều lần, hoặc truy cập dữ liệu",
     "Sai mật khẩu nhiều lần thì tài khoản bị khóa tạm; mỗi đơn vị chỉ thấy dữ liệu của mình; luồng sự kiện trực tiếp cần đăng nhập; đặt lại demo đưa dữ liệu về trạng thái đầu",
     ["test_login_lockout", "test_trial_rate_limit", "test_trial_disabled_and_ops_login", "test_each_judge_has_own_workspace", "test_workspace_isolation",
      "test_fixed_account_has_sample_incident", "test_sse_stream_requires_auth", "test_reset_demo", "E2E-01", "E2E-10", "E2E-11"]),
    ("AC-22", "Dữ liệu và API", "API công khai và giới hạn tần suất",
     "Đơn vị có API key", "Gửi log hoặc danh sách thư viện qua REST",
     "Dữ liệu được nhận và phân tích; gọi quá dày bị giới hạn; bản phát hành không mở API mô phỏng tấn công; có trang kiểm tra sức khỏe và tài liệu API",
     ["test_public_api", "test_api_rate_limit", "test_simulation_rate_limit", "test_simulate_api_off_in_release_build", "test_health_and_docs", "E2E-09"]),
    ("AC-23", "An toàn", "Hệ thống tự bảo vệ",
     "Kẻ tấn công gửi header giả IP, chuỗi rất dài, hoặc payload HTML vào log", "Hệ thống xử lý request và hiển thị dữ liệu",
     "IP nguồn không bị giả mạo qua header từ máy không tin cậy; biểu thức chính quy không bị treo với đầu vào lớn; mã giao diện không chèn HTML thô",
     ["test_client_cannot_spoof_ip_from_untrusted_peer", "test_regex_has_bounded_time_on_large_input", "test_dashboard_source_has_no_raw_html_sinks"]),
    ("AC-25", "Sự cố", "Chuyên viên xác minh trước, trưởng nhóm duyệt sau",
     "Hệ thống vừa tạo đề xuất xử lý cho một sự cố",
     "Chuyên viên giám sát xem bằng chứng rồi xác nhận và chuyển lên, hoặc loại vì báo nhầm",
     "Trưởng nhóm chỉ thấy và chỉ được báo về đề xuất chuyên viên đã xác nhận; đề xuất bị loại không tới tay trưởng nhóm và phải có lý do; chuyên viên không tự duyệt được; mọi bước đều vào nhật ký",
     ["test_lead_queue_only_has_what_analyst_confirmed", "test_analyst_dismisses_false_positive_with_reason", "test_escalate_whole_incident_and_lead_direct_approve", "UI-10", "UI-11"]),
    ("AC-26", "Truy vết", "Hỏi log bằng ngôn ngữ tự nhiên",
     "Nhân viên đang điều tra và muốn tra log mà không phải nhớ cấu trúc", "Gõ câu hỏi tiếng Việt, ví dụ IP nào đăng nhập sai nhiều nhất trong 1 giờ qua",
     "Hệ thống trả bộ lọc đã hiểu và các dòng log khớp; bộ lọc chỉ gồm trường và giá trị cho phép, giá trị lạ bị loại; chỉ đọc dữ liệu của workspace mình; sửa bộ lọc rồi chạy lại được mà không cần mô hình; mô hình không trả lời thì vẫn chạy bằng bộ đọc theo từ khóa; mỗi lần hỏi vào nhật ký",
     ["test_rule_parse_reads_time_event_result_and_grouping", "test_filter_schema_rejects_unsafe_values", "test_ask_endpoint_finds_attack_logs_and_is_audited",
      "test_ask_is_workspace_isolated_and_needs_login", "test_model_omissions_are_filled_and_explanation_matches_filter", "UI-12"]),
    ("AC-27", "Quan sát tác tử", "Ghi và hiện hoạt động của tác tử",
     "Hệ thống vừa phát hiện một vụ dò mật khẩu", "Chuyên viên mở màn Hoạt động tác tử",
     "Thấy từng tác tử với số lần gọi, lỗi, thời gian P50/P95, token (đánh dấu ước lượng nếu nhà cung cấp không trả); workspace khác không thấy lượt chạy này; lỗi khi ghi vết không làm hỏng luồng phát hiện",
     ["test_every_model_call_is_recorded_per_agent_and_workspace", "test_recording_failure_never_breaks_the_caller"]),
    ("AC-28", "Quan sát tác tử", "Phản hồi của chuyên viên",
     "Tác tử kết luận một sự cố là tấn công", "Chuyên viên loại đề xuất vì báo nhầm và ghi lý do",
     "Thống kê ghi sự cố đó là tác tử kết luận sai, cộng vào luật tương ứng và hiện lý do; không có ngưỡng hay chính sách nào tự đổi",
     ["test_feedback_counts_analyst_decisions_against_agent_verdicts"]),
    ("AC-29", "Điều tra", "Điều tra nhiều vòng có giới hạn",
     "Có sự cố dò mật khẩu trong workspace của chuyên viên", "Chuyên viên bấm Điều tra thêm",
     "Tác tử chạy không quá 3 vòng và 8 lần gọi công cụ trong danh sách cho phép; công cụ lạ hoặc tham số sai bị từ chối; dòng log chứa câu lệnh chèn vào không đổi được công cụ; trạng thái và đề xuất của sự cố không đổi; workspace khác trả 404, chưa đăng nhập trả 401",
     ["test_investigate_endpoint_concludes_with_verified_evidence", "test_budget_limits_are_enforced", "test_tools_outside_allowlist_or_bad_args_are_rejected",
      "test_prompt_injection_in_log_does_not_steer_tools", "test_workspace_isolation_and_login_required", "test_rule_mode_without_llm", "test_graph_neighbors_tool_is_read_only_and_schema_checked",
      "test_post_returns_quickly_and_double_post_does_not_start_two_runs", "test_failure_in_background_run_is_recorded_as_failed", "test_stale_running_record_is_reported_failed"]),
    ("AC-30", "Điều tra", "Giả thuyết dựa trên bằng chứng có thật",
     "Mô hình dẫn mã bằng chứng không tồn tại hoặc bằng chứng không đủ", "Kết quả điều tra được kiểm",
     "Mã giả bị loại và ghi lại; giả thuyết không còn bằng chứng bị bỏ; thiếu bằng chứng hoặc sự cố đang cần xác minh thì kết quả là chưa kết luận kèm thông tin còn thiếu",
     ["test_fabricated_evidence_is_dropped", "test_insufficient_evidence_reports_missing_info_not_a_conclusion", "test_needs_validation_incident_is_not_concluded",
      "test_tool_results_carry_totals_over_full_match_not_sample", "test_count_numbers_ignores_codes_ips_times", "test_wrong_count_in_summary_is_flagged",
      "test_count_from_aggregates_passes", "test_prompt_tells_model_to_count_only_from_totals"]),
    ("AC-31", "Điều tra", "Kho tri thức và trích nguồn",
     "Kho tri thức nội bộ đã nạp", "Tìm theo truy vấn dò mật khẩu hoặc theo kỹ thuật mà rule dùng",
     "Mỗi kỹ thuật ATT&CK mà rule gắn đều có mục tri thức; truy vấn dò mật khẩu trả mục T1110; mục tri thức đủ id, tiêu đề, tóm tắt, URL và không trùng",
     ["test_entries_are_well_formed_and_unique", "test_every_technique_used_by_rules_has_an_entry", "test_brute_force_query_returns_attack_entry", "test_other_topics_and_no_match"]),
    ("AC-32", "Điều tra", "Trợ lý điều tra",
     "Chuyên viên đã đăng nhập", "Hỏi trợ lý một câu tiếng Việt",
     "Câu trả lời có mã bằng chứng đã kiểm, nguồn tri thức và danh sách lần gọi công cụ; mã dẫn giả bị thay bằng ghi chú không xác minh được; câu hỏi được ghi nhật ký kiểm toán",
     ["test_assistant_answers_with_tools_citations_and_audit", "test_assistant_drops_fabricated_inline_citations", "test_assistant_flags_unverified_numbers_and_respects_budget"]),
    ("AC-33", "Điều tra", "Đồ thị bằng chứng",
     "Workspace vừa có sự cố dò mật khẩu và một sự cố khác chung thiết bị", "Mở đồ thị của sự cố và danh sách chuỗi",
     "Đồ thị có IP kẻ tấn công nối với các tài khoản bị dò; tìm được chuỗi nối hai sự cố qua thiết bị chung; không vượt giới hạn số nút; loại hoặc số bước sai trả 422; workspace khác 404, chưa đăng nhập 401",
     ["test_incident_graph_has_attacker_ip_and_targeted_accounts", "test_chain_links_two_incidents_through_shared_device", "test_max_nodes_depth_and_type_validation",
      "test_graph_workspace_isolation_and_login_required"]),
    ("AC-34", "Điều tra", "So sánh phương án ứng phó",
     "Sự cố dò mật khẩu từ một IP mà vài khách thật cũng dùng", "Trưởng nhóm mở bảng so sánh phương án",
     "Bảng có chặn IP với điểm ảnh hưởng khách giảm theo số tài khoản khác dùng IP đó; có đúng một phương án khuyến nghị; xem bảng không tạo đề xuất, chính sách hay IP bị chặn nào",
     ["test_brute_force_options_block_ip_impact_reflects_other_accounts", "test_options_for_account_takeover_include_lock_and_manual_step_up"]),
    ("AC-35", "Vận hành", "Chế độ suy giảm khi mô hình lỗi",
     "Nhà cung cấp mô hình trả 5xx, timeout, phản hồi hỏng, hoặc LLM bị tắt", "Có tấn công vào ví mẫu",
     "Sự cố vẫn được tạo từ rule và playbook; chỉ thử lại với lỗi 5xx và lỗi mạng; 4 lỗi liên tiếp thì ngắt mạch, không gửi request trong lúc nghỉ, thử dò thành công thì đóng lại; log chứa câu lệnh chèn vào không đổi được hành động hay mức chỉnh điểm; trạng thái vận hành cần đăng nhập và không lộ key; workspace khác không truy cập được",
     ["test_provider_failure_still_creates_incidents_by_rules", "test_llm_off_mode_still_detects", "test_complete_json_never_raises", "test_retry_only_on_5xx_and_network",
      "test_429_switches_key_without_opening_circuit", "test_timeout_counted_and_bounded", "test_circuit_opens_then_half_open_then_closes", "test_circuit_reopens_when_probe_fails",
      "test_circuit_open_pipeline_degrades_to_rules", "test_prompt_injection_with_obedient_llm_keeps_verdict_schema", "test_prompt_injection_cannot_steer_actions_or_risk",
      "test_cross_workspace_access_denied_on_sample_endpoints", "test_ops_status_requires_login_and_hides_keys"]),
    ("AC-36", "Vận hành", "Một quyết định cho mỗi đề xuất, chạy đồng thời",
     "Một đề xuất đang chờ, hoặc nhiều workspace cùng bị tấn công", "Nhiều lệnh duyệt, hoặc duyệt và từ chối, gửi cùng lúc",
     "Đúng một lệnh thành công, các lệnh khác nhận 409; hành động chạy đúng một lần và nhật ký có đúng một dòng; các workspace chạy đồng thời không lẫn dữ liệu và không sinh phát hiện trùng",
     ["test_workspaces_run_scenarios_concurrently_and_stay_isolated", "test_same_scenario_twice_concurrently_in_one_workspace", "test_concurrent_double_approval_executes_once",
      "test_concurrent_double_approval_block_ip_once", "test_concurrent_approve_and_reject_single_outcome"]),
    ("AC-37", "Phát hiện", "Không chờ mô hình quá mốc",
     "Mô hình trả lời chậm hơn mốc chờ", "Có tấn công dò mật khẩu",
     "Sự cố vẫn được tạo từ rule và playbook, phát hiện ở trạng thái chờ AI, không gửi thêm lô nào cho mô hình sau mốc; đặt mốc 0 thì chờ mô hình như cũ",
     ["test_slow_model_does_not_delay_incident", "test_deadline_zero_means_wait_for_model"]),
    ("AC-38", "Phát hiện", "Dò chậm và dò chia qua nhiều IP",
     "Kẻ tấn công dò rất chậm, chia nhỏ qua nhiều IP, dò mã đơn hàng trong nhiều giờ, hoặc nhập sai OTP một lần từ máy giả lập", "Rule chạy trên log",
     "Có tín hiệu cho từng kiểu; NAT trường học có nhiều lần thành công và người dùng gõ sai rồi đăng nhập được không bị báo; điện thoại thật nhập sai OTP một lần không bị báo",
     ["test_very_slow_password_spray_from_one_ip", "test_campus_nat_with_many_successes_is_not_a_spray", "test_brute_force_split_across_ips_without_success",
      "test_users_who_mistype_then_log_in_are_not_grouped", "test_enumeration_over_three_hours_mostly_denied", "test_single_wrong_otp_from_emulator_or_script",
      "test_slow_brute_force_gap_over_5_minutes"]),
    ("AC-39", "Vận hành", "Dự phòng khi không có mô hình",
     "Mô hình không trả lời", "Soạn rule nháp, tải file log dạng lạ, trích advisory",
     "Rule nháp dựng từ mẫu và ghi rõ chưa qua mô hình, không có mẫu thì 422; log key=value được ánh xạ đúng IP, tài khoản, mã trả về, log rác báo lỗi rõ; advisory trích được gói, khoảng phiên bản, bản vá và không đoán khi văn bản không nói; có mô hình thì vẫn dùng mô hình",
     ["test_rule_draft_template_without_llm", "test_unknown_log_format_mapped_by_heuristics", "test_garbage_log_gives_clear_error_not_crash",
      "test_advisory_rule_based_without_llm", "test_advisory_does_not_guess_versions", "test_advisory_llm_path_still_primary"]),
    ("AC-40", "Ba đội", "Chia việc theo thẩm quyền",
     "Workspace có đủ ba vai và sự cố có đề xuất xử lý", "Mỗi đội xử lý hàng đợi của mình",
     "Đội giám sát tự duyệt việc nhẹ ở sự cố rủi ro thấp, cùng việc đó ở sự cố rủi ro cao thì bị chặn; Đội điều tra tự duyệt việc ảnh hưởng khách hàng, việc của Quản lý ATTT thì bị chặn và phải chuyển lên; việc tác động hạ tầng chỉ Quản lý ATTT duyệt; hàng đợi Quản lý ATTT không có việc Đội điều tra đã tự duyệt; mỗi tier chỉ thấy hàng đợi của mình; bảng quyền có đủ ba vai",
     ["test_three_step_flow_each_tier_sees_only_its_queue", "test_tier2_can_dismiss_triaged_and_handle_new_directly",
      "test_without_tier2_in_workspace_tier1_goes_straight_to_tier3", "test_roles_and_permission_table_have_three_tiers", "test_policy_table",
      "test_tier1_handles_light_actions_on_low_risk_incident_itself", "test_infrastructure_actions_need_tier3",
      "test_lower_tier_cannot_decide_after_handing_up", "test_escalate_whole_incident_keeps_work_within_own_authority", "UI-10", "UI-13", "UI-11"]),
    ("AC-41", "Quản lý lỗ hổng", "Vòng đời vá và không vá được",
     "Một lỗ hổng mở trên tài sản", "Đội vận hành đi qua các bước vá, hoặc báo không vá được",
     "Chỉ đóng khi quét lại SBOM không còn bản lỗi, quét lại mà chưa sửa thì quay về bước trước; không vá được có biện pháp tạm thì ghi biện pháp, không có thì chuyển quản lý quyết; zero-day không đặt hạn; sai vai bị chặn; workspace khác không thấy",
     ["test_full_lifecycle_happy_path_with_rescan_closing", "test_rescan_without_fix_returns_to_previous_state", "test_cannot_patch_with_mitigations",
      "test_cannot_patch_without_mitigation_escalates_to_management", "test_zero_day_has_no_due_date_and_needs_mitigation", "test_zero_day_without_mitigation_goes_to_management",
      "test_role_checks", "test_workspace_isolation", "test_legacy_decision_endpoint_still_works_and_maps", "test_sla_view_lists_waiting_cr_and_rescan"]),
    ("AC-42", "Quản lý lỗ hổng", "Điểm ưu tiên có bảng cách tính, EPSS và gợi ý của tác tử",
     "Lỗ hổng KEV trên tài sản thanh toán", "Mở lỗ hổng, đồng bộ EPSS, xin tác tử gợi ý chỉnh điểm",
     "Tổng các dòng trong bảng cách tính bằng điểm; log thấy đang bị dò đúng CVE thì cộng 15 và đánh dấu khẩn; EPSS có ghi nguồn FIRST.org, lỗi mạng giữ giá trị cũ; Đội giám sát không xin hay quyết được gợi ý; điểm chỉ đổi khi Đội điều tra hoặc Quản lý ATTT chấp nhận, bác thì giữ nguyên",
     ["test_priority_breakdown_sums_to_score", "test_exploit_seen_in_logs_raises_priority_and_marks_urgent", "test_epss_adds_points_with_source_and_sync_parses_api",
      "test_epss_network_error_keeps_old_values", "test_ai_suggestion_needs_tier2_and_changes_score_only_when_accepted", "test_rejected_suggestion_leaves_score"]),
    ("AC-43", "Phát hiện", "Danh sách IOC",
     "Nguồn IOC công khai đã đồng bộ hoặc nạp bản dự phòng", "Log có IP, chứng chỉ hoặc tên miền khớp IOC",
     "Rule R-IOC báo đúng từng kiểu và không báo giá trị gần giống; IOC hết hạn không khớp; thêm IOC riêng cần Đội điều tra và được ghi nhật ký; IOC riêng tách theo workspace; xuất được CSV và STIX",
     ["test_snapshot_loads_offline_and_has_no_demo_ips", "test_feed_status_endpoint", "test_add_requires_tier2_and_is_audited", "test_custom_ioc_is_workspace_isolated",
      "test_bulk_add_from_incident", "test_invalid_values_rejected", "test_rule_hits_each_type_and_not_near_misses", "test_rule_ignores_expired_ioc",
      "test_rule_groups_events_and_resolves_workspace_from_log_rows", "test_export_csv_and_stix", "test_lookup_and_list_filters"]),
    ("AC-44", "Phát hiện", "Tấn công AD và endpoint",
     "Log AD và endpoint mẫu có nền hoạt động bình thường", "Có Kerberoasting (nhanh hoặc rải chậm), DCSync từ máy trạm, vé giả, hoặc mã hóa tệp hàng loạt",
     "Có tín hiệu cho từng kiểu; nền bình thường, sao chép giữa các DC, tài khoản dịch vụ gọi dịch vụ cũ RC4, admin bảo trì, sao lưu và xoay log không bị báo hoặc chỉ ở mức cần xác minh; vé dịch vụ không có TGT do DC cấp rồi đăng nhập đặc quyền bị báo",
     ["test_background_ad_traffic_raises_no_signal", "test_kerberoast_rc4_burst_detected_with_public_logon_context", "test_kerberoast_admin_aes_maintenance_is_gray_and_computer_accounts_ignored",
      "test_kerberoast_slow_requests_from_user_account_detected", "test_service_account_calling_legacy_rc4_services_not_flagged_as_slow_kerberoast",
      "test_dcsync_from_workstation_detected_dc_replication_ignored", "test_dcsync_periodic_sync_account_is_gray_never_dismissed", "test_forged_ticket_lifetime_detected_normal_tickets_not",
      "test_ticket_policy_change_is_gray", "test_web_rules_do_not_see_ad_events", "test_service_ticket_without_issued_tgt_then_privileged_logon_is_forged",
      "test_normal_admin_with_issued_tgt_is_not_flagged", "test_background_endpoint_noise_raises_no_signal", "test_mass_rename_with_shadow_delete_is_ransomware",
      "test_shadow_delete_alone_fires_t1490", "test_backup_and_deployment_are_gray_not_dismissed", "test_log_rotation_and_small_backup_below_threshold"]),
    ("AC-45", "Phát hiện", "Chiến dịch nhiều bước và kịch bản đồng loạt",
     "Kẻ tấn công đi từ API ví sang AD rồi mã hóa máy chủ, hoặc nhiều kịch bản chạy cùng lúc", "Hệ thống phát hiện và gom sự cố",
     "Chiến dịch thành một sự cố rủi ro cao có tên và đối tượng đúng; kịch bản đồng loạt thành các sự cố riêng; hành động hạ tầng đã duyệt đổi trạng thái môi trường mẫu và đặt lại demo thì khôi phục; công cụ lab không chạy lệnh thật",
     ["test_campaign_correlates_into_one_high_risk_incident", "test_approved_infra_actions_change_simulated_environment", "test_reset_demo_restores_lab_state",
      "test_concurrent_scenario_creates_separate_incidents", "test_lab_is_not_logged_as_wallet_traffic_and_validates_inventory", "test_lab_scenarios_never_leave_process",
      "test_infra_title_and_targets_survive_trimmed_finding_entities"]),
    ("AC-46", "Phát hiện", "Bắt đủ nhưng không tự xác nhận ca bằng chứng mỏng",
     "Kẻ gian đăng nhập từ thiết bị mới và IP mới rồi chuyển cho người nhận mới, dò chậm vào một tài khoản từ nhiều IP, hoặc một request có \"../\"",
     "Rule và bước gộp kết luận chạy",
     "Có tín hiệu cho từng kiểu; ca chỉ đổi thiết bị hoặc chuyển cho người nhận cũ, người gõ sai từ hai mạng không bị báo theo nhánh mới; ca bằng chứng mỏng ở trạng thái cần xác minh kèm câu hỏi, payload mạnh hoặc lặp lại vẫn được xác nhận",
     ["test_ato_new_device_and_new_ip_to_new_recipient_is_caught", "test_ato_new_device_only_or_known_recipient_is_not_caught_by_new_branch",
      "test_weak_ato_is_held_as_needs_validation_not_confirmed", "test_slow_distributed_guessing_on_one_account_over_hours_is_caught",
      "test_user_mistyping_from_two_networks_is_not_slow_distributed_guessing", "test_single_traversal_request_is_held_not_confirmed", "test_strong_or_repeated_payload_still_confirmed"]),
    ("AC-24", "Giao diện", "Tổng quan và điều hướng",
     "Người dùng mở dashboard", "Xem Tổng quan, mở bảng số liệu dưới biểu đồ, mở thẻ tài khoản",
     "Biểu đồ theo đúng khoảng thời gian và mốc tròn; biểu đồ và bảng không tràn khỏi thẻ; bảng Lỗ hổng kéo dài hết trang; thanh điều hướng đủ 4 nhóm; thẻ tài khoản tự đóng khi bấm ra ngoài",
     ["test_event_chart_ranges_and_daily_rollup", "UI-01", "UI-02", "UI-06", "UI-09"]),
]


def write_ba_and_reports(summary, cases, ac_of, results, e2e_at, adm_at) -> None:
    sys.path.insert(0, str(OUT))
    from spec_data import FUNCTIONAL, NON_FUNCTIONAL, ROLES, USER_STORIES

    now = time.strftime("%d/%m/%Y %H:%M")
    st = {a: s for a, _, _, _, s in summary}                      # AC -> trạng thái
    title = {a: f"{ar}: {t}" for a, ar, t, _, _ in summary}
    tcs = {}                                                      # AC -> danh sách mã ca
    for tc, acs in ac_of.items():
        for a in acs:
            tcs.setdefault(a, []).append(tc)

    def agg(acs):
        v = [st.get(a, "Chưa có ca kiểm thử") for a in acs]
        return "KHÔNG ĐẠT" if "KHÔNG ĐẠT" in v else "Đạt" if v and all(x == "Đạt" for x in v) else "Chưa đủ kết quả"

    us_status = {u[0]: agg(u[5]) for u in USER_STORIES}
    us_acs = {u[0]: u[5] for u in USER_STORIES}
    ba = ROOT / "ba"
    ba.mkdir(parents=True, exist_ok=True)

    # ---------------- user stories
    L = ["# User story", "", f"Sinh từ `tests/spec_data.py` bởi `tests/gen_test_docs.py` lúc {now}. Trạng thái lấy từ kết quả kiểm thử.", "",
         "Vai trong hệ thống: " + "; ".join(f"**{v}**" for v in ROLES.values()) + ".", "",
         "| Mã | Vai | Ưu tiên | Tiêu chí nghiệm thu | Trạng thái |", "|---|---|---|---|---|"]
    L += [f"| {u} | {ROLES[r]} | {pri} | {', '.join(acs)} | {us_status[u]} |" for u, r, pri, _, _, acs in USER_STORIES]
    for u, r, pri, want, so, acs in USER_STORIES:
        L += ["", f"## {u} · {ROLES[r]}", "", f"Là **{ROLES[r].lower()}**, tôi muốn {want}, để {so}.", "",
              f"- Ưu tiên: {pri}", f"- Trạng thái: **{us_status[u]}**", "- Tiêu chí nghiệm thu:"]
        L += [f"  - [{a}](../tests/acceptance-criteria.md) {title.get(a, '')}: {st.get(a, '')}" for a in acs]
    (ba / "user-stories.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------------- requirements
    L = ["# Yêu cầu", "", f"Sinh từ `tests/spec_data.py` bởi `tests/gen_test_docs.py` lúc {now}.", "",
         "Phạm vi: hệ thống đa tác tử hỗ trợ đội an toàn thông tin của ví điện tử phát hiện, xử lý, ngăn chặn và truy vết tấn công. "
         "Môi trường minh họa, dữ liệu giả lập.", "",
         "## Yêu cầu chức năng", "", "| Mã | Yêu cầu | User story | Trạng thái |", "|---|---|---|---|"]
    for f, text, uss in FUNCTIONAL:
        L.append(f"| {f} | {text} | {', '.join(uss)} | {agg([a for u in uss for a in us_acs[u]])} |")
    L += ["", "## Yêu cầu phi chức năng", "", "| Mã | Yêu cầu | Kiểm chứng bằng | Trạng thái |", "|---|---|---|---|"]
    for n, text, acs, manual, src in NON_FUNCTIONAL:
        L.append(f"| {n} | {text} | {', '.join(acs) if acs else src} | {agg(acs) if acs else manual} |")
    L += ["", "Trạng thái của yêu cầu chức năng suy ra từ các tiêu chí nghiệm thu của user story tương ứng. "
          "Yêu cầu phi chức năng về độ chính xác và thời gian lấy từ lượt đo với mô hình thật, ghi nguyên cả mục chưa đạt."]
    (ba / "requirements.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------------- traceability
    L = ["# Ma trận truy vết", "", f"Sinh tự động bởi `tests/gen_test_docs.py` lúc {now}.", "",
         "Đọc từ trái sang phải: yêu cầu → user story → tiêu chí nghiệm thu → ca kiểm thử. Mã ca tra trong [`test-cases.md`](test-cases.md).", "",
         "| Yêu cầu | User story | Tiêu chí | Ca kiểm thử | Trạng thái |", "|---|---|---|---|---|"]
    for f, _, uss in FUNCTIONAL:
        for u in uss:
            for a in us_acs[u]:
                L.append(f"| {f} | {u} | {a} | {', '.join(tcs.get(a, [])) or '-'} | {st.get(a, '')} |")
    for n, _, acs, manual, src in NON_FUNCTIONAL:
        for a in (acs or []):
            L.append(f"| {n} | - | {a} | {', '.join(tcs.get(a, [])) or '-'} | {st.get(a, '')} |")
        if not acs:
            L.append(f"| {n} | - | - | đo bằng `make eval` ({src}) | {manual} |")
    used = {a for u in USER_STORIES for a in u[5]}
    loose = [a for a in st if a not in used]
    L += ["", f"Tiêu chí chưa gắn với user story nào: {', '.join(loose) if loose else 'không có'}."]
    (OUT / "traceability-matrix.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    # ---------------- test report
    kinds = [("pytest", "Test tự động (pytest, LLM giả)", "backend/tests/"), ("e2e", "E2E trình duyệt, luồng chính", "tests/e2e_browser.py"), ("ui", "E2E trình duyệt, điều hướng và quản trị", "tests/e2e_admin.py")]
    fails = [c for c in cases if c["result"] != "PASS"]
    L = ["# Báo cáo kiểm thử", "", f"Sinh tự động bởi `tests/gen_test_docs.py` lúc {now}.", "",
         "| Loại | Kịch bản | Số ca | PASS | Chưa PASS |", "|---|---|---|---|---|"]
    for k, name, path in kinds:
        cs = [c for c in cases if c["kind"] == k]
        L.append(f"| {name} | `{path}` | {len(cs)} | {sum(c['result'] == 'PASS' for c in cs)} | {sum(c['result'] != 'PASS' for c in cs)} |")
    L += [f"| **Tổng** | | **{len(cases)}** | **{sum(c['result'] == 'PASS' for c in cases)}** | **{len(fails)}** |", "",
          f"- Lượt chạy pytest: {len(results)} lượt (một số ca tham số hóa chạy nhiều biến thể).",
          f"- E2E luồng chính chạy lúc {e2e_at or 'chưa chạy'}; E2E quản trị chạy lúc {adm_at or 'chưa chạy'}. Cả hai chạy với LLM giả.",
          f"- Tiêu chí nghiệm thu: {sum(s == 'Đạt' for s in st.values())}/{len(st)} đạt. User story: {sum(s == 'Đạt' for s in us_status.values())}/{len(us_status)} đạt.", "",
          "## Ca chưa PASS", ""]
    L += [f"- {c['id']} `{c['script']}`: {c['result']}" for c in fails] or ["Không có."]
    L += ["", "## Ngoài phạm vi của bộ test này", "",
          "- Độ chính xác của phát hiện (precision, recall) đo riêng bằng `make eval` với mô hình thật; kết quả ở `eval/results/results-nvidia.md`. Precision hiện 0,75, chưa đạt mục tiêu 0,80.",
          "- Kiểm tải: `tests/load_test.py`, chạy tay khi cần, không nằm trong lượt chạy tự động.",
          "- Chưa kiểm thử trên log thật của một ví điện tử."]
    (OUT / "test-report.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def pytest_cases() -> list[dict]:
    """Đọc mã nguồn test: tên hàm, tham số hóa, docstring hoặc chú thích đầu hàm."""
    out = []
    for f in sorted(BT.glob("test_*.py")):
        src = f.read_text(encoding="utf-8")
        for node in ast.parse(src).body:
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_"):
                doc = (ast.get_docstring(node) or "").strip().splitlines()
                out.append({"file": f.name, "name": node.name, "doc": doc[0] if doc else "", "line": node.lineno})
    return out


def junit(path: Path) -> dict[str, str]:
    res: dict[str, str] = {}
    for tc in ET.parse(path).getroot().iter("testcase"):
        bad = any(c.tag in ("failure", "error") for c in tc)
        skip = any(c.tag == "skipped" for c in tc)
        res[tc.get("name")] = "FAIL" if bad else "SKIP" if skip else "PASS"
    return res


def humanize(name: str) -> str:
    return name.removeprefix("test_").replace("_", " ")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--junit", default="")
    a = ap.parse_args()
    jx = Path(a.junit) if a.junit else ROOT / "tests" / "reports" / "pytest-junit.xml"
    if not a.junit:
        py = ROOT / "backend" / ".venv" / "Scripts" / "python.exe"
        subprocess.run([str(py if py.exists() else sys.executable), "-m", "pytest", "tests", "-q", "-p", "no:cacheprovider", f"--junitxml={jx}"], cwd=ROOT / "backend", check=False)
    results = junit(jx)

    cases = []  # {id, script, name, purpose, result}
    for i, c in enumerate(pytest_cases(), 1):
        rs = [v for k, v in results.items() if k == c["name"] or k.startswith(c["name"] + "[")]
        variants = [k for k in results if k.startswith(c["name"] + "[")]
        res = "FAIL" if "FAIL" in rs else "PASS" if rs and all(r == "PASS" for r in rs) else "SKIP" if rs else "CHƯA CHẠY"
        cases.append({"id": f"TC-{i:03d}", "key": c["name"], "variants": variants, "script": f"backend/tests/{c['file']}::{c['name']}",
                      "purpose": c["doc"] or humanize(c["name"]), "result": res, "kind": "pytest"})
    rep = ROOT / "tests" / "reports" / "e2e" / "report.md"
    e2e_at = ""
    if rep.exists():
        txt = rep.read_text(encoding="utf-8")
        m = re.search(r"Thời điểm: ([^\n]+)", txt)
        e2e_at = m.group(1).strip() if m else ""
        for m in re.finditer(r"^\| (\d+)\. ([^|]+)\| (PASS|FAIL) \|", txt, re.M):
            cases.append({"id": f"E2E-{int(m.group(1)):02d}", "key": f"E2E-{int(m.group(1)):02d}", "variants": [], "script": f"tests/e2e_browser.py (bước {m.group(1)})",
                          "purpose": m.group(2).strip(), "result": m.group(3), "kind": "e2e"})
    adm = ROOT / "tests" / "reports" / "e2e" / "admin.json"
    adm_at = ""
    if adm.exists():
        j = json.loads(adm.read_text(encoding="utf-8"))
        adm_at = j["at"]
        for r in j["results"]:
            cases.append({"id": r["id"], "key": r["id"], "variants": [], "script": f"tests/e2e_admin.py ({r['id']})", "purpose": r["name"], "result": r["result"], "kind": "ui"})

    def match(pat: str) -> list[dict]:
        if re.match(r"^(UI|E2E)-\d+$", pat):
            return [c for c in cases if c["key"] == pat]
        base = pat.split("[")[0]
        return [c for c in cases if c["key"] == base or (c["key"].startswith(pat) and c["kind"] == "pytest")]

    ac_of: dict[str, list[str]] = {}
    lines = ["# Tiêu chí nghiệm thu", "",
             f"Sinh tự động bởi `tests/gen_test_docs.py` lúc {time.strftime('%d/%m/%Y %H:%M')}. Trạng thái lấy từ kết quả chạy thật, không gõ tay.", "",
             "Một tiêu chí **Đạt** khi mọi ca kiểm thử nối với nó đều PASS. Chi tiết từng ca ở [`test-cases.md`](test-cases.md).", ""]
    summary = []
    for aid, area, title, given, when, then, pats in AC:
        linked: list[dict] = []
        missing = []
        for p in pats:
            ms = match(p)
            if not ms:
                missing.append(p)
            for m in ms:
                if m not in linked:
                    linked.append(m)
        for m in linked:
            ac_of.setdefault(m["id"], []).append(aid)
        rs = {m["result"] for m in linked}
        status = "Chưa có ca kiểm thử" if not linked else "KHÔNG ĐẠT" if "FAIL" in rs else "Đạt" if rs == {"PASS"} and not missing else "Chưa đủ kết quả"
        summary.append((aid, area, title, len(linked), status))
        lines += [f"## {aid} · {area}: {title}", "",
                  f"- **Given** {given}", f"- **When** {when}", f"- **Then** {then}", "",
                  f"Trạng thái: **{status}** ({sum(m['result'] == 'PASS' for m in linked)}/{len(linked)} ca PASS)"
                  + (f" · chưa có kết quả cho: {', '.join(missing)}" if missing else ""), "",
                  "Ca kiểm thử: " + ", ".join(f"{m['id']}" for m in linked), ""]
    head = ["| Mã | Nhóm | Tiêu chí | Số ca | Trạng thái |", "|---|---|---|---|---|"] + [f"| {a} | {ar} | {t} | {n} | {s} |" for a, ar, t, n, s in summary]
    lines[5:5] = ["## Tổng hợp", ""] + head + [""]
    (OUT / "acceptance-criteria.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    n_pass = sum(c["result"] == "PASS" for c in cases)
    orphan = [c for c in cases if c["id"] not in ac_of]
    L = ["# Danh mục ca kiểm thử", "",
         f"Sinh tự động bởi `tests/gen_test_docs.py` lúc {time.strftime('%d/%m/%Y %H:%M')}.", "",
         f"- Tổng số ca: **{len(cases)}** · PASS: **{n_pass}** · chưa PASS: **{len(cases) - n_pass}**",
         f"- Test tự động (pytest, LLM giả): {sum(c['kind'] == 'pytest' for c in cases)} ca, gồm {len(results)} lượt chạy vì có ca tham số hóa",
         f"- E2E trình duyệt, luồng chính (`tests/e2e_browser.py`): {sum(c['kind'] == 'e2e' for c in cases)} bước, chạy lúc {e2e_at or 'chưa chạy'}",
         f"- E2E trình duyệt, điều hướng và quản trị (`tests/e2e_admin.py`): {sum(c['kind'] == 'ui' for c in cases)} bước, chạy lúc {adm_at or 'chưa chạy'}",
         f"- Ca chưa nối với tiêu chí nghiệm thu nào: {len(orphan)}" + (" (" + ", ".join(c["id"] for c in orphan) + ")" if orphan else ""), "",
         "Cột **Kịch bản** là test script thực thi ca đó. Cột **Mục đích** lấy từ chú thích đầu hàm test; ca chưa có chú thích thì lấy từ tên hàm.", "",
         "| Mã ca | Tiêu chí | Kịch bản (test script) | Mục đích | Kết quả |", "|---|---|---|---|---|"]
    for c in cases:
        v = f" ({len(c['variants'])} biến thể)" if c["variants"] else ""
        L.append(f"| {c['id']} | {', '.join(ac_of.get(c['id'], [])) or '-'} | `{c['script']}`{v} | {c['purpose'].replace('|', '/')} | {c['result']} |")
    (OUT / "test-cases.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    write_ba_and_reports(summary, cases, ac_of, results, e2e_at, adm_at)
    bad = [s for s in summary if s[4] != "Đạt"]
    print(f"{len(cases)} ca, {n_pass} PASS; {len(AC)} tiêu chí, {len(AC) - len(bad)} đạt; ca chưa nối tiêu chí: {len(orphan)}")
    for s in bad:
        print("  chưa đạt:", s[0], s[2], "-", s[4])
    return 0


if __name__ == "__main__":
    sys.exit(main())
