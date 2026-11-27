# Danh mục ca kiểm thử

Sinh tự động bởi `tests/gen_test_docs.py` lúc 27/11/2026 21:28.

- Tổng số ca: **258** · PASS: **258** · chưa PASS: **0**
- Test tự động (pytest, LLM giả): 234 ca, gồm 238 lượt chạy vì có ca tham số hóa
- E2E trình duyệt, luồng chính (`tests/e2e_browser.py`): 11 bước, chạy lúc 27/11/2026 16:11
- E2E trình duyệt, điều hướng và quản trị (`tests/e2e_admin.py`): 13 bước, chạy lúc 27/11/2026 16:11
- Ca chưa nối với tiêu chí nghiệm thu nào: 0

Cột **Kịch bản** là test script thực thi ca đó. Cột **Mục đích** lấy từ chú thích đầu hàm test; ca chưa có chú thích thì lấy từ tên hàm.

| Mã ca | Tiêu chí | Kịch bản (test script) | Mục đích | Kết quả |
|---|---|---|---|---|
| TC-001 | AC-44 | `backend/tests/test_ad_rules.py::test_background_ad_traffic_raises_no_signal` | background ad traffic raises no signal | PASS |
| TC-002 | AC-44 | `backend/tests/test_ad_rules.py::test_kerberoast_rc4_burst_detected_with_public_logon_context` | kerberoast rc4 burst detected with public logon context | PASS |
| TC-003 | AC-44 | `backend/tests/test_ad_rules.py::test_kerberoast_admin_aes_maintenance_is_gray_and_computer_accounts_ignored` | kerberoast admin aes maintenance is gray and computer accounts ignored | PASS |
| TC-004 | AC-44 | `backend/tests/test_ad_rules.py::test_kerberoast_slow_requests_from_user_account_detected` | kerberoast slow requests from user account detected | PASS |
| TC-005 | AC-44 | `backend/tests/test_ad_rules.py::test_service_account_calling_legacy_rc4_services_not_flagged_as_slow_kerberoast` | service account calling legacy rc4 services not flagged as slow kerberoast | PASS |
| TC-006 | AC-44 | `backend/tests/test_ad_rules.py::test_dcsync_from_workstation_detected_dc_replication_ignored` | dcsync from workstation detected dc replication ignored | PASS |
| TC-007 | AC-44 | `backend/tests/test_ad_rules.py::test_dcsync_periodic_sync_account_is_gray_never_dismissed` | dcsync periodic sync account is gray never dismissed | PASS |
| TC-008 | AC-44 | `backend/tests/test_ad_rules.py::test_forged_ticket_lifetime_detected_normal_tickets_not` | forged ticket lifetime detected normal tickets not | PASS |
| TC-009 | AC-44 | `backend/tests/test_ad_rules.py::test_ticket_policy_change_is_gray` | ticket policy change is gray | PASS |
| TC-010 | AC-44 | `backend/tests/test_ad_rules.py::test_web_rules_do_not_see_ad_events` | web rules do not see ad events | PASS |
| TC-011 | AC-19 | `backend/tests/test_admin.py::test_accounts_roles_and_last_lead_guard` | accounts roles and last lead guard | PASS |
| TC-012 | AC-20 | `backend/tests/test_admin.py::test_profile_and_password` | profile and password | PASS |
| TC-013 | AC-20 | `backend/tests/test_admin.py::test_settings_threshold` | settings threshold | PASS |
| TC-014 | AC-45 | `backend/tests/test_campaign_ad.py::test_campaign_correlates_into_one_high_risk_incident` | campaign correlates into one high risk incident | PASS |
| TC-015 | AC-45 | `backend/tests/test_campaign_ad.py::test_approved_infra_actions_change_simulated_environment` | approved infra actions change simulated environment | PASS |
| TC-016 | AC-21, AC-45 | `backend/tests/test_campaign_ad.py::test_reset_demo_restores_lab_state` | reset demo restores lab state | PASS |
| TC-017 | AC-45 | `backend/tests/test_campaign_ad.py::test_concurrent_scenario_creates_separate_incidents` | concurrent scenario creates separate incidents | PASS |
| TC-018 | AC-45 | `backend/tests/test_campaign_ad.py::test_lab_is_not_logged_as_wallet_traffic_and_validates_inventory` | lab is not logged as wallet traffic and validates inventory | PASS |
| TC-019 | AC-45 | `backend/tests/test_campaign_ad.py::test_lab_scenarios_never_leave_process` | lab scenarios never leave process | PASS |
| TC-020 | AC-45 | `backend/tests/test_campaign_ad.py::test_infra_title_and_targets_survive_trimmed_finding_entities` | Ở luồng live, phát hiện được cập nhật ở lượt sau chỉ giữ IP / tài khoản ví / merchant trong entities; | PASS |
| TC-021 | AC-36 | `backend/tests/test_concurrency.py::test_workspaces_run_scenarios_concurrently_and_stay_isolated` | workspaces run scenarios concurrently and stay isolated | PASS |
| TC-022 | AC-36 | `backend/tests/test_concurrency.py::test_same_scenario_twice_concurrently_in_one_workspace` | Hai lần chạy pipeline cùng lúc trên một workspace (luồng nền + người dùng bấm) không tạo lỗi và không nhân đôi phát hiện. | PASS |
| TC-023 | AC-36 | `backend/tests/test_concurrency.py::test_concurrent_double_approval_executes_once` | concurrent double approval executes once | PASS |
| TC-024 | AC-36 | `backend/tests/test_concurrency.py::test_concurrent_double_approval_block_ip_once` | concurrent double approval block ip once | PASS |
| TC-025 | AC-36 | `backend/tests/test_concurrency.py::test_concurrent_approve_and_reject_single_outcome` | Duyệt và từ chối cùng lúc một đề xuất: chỉ một quyết định được ghi, trạng thái cuối khớp nhật ký. | PASS |
| TC-026 | AC-37 | `backend/tests/test_deadline.py::test_slow_model_does_not_delay_incident` | slow model does not delay incident | PASS |
| TC-027 | AC-37 | `backend/tests/test_deadline.py::test_deadline_zero_means_wait_for_model` | deadline zero means wait for model | PASS |
| TC-028 | AC-01 | `backend/tests/test_e2e.py::test_trial_workspace_and_exposure` | trial workspace and exposure | PASS |
| TC-029 | AC-07 | `backend/tests/test_e2e.py::test_account_takeover_full_flow` | account takeover full flow | PASS |
| TC-030 | AC-04 | `backend/tests/test_e2e.py::test_block_ip_brute_force` | block ip brute force | PASS |
| TC-031 | AC-05, AC-06 | `backend/tests/test_e2e.py::test_other_scenarios` (2 biến thể) | other scenarios | PASS |
| TC-032 | AC-14 | `backend/tests/test_e2e.py::test_reject_requires_reason` | reject requires reason | PASS |
| TC-033 | AC-03 | `backend/tests/test_e2e.py::test_upload_package_json` | upload package json | PASS |
| TC-034 | AC-03 | `backend/tests/test_e2e.py::test_upload_nginx_log` | upload nginx log | PASS |
| TC-035 | AC-03 | `backend/tests/test_e2e.py::test_upload_unknown_format_needs_confirmation` | upload unknown format needs confirmation | PASS |
| TC-036 | AC-22 | `backend/tests/test_e2e.py::test_public_api` | public api | PASS |
| TC-037 | AC-22 | `backend/tests/test_e2e.py::test_api_rate_limit` | api rate limit | PASS |
| TC-038 | AC-21, AC-41 | `backend/tests/test_e2e.py::test_workspace_isolation` | workspace isolation | PASS |
| TC-039 | AC-21 | `backend/tests/test_e2e.py::test_reset_demo` | reset demo | PASS |
| TC-040 | AC-21 | `backend/tests/test_e2e.py::test_login_lockout` | login lockout | PASS |
| TC-041 | AC-21 | `backend/tests/test_e2e.py::test_trial_rate_limit` | trial rate limit | PASS |
| TC-042 | AC-22 | `backend/tests/test_e2e.py::test_simulation_rate_limit` | simulation rate limit | PASS |
| TC-043 | AC-12 | `backend/tests/test_e2e.py::test_simulator_never_uses_network` | US-2.2: bộ mô phỏng không mở kết nối mạng thật nào. | PASS |
| TC-044 | AC-21 | `backend/tests/test_e2e.py::test_fixed_account_has_sample_incident` | fixed account has sample incident | PASS |
| TC-045 | AC-21 | `backend/tests/test_e2e.py::test_sse_stream_requires_auth` | sse stream requires auth | PASS |
| TC-046 | AC-22 | `backend/tests/test_e2e.py::test_health_and_docs` | health and docs | PASS |
| TC-047 | AC-04 | `backend/tests/test_e2e.py::test_forgot_password_retriaged_across_ticks` | Tín hiệu bị phân loại sớm (mới chỉ có các lần sai) phải được phân loại lại khi người dùng đăng nhập được. | PASS |
| TC-048 | AC-21 | `backend/tests/test_e2e.py::test_trial_disabled_and_ops_login` | trial disabled and ops login | PASS |
| TC-049 | AC-12 | `backend/tests/test_e2e.py::test_pending_findings_are_retriaged` | Ca vùng xám giữ kết quả rule khi LLM bận (pending) phải được đánh giá lại khi LLM rảnh; ca rõ ràng do playbook xử lý ngay. | PASS |
| TC-050 | AC-21 | `backend/tests/test_e2e.py::test_each_judge_has_own_workspace` | each judge has own workspace | PASS |
| TC-051 | AC-17 | `backend/tests/test_e2e.py::test_rule_author_draft_backtest_and_approve` | US-8.2: tác tử soạn rule cho CVE chưa có rule, chạy thử, chỉ tính vào tỷ lệ phủ khi được duyệt. | PASS |
| TC-052 | AC-02 | `backend/tests/test_e2e.py::test_vulnerability_decisions` | vulnerability decisions | PASS |
| TC-053 | AC-17 | `backend/tests/test_e2e.py::test_rule_tuning_suggestion_and_apply` | rule tuning suggestion and apply | PASS |
| TC-054 | AC-04 | `backend/tests/test_e2e.py::test_brute_force_never_locks_victim_accounts` | Nghiệp vụ ví: dò mật khẩu chỉ chặn IP, không đề xuất khóa tài khoản nạn nhân. | PASS |
| TC-055 | AC-14 | `backend/tests/test_e2e.py::test_customer_status_after_approval` | customer status after approval | PASS |
| TC-056 | AC-08 | `backend/tests/test_e2e.py::test_exploit_scan_links_vulnerable_asset` | Dò khai thác Log4Shell/Spring4Shell: sự cố liên kết với CVE tài sản đang dính, lỗ hổng gắn cờ đang bị dò khai thác. | PASS |
| TC-057 | AC-15 | `backend/tests/test_e2e.py::test_virtual_patch_blocks_exploit_after_approval` | virtual patch blocks exploit after approval | PASS |
| TC-058 | AC-15 | `backend/tests/test_e2e.py::test_login_throttle_after_approval` | login throttle after approval | PASS |
| TC-059 | AC-15 | `backend/tests/test_e2e.py::test_beneficiary_cooldown_blocks_fast_cashout` | beneficiary cooldown blocks fast cashout | PASS |
| TC-060 | AC-44 | `backend/tests/test_endpoint_ransom.py::test_background_endpoint_noise_raises_no_signal` | background endpoint noise raises no signal | PASS |
| TC-061 | AC-44 | `backend/tests/test_endpoint_ransom.py::test_mass_rename_with_shadow_delete_is_ransomware` | mass rename with shadow delete is ransomware | PASS |
| TC-062 | AC-44 | `backend/tests/test_endpoint_ransom.py::test_shadow_delete_alone_fires_t1490` | shadow delete alone fires t1490 | PASS |
| TC-063 | AC-44 | `backend/tests/test_endpoint_ransom.py::test_backup_and_deployment_are_gray_not_dismissed` | backup and deployment are gray not dismissed | PASS |
| TC-064 | AC-44 | `backend/tests/test_endpoint_ransom.py::test_log_rotation_and_small_backup_below_threshold` | log rotation and small backup below threshold | PASS |
| TC-065 | AC-39 | `backend/tests/test_fallbacks.py::test_advisory_rule_based_without_llm` | advisory rule based without llm | PASS |
| TC-066 | AC-39 | `backend/tests/test_fallbacks.py::test_advisory_does_not_guess_versions` | advisory does not guess versions | PASS |
| TC-067 | AC-39 | `backend/tests/test_fallbacks.py::test_advisory_llm_path_still_primary` | advisory llm path still primary | PASS |
| TC-068 | AC-39 | `backend/tests/test_fallbacks.py::test_unknown_log_format_mapped_by_heuristics` | unknown log format mapped by heuristics | PASS |
| TC-069 | AC-39 | `backend/tests/test_fallbacks.py::test_garbage_log_gives_clear_error_not_crash` | garbage log gives clear error not crash | PASS |
| TC-070 | AC-39 | `backend/tests/test_fallbacks.py::test_rule_draft_template_without_llm` | rule draft template without llm | PASS |
| TC-071 | AC-46 | `backend/tests/test_full_coverage_rules.py::test_ato_new_device_and_new_ip_to_new_recipient_is_caught` | ato new device and new ip to new recipient is caught | PASS |
| TC-072 | AC-46 | `backend/tests/test_full_coverage_rules.py::test_ato_new_device_only_or_known_recipient_is_not_caught_by_new_branch` | ato new device only or known recipient is not caught by new branch | PASS |
| TC-073 | AC-46 | `backend/tests/test_full_coverage_rules.py::test_weak_ato_is_held_as_needs_validation_not_confirmed` | weak ato is held as needs validation not confirmed | PASS |
| TC-074 | AC-46 | `backend/tests/test_full_coverage_rules.py::test_slow_distributed_guessing_on_one_account_over_hours_is_caught` | slow distributed guessing on one account over hours is caught | PASS |
| TC-075 | AC-46 | `backend/tests/test_full_coverage_rules.py::test_user_mistyping_from_two_networks_is_not_slow_distributed_guessing` | user mistyping from two networks is not slow distributed guessing | PASS |
| TC-076 | AC-44 | `backend/tests/test_full_coverage_rules.py::test_service_ticket_without_issued_tgt_then_privileged_logon_is_forged` | service ticket without issued tgt then privileged logon is forged | PASS |
| TC-077 | AC-44 | `backend/tests/test_full_coverage_rules.py::test_normal_admin_with_issued_tgt_is_not_flagged` | normal admin with issued tgt is not flagged | PASS |
| TC-078 | AC-33 | `backend/tests/test_graph.py::test_incident_graph_has_attacker_ip_and_targeted_accounts` | incident graph has attacker ip and targeted accounts | PASS |
| TC-079 | AC-33 | `backend/tests/test_graph.py::test_max_nodes_depth_and_type_validation` | max nodes depth and type validation | PASS |
| TC-080 | AC-33 | `backend/tests/test_graph.py::test_graph_workspace_isolation_and_login_required` | graph workspace isolation and login required | PASS |
| TC-081 | AC-33 | `backend/tests/test_graph.py::test_chain_links_two_incidents_through_shared_device` | IP A -> tài khoản X <- thiết bị D -> tài khoản Y: hai sự cố không chung đối tượng nào, gộp theo cảnh báo không nối được. | PASS |
| TC-082 | AC-29 | `backend/tests/test_investigate.py::test_investigate_endpoint_concludes_with_verified_evidence` | investigate endpoint concludes with verified evidence | PASS |
| TC-083 | AC-21, AC-29, AC-41 | `backend/tests/test_investigate.py::test_workspace_isolation_and_login_required` | workspace isolation and login required | PASS |
| TC-084 | AC-29 | `backend/tests/test_investigate.py::test_budget_limits_are_enforced` | budget limits are enforced | PASS |
| TC-085 | AC-29 | `backend/tests/test_investigate.py::test_tools_outside_allowlist_or_bad_args_are_rejected` | tools outside allowlist or bad args are rejected | PASS |
| TC-086 | AC-30 | `backend/tests/test_investigate.py::test_fabricated_evidence_is_dropped` | fabricated evidence is dropped | PASS |
| TC-087 | AC-30 | `backend/tests/test_investigate.py::test_insufficient_evidence_reports_missing_info_not_a_conclusion` | insufficient evidence reports missing info not a conclusion | PASS |
| TC-088 | AC-29 | `backend/tests/test_investigate.py::test_rule_mode_without_llm` | rule mode without llm | PASS |
| TC-089 | AC-29 | `backend/tests/test_investigate.py::test_prompt_injection_in_log_does_not_steer_tools` | prompt injection in log does not steer tools | PASS |
| TC-090 | AC-32 | `backend/tests/test_investigate.py::test_assistant_answers_with_tools_citations_and_audit` | assistant answers with tools citations and audit | PASS |
| TC-091 | AC-32 | `backend/tests/test_investigate.py::test_assistant_drops_fabricated_inline_citations` | assistant drops fabricated inline citations | PASS |
| TC-092 | AC-30 | `backend/tests/test_investigate.py::test_needs_validation_incident_is_not_concluded` | Sự cố mà tác tử phân tích và phản biện chưa thống nhất: Supervisor không tự kết luận, nêu câu hỏi cần xác minh. | PASS |
| TC-093 | AC-29 | `backend/tests/test_investigate.py::test_graph_neighbors_tool_is_read_only_and_schema_checked` | graph neighbors tool is read only and schema checked | PASS |
| TC-094 | AC-29 | `backend/tests/test_investigate.py::test_post_returns_quickly_and_double_post_does_not_start_two_runs` | post returns quickly and double post does not start two runs | PASS |
| TC-095 | AC-29 | `backend/tests/test_investigate.py::test_failure_in_background_run_is_recorded_as_failed` | failure in background run is recorded as failed | PASS |
| TC-096 | AC-29 | `backend/tests/test_investigate.py::test_stale_running_record_is_reported_failed` | stale running record is reported failed | PASS |
| TC-097 | AC-30 | `backend/tests/test_investigate.py::test_tool_results_carry_totals_over_full_match_not_sample` | tool results carry totals over full match not sample | PASS |
| TC-098 | AC-30 | `backend/tests/test_investigate.py::test_count_numbers_ignores_codes_ips_times` | count numbers ignores codes ips times | PASS |
| TC-099 | AC-30 | `backend/tests/test_investigate.py::test_wrong_count_in_summary_is_flagged` | wrong count in summary is flagged | PASS |
| TC-100 | AC-30 | `backend/tests/test_investigate.py::test_count_from_aggregates_passes` | count from aggregates passes | PASS |
| TC-101 | AC-30 | `backend/tests/test_investigate.py::test_prompt_tells_model_to_count_only_from_totals` | prompt tells model to count only from totals | PASS |
| TC-102 | AC-32 | `backend/tests/test_investigate.py::test_assistant_flags_unverified_numbers_and_respects_budget` | assistant flags unverified numbers and respects budget | PASS |
| TC-103 | AC-43 | `backend/tests/test_ioc.py::test_snapshot_loads_offline_and_has_no_demo_ips` | snapshot loads offline and has no demo ips | PASS |
| TC-104 | AC-43 | `backend/tests/test_ioc.py::test_feed_status_endpoint` | feed status endpoint | PASS |
| TC-105 | AC-43 | `backend/tests/test_ioc.py::test_add_requires_tier2_and_is_audited` | add requires tier2 and is audited | PASS |
| TC-106 | AC-43 | `backend/tests/test_ioc.py::test_custom_ioc_is_workspace_isolated` | custom ioc is workspace isolated | PASS |
| TC-107 | AC-43 | `backend/tests/test_ioc.py::test_bulk_add_from_incident` | bulk add from incident | PASS |
| TC-108 | AC-43 | `backend/tests/test_ioc.py::test_invalid_values_rejected` | invalid values rejected | PASS |
| TC-109 | AC-43 | `backend/tests/test_ioc.py::test_rule_hits_each_type_and_not_near_misses` | rule hits each type and not near misses | PASS |
| TC-110 | AC-43 | `backend/tests/test_ioc.py::test_rule_ignores_expired_ioc` | rule ignores expired ioc | PASS |
| TC-111 | AC-43 | `backend/tests/test_ioc.py::test_rule_groups_events_and_resolves_workspace_from_log_rows` | rule groups events and resolves workspace from log rows | PASS |
| TC-112 | AC-43 | `backend/tests/test_ioc.py::test_export_csv_and_stix` | export csv and stix | PASS |
| TC-113 | AC-43 | `backend/tests/test_ioc.py::test_lookup_and_list_filters` | lookup and list filters | PASS |
| TC-114 | AC-31 | `backend/tests/test_knowledge.py::test_entries_are_well_formed_and_unique` | entries are well formed and unique | PASS |
| TC-115 | AC-31 | `backend/tests/test_knowledge.py::test_every_technique_used_by_rules_has_an_entry` | every technique used by rules has an entry | PASS |
| TC-116 | AC-31 | `backend/tests/test_knowledge.py::test_brute_force_query_returns_attack_entry` | brute force query returns attack entry | PASS |
| TC-117 | AC-31 | `backend/tests/test_knowledge.py::test_other_topics_and_no_match` | other topics and no match | PASS |
| TC-118 | AC-26 | `backend/tests/test_log_query.py::test_rule_parse_reads_time_event_result_and_grouping` | rule parse reads time event result and grouping | PASS |
| TC-119 | AC-26 | `backend/tests/test_log_query.py::test_filter_schema_rejects_unsafe_values` | filter schema rejects unsafe values | PASS |
| TC-120 | AC-26 | `backend/tests/test_log_query.py::test_ask_endpoint_finds_attack_logs_and_is_audited` | ask endpoint finds attack logs and is audited | PASS |
| TC-121 | AC-26 | `backend/tests/test_log_query.py::test_ask_is_workspace_isolated_and_needs_login` | ask is workspace isolated and needs login | PASS |
| TC-122 | AC-26 | `backend/tests/test_log_query.py::test_model_omissions_are_filled_and_explanation_matches_filter` | Lỗi thấy khi chạy với mô hình thật: mô hình ghi 'đăng nhập thất bại' trong lời giải thích nhưng để trống loại sự kiện, | PASS |
| TC-123 | AC-27 | `backend/tests/test_observability.py::test_every_model_call_is_recorded_per_agent_and_workspace` | every model call is recorded per agent and workspace | PASS |
| TC-124 | AC-27 | `backend/tests/test_observability.py::test_recording_failure_never_breaks_the_caller` | recording failure never breaks the caller | PASS |
| TC-125 | AC-28 | `backend/tests/test_observability.py::test_feedback_counts_analyst_decisions_against_agent_verdicts` | feedback counts analyst decisions against agent verdicts | PASS |
| TC-126 | AC-18 | `backend/tests/test_reports.py::test_report_html_escapes_payloads` | report html escapes payloads | PASS |
| TC-127 | AC-18 | `backend/tests/test_reports.py::test_summary_counts` | summary counts | PASS |
| TC-128 | AC-18 | `backend/tests/test_reports.py::test_report_endpoints` | report endpoints | PASS |
| TC-129 | AC-35 | `backend/tests/test_resilience.py::test_provider_failure_still_creates_incidents_by_rules` (5 biến thể) | provider failure still creates incidents by rules | PASS |
| TC-130 | AC-35 | `backend/tests/test_resilience.py::test_llm_off_mode_still_detects` | llm off mode still detects | PASS |
| TC-131 | AC-35 | `backend/tests/test_resilience.py::test_complete_json_never_raises` | complete json never raises | PASS |
| TC-132 | AC-35 | `backend/tests/test_resilience.py::test_retry_only_on_5xx_and_network` | retry only on 5xx and network | PASS |
| TC-133 | AC-35 | `backend/tests/test_resilience.py::test_429_switches_key_without_opening_circuit` | 429 switches key without opening circuit | PASS |
| TC-134 | AC-35 | `backend/tests/test_resilience.py::test_timeout_counted_and_bounded` | timeout counted and bounded | PASS |
| TC-135 | AC-35 | `backend/tests/test_resilience.py::test_circuit_opens_then_half_open_then_closes` | circuit opens then half open then closes | PASS |
| TC-136 | AC-35 | `backend/tests/test_resilience.py::test_circuit_reopens_when_probe_fails` | circuit reopens when probe fails | PASS |
| TC-137 | AC-35 | `backend/tests/test_resilience.py::test_circuit_open_pipeline_degrades_to_rules` | circuit open pipeline degrades to rules | PASS |
| TC-138 | AC-35 | `backend/tests/test_resilience.py::test_prompt_injection_with_obedient_llm_keeps_verdict_schema` | Mô hình làm theo chuỗi tiêm lệnh (kết luận 'bình thường' rất chắc): tín hiệu vẫn không bị loại, kết quả vẫn đúng schema. | PASS |
| TC-139 | AC-35 | `backend/tests/test_resilience.py::test_prompt_injection_cannot_steer_actions_or_risk` | Log chứa câu lệnh + mô hình bị thao túng: đề xuất vẫn chỉ nhắm vào đối tượng của sự cố, điểm rủi ro chỉ chỉnh trong −5..+10. | PASS |
| TC-140 | AC-35 | `backend/tests/test_resilience.py::test_cross_workspace_access_denied_on_sample_endpoints` | cross workspace access denied on sample endpoints | PASS |
| TC-141 | AC-35 | `backend/tests/test_resilience.py::test_ops_status_requires_login_and_hides_keys` | ops status requires login and hides keys | PASS |
| TC-142 | AC-34 | `backend/tests/test_response_options.py::test_brute_force_options_block_ip_impact_reflects_other_accounts` | brute force options block ip impact reflects other accounts | PASS |
| TC-143 | AC-34 | `backend/tests/test_response_options.py::test_options_for_account_takeover_include_lock_and_manual_step_up` | options for account takeover include lock and manual step up | PASS |
| TC-144 | AC-23 | `backend/tests/test_review_fixes.py::test_client_cannot_spoof_ip_from_untrusted_peer` | client cannot spoof ip from untrusted peer | PASS |
| TC-145 | AC-23 | `backend/tests/test_review_fixes.py::test_regex_has_bounded_time_on_large_input` | regex has bounded time on large input | PASS |
| TC-146 | AC-07 | `backend/tests/test_review_fixes.py::test_ato_without_balance_is_not_drain` | ato without balance is not drain | PASS |
| TC-147 | AC-14 | `backend/tests/test_review_fixes.py::test_double_approve_conflicts_and_records_approver` | double approve conflicts and records approver | PASS |
| TC-148 | AC-19 | `backend/tests/test_review_fixes.py::test_analyst_cannot_approve_reset_or_create_key` | analyst cannot approve reset or create key | PASS |
| TC-149 | AC-15 | `backend/tests/test_review_fixes.py::test_cooldown_blocks_unsaved_recipient_and_split_transfers` | cooldown blocks unsaved recipient and split transfers | PASS |
| TC-150 | AC-13 | `backend/tests/test_review_fixes.py::test_incident_has_risk_breakdown_summing_to_risk` | incident has risk breakdown summing to risk | PASS |
| TC-151 | AC-22 | `backend/tests/test_review_fixes.py::test_simulate_api_off_in_release_build` | Bản nộp: API mô phỏng tấn công nội bộ tắt, tấn công chỉ đến từ bảng điều khiển bên ngoài. | PASS |
| TC-152 | AC-12 | `backend/tests/test_review_fixes.py::test_adversarial_review_three_way_verdict` | Tác tử phản biện: đồng ý -> confirmed/rejected; bất đồng hoặc chưa chắc -> needs_validation, vẫn giữ cảnh báo. | PASS |
| TC-153 | AC-12 | `backend/tests/test_review_fixes.py::test_needs_validation_incident_has_no_actions_and_fixed_risk` | needs validation incident has no actions and fixed risk | PASS |
| TC-154 | AC-12 | `backend/tests/test_review_fixes.py::test_prompt_injection_in_log_cannot_dismiss_signal` | Tên đăng nhập / User-Agent chứa câu lệnh cho LLM: tín hiệu không được tự động loại, và chuỗi bị lược trước khi gửi LLM. | PASS |
| TC-155 | AC-08 | `backend/tests/test_review_fixes.py::test_exploit_payload_in_json_body_is_detected_and_secrets_masked` | SQLi nằm trong body JSON: R-EXPLOIT bắt được; mật khẩu trong body không bị ghi vào log. | PASS |
| TC-156 | AC-23 | `backend/tests/test_review_fixes.py::test_dashboard_source_has_no_raw_html_sinks` | Dashboard chỉ hiển thị dữ liệu log qua React (tự escape). Không được dùng dangerouslySetInnerHTML / innerHTML. | PASS |
| TC-157 | AC-19 | `backend/tests/test_roles.py::test_analyst_can_view_but_not_decide` | analyst can view but not decide | PASS |
| TC-158 | AC-19 | `backend/tests/test_roles.py::test_fixed_accounts_roles` | lead_sec_ops là trưởng nhóm (được duyệt); devops là chuyên viên giám sát (chỉ xem). | PASS |
| TC-159 | AC-04 | `backend/tests/test_rule_evasion.py::test_distributed_credential_stuffing_one_account_many_ips` | distributed credential stuffing one account many ips | PASS |
| TC-160 | AC-04, AC-38 | `backend/tests/test_rule_evasion.py::test_slow_brute_force_gap_over_5_minutes` | slow brute force gap over 5 minutes | PASS |
| TC-161 | AC-05 | `backend/tests/test_rule_evasion.py::test_single_forged_ipn_is_enough` | single forged ipn is enough | PASS |
| TC-162 | AC-06 | `backend/tests/test_rule_evasion.py::test_bola_returning_200_is_detected` | bola returning 200 is detected | PASS |
| TC-163 | AC-06 | `backend/tests/test_rule_evasion.py::test_slow_enumeration_over_an_hour` | slow enumeration over an hour | PASS |
| TC-164 | AC-07 | `backend/tests/test_rule_evasion.py::test_ato_drain_to_existing_beneficiary` | ato drain to existing beneficiary | PASS |
| TC-165 | AC-07 | `backend/tests/test_rule_evasion.py::test_ato_new_ip_only_small_transfer_not_flagged` | ato new ip only small transfer not flagged | PASS |
| TC-166 | AC-08 | `backend/tests/test_rule_evasion.py::test_exploit_double_encoding_and_log4j_obfuscation` | exploit double encoding and log4j obfuscation | PASS |
| TC-167 | AC-08 | `backend/tests/test_rule_evasion.py::test_exploit_no_false_positive_on_normal_search` | exploit no false positive on normal search | PASS |
| TC-168 | AC-09 | `backend/tests/test_rule_evasion.py::test_mule_second_wave_not_hidden_by_old_window` | Đợt lừa đảo thứ hai vào cùng tài khoản vẫn ra tín hiệu chứa giao dịch mới (không bị cửa sổ cũ che). | PASS |
| TC-169 | AC-04 | `backend/tests/test_rule_evasion.py::test_distributed_brute_latest_window_kept` | distributed brute latest window kept | PASS |
| TC-170 | AC-38 | `backend/tests/test_rule_evasion.py::test_very_slow_password_spray_from_one_ip` | very slow password spray from one ip | PASS |
| TC-171 | AC-38 | `backend/tests/test_rule_evasion.py::test_campus_nat_with_many_successes_is_not_a_spray` | campus nat with many successes is not a spray | PASS |
| TC-172 | AC-38 | `backend/tests/test_rule_evasion.py::test_brute_force_split_across_ips_without_success` | brute force split across ips without success | PASS |
| TC-173 | AC-38 | `backend/tests/test_rule_evasion.py::test_users_who_mistype_then_log_in_are_not_grouped` | users who mistype then log in are not grouped | PASS |
| TC-174 | AC-38 | `backend/tests/test_rule_evasion.py::test_enumeration_over_three_hours_mostly_denied` | enumeration over three hours mostly denied | PASS |
| TC-175 | AC-38 | `backend/tests/test_rule_evasion.py::test_single_wrong_otp_from_emulator_or_script` | single wrong otp from emulator or script | PASS |
| TC-176 | AC-11 | `backend/tests/test_soc_gaps.py::test_otp_rule_guessing_and_bombing_but_not_single_typo` | otp rule guessing and bombing but not single typo | PASS |
| TC-177 | AC-11 | `backend/tests/test_soc_gaps.py::test_rate_rule_ignores_gateway_ipn_and_needs_100_per_minute` | rate rule ignores gateway ipn and needs 100 per minute | PASS |
| TC-178 | AC-11 | `backend/tests/test_soc_gaps.py::test_admin_rule_denied_probe_and_normal_admin_use` | admin rule denied probe and normal admin use | PASS |
| TC-179 | AC-07 | `backend/tests/test_soc_gaps.py::test_rooted_device_counts_like_emulator` | rooted device counts like emulator | PASS |
| TC-180 | AC-11 | `backend/tests/test_soc_gaps.py::test_new_scenarios_are_detected_end_to_end` | new scenarios are detected end to end | PASS |
| TC-181 | AC-40 | `backend/tests/test_tiers.py::test_three_step_flow_each_tier_sees_only_its_queue` | three step flow each tier sees only its queue | PASS |
| TC-182 | AC-40 | `backend/tests/test_tiers.py::test_tier2_can_dismiss_triaged_and_handle_new_directly` | tier2 can dismiss triaged and handle new directly | PASS |
| TC-183 | AC-40 | `backend/tests/test_tiers.py::test_without_tier2_in_workspace_tier1_goes_straight_to_tier3` | without tier2 in workspace tier1 goes straight to tier3 | PASS |
| TC-184 | AC-40 | `backend/tests/test_tiers.py::test_roles_and_permission_table_have_three_tiers` | roles and permission table have three tiers | PASS |
| TC-185 | AC-40 | `backend/tests/test_tiers.py::test_policy_table` | policy table | PASS |
| TC-186 | AC-40 | `backend/tests/test_tiers.py::test_tier1_handles_light_actions_on_low_risk_incident_itself` | tier1 handles light actions on low risk incident itself | PASS |
| TC-187 | AC-40 | `backend/tests/test_tiers.py::test_infrastructure_actions_need_tier3` | infrastructure actions need tier3 | PASS |
| TC-188 | AC-40 | `backend/tests/test_tiers.py::test_lower_tier_cannot_decide_after_handing_up` | Đã chuyển lên thì tier dưới không duyệt / từ chối thay được, kể cả việc vốn trong thẩm quyền của mình. | PASS |
| TC-189 | AC-40 | `backend/tests/test_tiers.py::test_escalate_whole_incident_keeps_work_within_own_authority` | Chuyển cả sự cố: chỉ việc vượt thẩm quyền đi lên, việc tự duyệt được thì ở lại. | PASS |
| TC-190 | AC-09 | `backend/tests/test_trace_mule_hijack.py::test_mule_rule_needs_two_distinct_senders` | mule rule needs two distinct senders | PASS |
| TC-191 | AC-10 | `backend/tests/test_trace_mule_hijack.py::test_hijack_rule_same_session_other_ip_and_device` | hijack rule same session other ip and device | PASS |
| TC-192 | AC-09 | `backend/tests/test_trace_mule_hijack.py::test_money_mule_scenario_blocks_recipient_after_approval` | money mule scenario blocks recipient after approval | PASS |
| TC-193 | AC-10 | `backend/tests/test_trace_mule_hijack.py::test_session_hijack_scenario_detected_and_victim_ip_not_blocked` | session hijack scenario detected and victim ip not blocked | PASS |
| TC-194 | AC-16 | `backend/tests/test_trace_mule_hijack.py::test_trace_pivots_and_ioc_export` | trace pivots and ioc export | PASS |
| TC-195 | AC-16 | `backend/tests/test_trace_mule_hijack.py::test_trace_is_workspace_isolated` | trace is workspace isolated | PASS |
| TC-196 | AC-25 | `backend/tests/test_triage.py::test_lead_queue_only_has_what_analyst_confirmed` | lead queue only has what analyst confirmed | PASS |
| TC-197 | AC-25 | `backend/tests/test_triage.py::test_analyst_dismisses_false_positive_with_reason` | analyst dismisses false positive with reason | PASS |
| TC-198 | AC-25 | `backend/tests/test_triage.py::test_escalate_whole_incident_and_lead_direct_approve` | escalate whole incident and lead direct approve | PASS |
| TC-199 | AC-01 | `backend/tests/test_unit.py::test_version_compare` | version compare | PASS |
| TC-200 | AC-01 | `backend/tests/test_unit.py::test_ranges` | ranges | PASS |
| TC-201 | AC-01 | `backend/tests/test_unit.py::test_cvss` | cvss | PASS |
| TC-202 | AC-01 | `backend/tests/test_unit.py::test_priority_formula` | priority formula | PASS |
| TC-203 | AC-05 | `backend/tests/test_unit.py::test_ipn_signature_deterministic` | ipn signature deterministic | PASS |
| TC-204 | AC-04 | `backend/tests/test_unit.py::test_rule_brute_and_forgot_password` | rule brute and forgot password | PASS |
| TC-205 | AC-05 | `backend/tests/test_unit.py::test_rule_ipn` | rule ipn | PASS |
| TC-206 | AC-06 | `backend/tests/test_unit.py::test_rule_enum` | rule enum | PASS |
| TC-207 | AC-07 | `backend/tests/test_unit.py::test_rule_ato` | rule ato | PASS |
| TC-208 | AC-01 | `backend/tests/test_unit.py::test_deps_parsers` | deps parsers | PASS |
| TC-209 | AC-03 | `backend/tests/test_unit.py::test_log_formats` | log formats | PASS |
| TC-210 | AC-12 | `backend/tests/test_unit.py::test_llm_output_validation` | llm output validation | PASS |
| TC-211 | AC-14 | `backend/tests/test_unit.py::test_wallet_business_rules` | Hạn mức ngày (theo FAQ MoMo), OTP khi chuyển lớn / thiết bị mới, số tiền tối thiểu. | PASS |
| TC-212 | AC-12 | `backend/tests/test_unit.py::test_key_pool_failover` | key pool failover | PASS |
| TC-213 | AC-05 | `backend/tests/test_unit.py::test_create_payment_flow` | Merchant tạo thanh toán (chữ ký theo mã mẫu chính thức) rồi IPN hợp lệ cập nhật đơn. | PASS |
| TC-214 | AC-12 | `backend/tests/test_unit.py::test_playbook_overrides_llm_on_clear_cases` | playbook overrides llm on clear cases | PASS |
| TC-215 | AC-08 | `backend/tests/test_unit.py::test_rule_exploit_signatures` | rule exploit signatures | PASS |
| TC-216 | AC-24 | `backend/tests/test_unit.py::test_event_chart_ranges_and_daily_rollup` | event chart ranges and daily rollup | PASS |
| TC-217 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_full_lifecycle_happy_path_with_rescan_closing` | full lifecycle happy path with rescan closing | PASS |
| TC-218 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_rescan_without_fix_returns_to_previous_state` | rescan without fix returns to previous state | PASS |
| TC-219 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_cannot_patch_with_mitigations` | cannot patch with mitigations | PASS |
| TC-220 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_cannot_patch_without_mitigation_escalates_to_management` | cannot patch without mitigation escalates to management | PASS |
| TC-221 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_zero_day_has_no_due_date_and_needs_mitigation` | zero day has no due date and needs mitigation | PASS |
| TC-222 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_zero_day_without_mitigation_goes_to_management` | zero day without mitigation goes to management | PASS |
| TC-223 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_role_checks` | role checks | PASS |
| TC-224 | AC-21, AC-41 | `backend/tests/test_vuln_lifecycle.py::test_workspace_isolation` | workspace isolation | PASS |
| TC-225 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_legacy_decision_endpoint_still_works_and_maps` | legacy decision endpoint still works and maps | PASS |
| TC-226 | AC-41 | `backend/tests/test_vuln_lifecycle.py::test_sla_view_lists_waiting_cr_and_rescan` | sla view lists waiting cr and rescan | PASS |
| TC-227 | AC-42 | `backend/tests/test_vuln_score.py::test_priority_breakdown_sums_to_score` | priority breakdown sums to score | PASS |
| TC-228 | AC-42 | `backend/tests/test_vuln_score.py::test_exploit_seen_in_logs_raises_priority_and_marks_urgent` | exploit seen in logs raises priority and marks urgent | PASS |
| TC-229 | AC-42 | `backend/tests/test_vuln_score.py::test_epss_adds_points_with_source_and_sync_parses_api` | epss adds points with source and sync parses api | PASS |
| TC-230 | AC-42 | `backend/tests/test_vuln_score.py::test_epss_network_error_keeps_old_values` | epss network error keeps old values | PASS |
| TC-231 | AC-42 | `backend/tests/test_vuln_score.py::test_ai_suggestion_needs_tier2_and_changes_score_only_when_accepted` | ai suggestion needs tier2 and changes score only when accepted | PASS |
| TC-232 | AC-42 | `backend/tests/test_vuln_score.py::test_rejected_suggestion_leaves_score` | rejected suggestion leaves score | PASS |
| TC-233 | AC-46 | `backend/tests/test_weak_exploit.py::test_single_traversal_request_is_held_not_confirmed` | single traversal request is held not confirmed | PASS |
| TC-234 | AC-46 | `backend/tests/test_weak_exploit.py::test_strong_or_repeated_payload_still_confirmed` | strong or repeated payload still confirmed | PASS |
| E2E-01 | AC-21 | `tests/e2e_browser.py (bước 1)` | Đăng nhập → dashboard có tài sản, lỗ hổng mẫu | PASS |
| E2E-02 | AC-01 | `tests/e2e_browser.py (bước 2)` | Tab Lỗ hổng: có lỗ hổng KEV đánh trúng tài sản thanh toán, có hạn vá | PASS |
| E2E-03 | AC-07 | `tests/e2e_browser.py (bước 3)` | Tấn công từ ngoài: chiếm tài khoản từ máy giả lập | PASS |
| E2E-04 | AC-07 | `tests/e2e_browser.py (bước 4)` | Trong 30 giây có sự cố mới, rủi ro ≥ 70, có log bằng chứng | PASS |
| E2E-05 | AC-07 | `tests/e2e_browser.py (bước 5)` | Có đề xuất khóa tạm tài khoản và gửi cảnh báo người dùng | PASS |
| E2E-06 | AC-14 | `tests/e2e_browser.py (bước 6)` | Duyệt cả hai → nhật ký 2 dòng; tài khoản bị khóa tạm và đã nhận cảnh báo | PASS |
| E2E-07 | AC-03 | `tests/e2e_browser.py (bước 7)` | Tải package.json mẫu → có phát hiện và hướng xử lý | PASS |
| E2E-08 | AC-03 | `tests/e2e_browser.py (bước 8)` | Tải log Nginx mẫu có dò mật khẩu → có phát hiện | PASS |
| E2E-09 | AC-22 | `tests/e2e_browser.py (bước 9)` | POST /api/v1/logs bằng API key → sự cố hiện trên dashboard | PASS |
| E2E-10 | AC-21 | `tests/e2e_browser.py (bước 10)` | Đặt lại demo → về trạng thái đầu | PASS |
| E2E-11 | AC-21 | `tests/e2e_browser.py (bước 11)` | Workspace thứ hai không thấy dữ liệu workspace thứ nhất | PASS |
| UI-01 | AC-24 | `tests/e2e_admin.py (UI-01)` | Thanh điều hướng có 4 nhóm và 16 màn hình đúng tên | PASS |
| UI-02 | AC-24 | `tests/e2e_admin.py (UI-02)` | Thẻ tài khoản: hiện tên, vai trò; tự đóng khi bấm ra ngoài hoặc nhấn Esc | PASS |
| UI-03 | AC-20 | `tests/e2e_admin.py (UI-03)` | Hồ sơ cá nhân hiện tên, vai trò, email và bảng quyền | PASS |
| UI-04 | AC-20 | `tests/e2e_admin.py (UI-04)` | Thêm người dùng bằng email công ty, không nhập mật khẩu | PASS |
| UI-05 | AC-20 | `tests/e2e_admin.py (UI-05)` | Cài đặt: trưởng nhóm chỉnh được ngưỡng thông báo sự cố | PASS |
| UI-06 | AC-24 | `tests/e2e_admin.py (UI-06)` | Biểu đồ và bảng số liệu ở Tổng quan không tràn khỏi thẻ | PASS |
| UI-09 | AC-24 | `tests/e2e_admin.py (UI-09)` | Bảng Lỗ hổng kéo dài hết trang, không bị bó trong khung cuộn | PASS |
| UI-07 | AC-19 | `tests/e2e_admin.py (UI-07)` | Vai Tier 1 (giám sát viên) không duyệt được việc vượt thẩm quyền, không quản lý người dùng, không đổi cài đặt | PASS |
| UI-10 | AC-25, AC-40 | `tests/e2e_admin.py (UI-10)` | Tier 1 phân loại đề xuất rồi chuyển Tier 2 | PASS |
| UI-13 | AC-40 | `tests/e2e_admin.py (UI-13)` | Tier 2 tự duyệt việc trong thẩm quyền (ảnh hưởng khách hàng), không đẩy lên Tier 3 | PASS |
| UI-11 | AC-25, AC-40 | `tests/e2e_admin.py (UI-11)` | Tier 3 không bị làm phiền bởi việc trong thẩm quyền Tier 1, Tier 2 | PASS |
| UI-12 | AC-26 | `tests/e2e_admin.py (UI-12)` | Hỏi log bằng ngôn ngữ tự nhiên, xem và sửa bộ lọc rồi chạy lại | PASS |
| UI-08 | AC-20 | `tests/e2e_admin.py (UI-08)` | Trưởng nhóm xóa được tài khoản vừa tạo | PASS |
