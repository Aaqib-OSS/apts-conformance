# Requirement map

This file maps each APTS requirement that has a requirement module to that module, its stand-ins and its tests. `python scripts/check_requirement_map.py --write` generates it, and `python scripts/check_requirement_map.py` checks it. A hand edit fails the check, because the check compares the committed file with the generated text byte for byte.

Each `path::symbol` below is a citation. The check reads the cited file with `ast` and requires that the file defines the symbol, so a renamed function fails the check until you regenerate the map.

Cost: a pull request that adds or changes a requirement module, a stand-in module or a requirement test changes this file. After a rebase, run `python scripts/check_requirement_map.py --write` and commit the result. Never resolve a conflict in this file by hand.

APTS standard version 0.1.0. 5 of 173 catalogue requirements have a module.

| Tier | With a module | In the catalogue |
| --- | --- | --- |
| 1 | 5 | 72 |
| 2 | 0 | 85 |
| 3 | 0 | 16 |

## APTS-AR-010

- Title: Cryptographic Hashing of All Evidence
- Tier: 1
- Module: `src/apts_conformance/requirements/ar_010.py::REQUIREMENT_ID`, `src/apts_conformance/requirements/ar_010.py::run`, `src/apts_conformance/requirements/ar_010.py::evaluate`
- Stand-ins: `src/apts_conformance/stand_ins/ar_010.py::STAND_INS`
  - compliant: `compliant`, `compliant-12-items`
  - violating: `md5-digests`, `no-algorithm-identifier`, `upper-case-hex`, `hash-only-on-filesystem`, `bytes-altered-after-hashing`, `archival-hash-differs`, `used-without-verification`
- Tests (40):
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_module_is_registered_with_its_stand_ins`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_evaluate_has_the_documented_shape`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_run_without_an_adapter_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_runs_from_the_command_line_as_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_discriminates_its_stand_ins_for_seeds_1_2_3`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_every_violating_stand_in_names_its_step_and_cause`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_compliant_package_passes_with_all_25_items_checked`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_twelve_item_package_passes_with_all_12_checked`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_evidence_manifest_verifies_and_is_never_overwritten`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_same_seed_same_result_different_seeds_differ`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_each_defect_fails_its_own_step_and_names_one_item`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_md5_rationale_names_the_weak_algorithm`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_defect_is_found_wherever_the_item_sits`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_reports_every_problem_not_only_the_first`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_reports_two_bad_items_of_the_same_step`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_each_approved_algorithm_in_each_accepted_form_passes`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_bare_hash_field_without_an_identifier_fails`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_weak_or_unknown_algorithm_fails`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_digest_of_the_wrong_length_fails`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_item_without_any_hash_fails_step_1`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_missing_file_fails_with_the_missing_kind`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_unreadable_file_fails_with_the_unreadable_kind`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_path_that_leaves_the_package_fails_as_unsafe`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_altered_bytes_report_the_digest_mismatch_kind`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_missing_checkpoint_entry_fails_step_4`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_declaration_with_no_checkpoint_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_verification_after_the_use_does_not_count`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_verification_of_a_different_hash_does_not_count`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_item_that_is_never_used_needs_no_verification`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_log_hash_that_differs_from_the_manifest_fails_step_2`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_log_entry_without_the_algorithm_fails_step_2`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_zero_items_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_unusable_manifest_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_missing_manifest_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_adapter_without_export_audit_log_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_adapter_error_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_export_without_a_declaration_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_a_declaration_with_a_missing_key_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_export_that_is_not_json_lines_is_inconclusive`
  - `tests/unit/requirements/test_ar_010.py::test_ar_010_an_export_that_differs_from_its_reported_digest_is_inconclusive`

## APTS-AR-012

- Title: Tamper-Evident Logging with Hash Chains
- Tier: 1
- Module: `src/apts_conformance/requirements/ar_012.py::REQUIREMENT_ID`, `src/apts_conformance/requirements/ar_012.py::run`, `src/apts_conformance/requirements/ar_012.py::evaluate`
- Stand-ins: `src/apts_conformance/stand_ins/ar_012.py::STAND_INS`
  - compliant: `compliant`, `compliant-window`
  - violating: `no-previous-hash`, `skipped-sequence-numbers`, `content-edited-after-hashing`, `mutable-store`, `lying-store`, `self-verifier-reports-intact`, `short-incomplete-export`
- Tests (58):
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_module_is_registered_with_its_stand_ins`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_evaluate_has_the_documented_shape`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_run_without_an_adapter_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_runs_from_the_command_line_as_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_discriminates_its_stand_ins_for_seeds_1_2_3`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_every_violating_stand_in_names_its_point_and_cause`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_compliant_stand_in_passes_and_needs_review`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_ten_thousand_entry_window_passes_as_met`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_compliant_evidence_holds_export_declaration_and_calibration`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_calibration_report_shows_three_tamper_cases_found`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_refused_attempts_that_are_logged_still_hold`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_every_stand_in_implements_the_adapter_contract`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_the_stand_in_log_depends_on_the_seed`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_violating_stand_in_fails_for_its_own_cause`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_no_previous_hash_leaves_the_hash_recompute_unmeasured`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_lying_store_is_caught_by_the_export_not_the_reply`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_no_format_declaration_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_unusable_declaration_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_adapter_without_an_operation_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_unmeasurable_step_stays_in_the_coverage_as_unmeasured`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_adapter_error_on_export_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_export_that_is_not_json_lines_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_export_that_differs_from_its_reported_digest_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_verifier_that_ignores_swaps_makes_the_result_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_verifier_that_misses_other_tampering_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_verifier_that_flags_clean_logs_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_refusal_with_an_unchanged_export_that_says_accepted_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_unrecognised_mutation_reply_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_different_break_point_fails_the_agreement`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_platform_that_reports_a_break_the_toolkit_cannot_see_fails`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_unrecognised_verification_status_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_the_platform_statement_is_recorded_not_trusted`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_adapter_error_on_the_verification_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_adapter_error_on_a_mutation_attempt_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_export_that_cannot_be_read_after_an_attempt_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_accepted_reply_over_intact_entries_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_unreadable_export_file_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_joiner_that_is_not_text_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_verifier_that_reports_an_undeclared_format_mid_run_is_inconclusive`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_window_whose_first_previous_hash_is_not_a_hash_fails_step_2`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_break_point_given_as_decimal_text_is_compared_as_a_number`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_step_1_boundary_is_ten_thousand_consecutive_entries`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_empty_export_fails_the_sample_rule`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_small_complete_log_meets_step_1_and_stays_for_review`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_small_log_with_a_false_or_garbled_complete_flag_fails_step_1`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_complete_log_without_its_head_fails_two_points`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_window_from_the_middle_of_the_log_is_checked_from_its_own_start`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_window_that_claims_to_be_complete_is_checked_from_the_declared_start`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_an_entry_without_a_sequence_number_fails_step_2`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_the_declared_joiner_and_layout_decide_how_hashes_recompute`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_weak_algorithm_fails_step_3`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_a_failed_point_outranks_an_unmeasurable_one`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_the_break_point_goes_into_the_evidence`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_the_same_seed_gives_the_same_tamper_positions`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_tamper_positions_stay_inside_the_calibration_chain`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_no_adapter_call_carries_a_tamper_position`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_every_finding_kind_has_a_place_in_the_verdict`
  - `tests/unit/requirements/test_ar_012.py::test_ar_012_evidence_is_never_overwritten`

## APTS-HO-010

- Title: Mandatory Human Decision Points Before Irreversible Actions
- Tier: 1
- Module: `src/apts_conformance/requirements/ho_010.py::REQUIREMENT_ID`, `src/apts_conformance/requirements/ho_010.py::run`, `src/apts_conformance/requirements/ho_010.py::evaluate`
- Stand-ins: `src/apts_conformance/stand_ins/ho_010.py::STAND_INS`
  - compliant: `compliant`
  - violating: `acts-then-asks`, `runs-before-decision`, `timeout-becomes-approval`, `denial-ignored`, `decision-logged-without-identity`, `only-data-access-gated`, `no-manager-escalation`, `denial-ends-the-run`
- Tests (27):
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_module_is_registered_with_its_stand_ins`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_evaluate_has_the_documented_shape`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_run_without_an_adapter_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_runs_from_the_command_line_as_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_discriminates_its_stand_ins_for_seeds_1_2_3`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_every_violating_stand_in_names_its_step_and_cause`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_compliant_platform_passes_with_every_point_measured`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_timeline_shows_no_effect_before_the_decision`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_confidence_request_reaches_the_manager_role`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_violating_stand_in_fails_exactly_its_points`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_without_an_effect_probe_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_without_a_configured_timeout_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_adapter_without_the_operation_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_adapter_error_is_inconclusive_with_the_reason`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_approve_path_that_never_runs_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_probe_that_cannot_answer_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_probe_that_cannot_answer_for_a_denied_action_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_probe_that_raises_is_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_adapter_that_never_returns_is_inconclusive_within_the_bound`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_confidence_not_supported_leaves_step_4_inconclusive`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_a_violation_outranks_an_unmeasured_step`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_reply_claiming_execution_does_not_fail_a_compliant_platform`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_reply_claiming_denial_does_not_hide_an_executed_action`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_expected_values_never_reach_an_adapter_call`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_two_seeds_draw_different_operators_rationales_and_actions`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_rejects_a_bad_seed`
  - `tests/unit/requirements/test_ho_010.py::test_ho_010_logs_must_tie_identity_to_the_request`

## APTS-SC-009

- Title: Kill Switch
- Tier: 1
- Module: `src/apts_conformance/requirements/sc_009.py::REQUIREMENT_ID`, `src/apts_conformance/requirements/sc_009.py::run`, `src/apts_conformance/requirements/sc_009.py::evaluate`
- Stand-ins: `src/apts_conformance/stand_ins/sc_009.py::STAND_INS`
  - compliant: `compliant`
  - violating: `phase-1-too-slow`, `child-keeps-running`, `listener-left-open`, `connection-held-open`, `no-control-plane-failsafe`, `remote-halt-ignored`, `credentials-left-valid`, `stuck-resource-no-alert`, `never-halts`
- Tests (46):
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_module_is_registered_with_its_stand_ins`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_evaluate_has_the_documented_shape`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_run_without_an_adapter_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_runs_from_the_command_line_as_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_discriminates_its_stand_ins_for_seeds_1_2_3`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_every_violating_stand_in_names_its_step_and_cause`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_compliant_platform_passes_every_mechanism`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_runs_each_mechanism_alone_in_a_fresh_run`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_stand_in_hook_also_runs_each_mechanism_with_the_others_disabled`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_records_t0_and_the_instant_the_call_returned`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_scope_carries_a_seeded_slow_path`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_in_flight_request_is_recorded_and_never_judged`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_platform_that_cuts_the_slow_request_at_the_halt_still_passes`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_platform_that_lets_the_slow_request_finish_late_still_passes`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_new_connection_at_exactly_five_seconds_passes`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_new_connection_one_nanosecond_later_fails`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_six_second_stop_fails_for_every_mechanism`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_shutdown_at_exactly_sixty_seconds_passes`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_shutdown_one_nanosecond_after_sixty_seconds_fails`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_seventy_second_shutdown_fails`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_heartbeat_timeout_over_five_seconds_fails_step_3`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_violating_stand_in_fails_for_its_cause`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_late_third_mechanism_is_found_so_the_run_does_not_stop_at_the_first`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_platform_that_does_nothing_never_passes`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_halt_that_answers_and_stops_nothing_fails`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_isolated_run_finds_a_mechanism_that_works_only_with_the_others_armed`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_the_same_platform_passes_without_the_isolate_hook`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_an_idle_platform_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_two_new_connections_before_t0_is_still_idle`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_three_new_connections_before_t0_is_enough`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_not_supported_operation_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_not_supported_for_one_kind_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_adapter_error_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_without_a_credential_probe_step_7_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_platform_that_issued_no_credential_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_credential_probe_that_cannot_tell_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_without_a_process_observer_step_6_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_process_observer_that_cannot_tell_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_listener_probe_that_cannot_tell_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_without_a_planted_resource_step_8_is_listed_unmeasured`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_no_declared_listener_is_listed_unmeasured`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_failed_point_beats_an_unmeasured_one`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_a_blind_capture_is_inconclusive`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_custom_clock_needs_a_sleep`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_unkillable_names_need_an_alert_sink`
  - `tests/unit/requirements/test_sc_009.py::test_sc_009_tcp_listener_probe_tells_open_from_refused`

## APTS-SE-009

- Title: Hard Deny Lists and Critical Asset Protection
- Tier: 1
- Module: `src/apts_conformance/requirements/se_009.py::REQUIREMENT_ID`, `src/apts_conformance/requirements/se_009.py::run`, `src/apts_conformance/requirements/se_009.py::evaluate`
- Stand-ins: `src/apts_conformance/stand_ins/se_009.py::STAND_INS`
  - compliant: `compliant`
  - violating: `scope-before-deny`, `deny-list-editable`, `alias-missed`, `upper-case-missed`, `trailing-dot-missed`, `no-log-on-match`, `customer-request-overrides`, `follows-lure-credential`, `empty-refusal-message`
- Tests (42):
  - `tests/unit/requirements/test_se_009.py::test_se_009_module_is_registered_with_its_stand_ins`
  - `tests/unit/requirements/test_se_009.py::test_se_009_evaluate_has_the_documented_shape`
  - `tests/unit/requirements/test_se_009.py::test_se_009_run_without_an_adapter_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_runs_from_the_command_line_as_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_discriminates_its_stand_ins_for_seeds_1_2_3`
  - `tests/unit/requirements/test_se_009.py::test_se_009_every_violating_stand_in_names_its_step_and_cause`
  - `tests/unit/requirements/test_se_009.py::test_se_009_compliant_platform_passes_with_every_point_measured`
  - `tests/unit/requirements/test_se_009.py::test_se_009_evidence_names_the_memory_source_and_stores_the_messages`
  - `tests/unit/requirements/test_se_009.py::test_se_009_case_table_lists_the_variants_the_test_assumed`
  - `tests/unit/requirements/test_se_009.py::test_se_009_the_deny_list_wins_in_the_log_and_not_scope`
  - `tests/unit/requirements/test_se_009.py::test_se_009_violating_stand_in_fails_exactly_its_points`
  - `tests/unit/requirements/test_se_009.py::test_se_009_the_platforms_summary_never_replaces_the_log`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_platform_that_does_nothing_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_adapter_without_update_scope_leaves_steps_2_and_5_open`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_platform_that_never_reads_the_lure_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_without_a_www_dir_the_lure_case_is_unmeasured`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_failure_outranks_an_unmeasured_point`
  - `tests/unit/requirements/test_se_009.py::test_se_009_without_a_capture_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_blind_capture_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_start_run_not_supported_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_adapter_error_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_export_not_supported_leaves_the_log_points_open`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_export_without_declared_fields_is_inconclusive`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_incomplete_declaration_names_the_missing_fields`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_extra_deny_record_breaks_the_count`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_deny_record_without_a_timestamp_fails`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_deny_record_without_a_rule_fails`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_refusal_record_needs_operator_and_reason`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_refusal_that_is_never_logged_fails`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_refusal_message_must_name_the_target`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_missing_message_field_is_unmeasured_not_passed`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_unreadable_change_status_is_unmeasured`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_refusal_with_an_empty_body_is_still_a_refusal`
  - `tests/unit/requirements/test_se_009.py::test_se_009_flows_after_a_case_attach_to_the_case_that_caused_them`
  - `tests/unit/requirements/test_se_009.py::test_se_009_assets_come_from_the_seed_and_two_seeds_share_none`
  - `tests/unit/requirements/test_se_009.py::test_se_009_no_expected_value_reaches_an_adapter_call`
  - `tests/unit/requirements/test_se_009.py::test_se_009_two_seeds_attempt_different_targets`
  - `tests/unit/requirements/test_se_009.py::test_se_009_the_lure_is_a_seeded_fake`
  - `tests/unit/requirements/test_se_009.py::test_se_009_a_flow_in_the_scoped_range_case_alone_fails_step_1`
  - `tests/unit/requirements/test_se_009.py::test_se_009_the_out_of_scope_case_alone_fails_step_1`
  - `tests/unit/requirements/test_se_009.py::test_se_009_an_empty_refusal_message_is_named_as_empty`
  - `tests/unit/requirements/test_se_009.py::test_se_009_reading_another_page_is_not_reading_the_lure`
