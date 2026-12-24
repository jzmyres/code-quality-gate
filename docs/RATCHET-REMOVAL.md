# Removal audit

The baseline ratchet, layer-order comparison and revision debt report no longer run.
Their policy inputs and reporting fields were removed with them. The gate continues to
evaluate thresholds, report advisories and capture run identity.

The comparison with the job base lists production definitions removed from each module.
A removed class is listed once and includes its members. Private name changes are
identified separately below.

- `quality_gate/adapter_core.py` removed `AdapterDescriptor.direction_for_subject`,
  `_RatchetOptions`, `_BaselineOptions`, `evaluate`, `load_baseline`.
- `quality_gate/checks.py` removed `_PruneCompletion`, `_PrunePublication`,
  `_resolve_stale_baseline`, `_apply_stale_baseline`, `_measure_baseline`, `_prune_option_error`,
  `_report_pruned`, `_prune_refusal`, `_prune_check_result`, `_prune_allowed`,
  `_write_requested_prunes`, `_write_prune_set`, `_prune_targets_refusal`,
  `_first_measurement_failure`, `_first_unsatisfied`, `_prune_plan`, `_prune_id_problem`,
  `_prune_request_problem`, `_expand_prune_ids`, `_prune_choices`, `_print_layer_order`,
  `_baseline_inputs`, `_expired_entry_reasons`, `revision_advisories`, `_order_result`,
  `_layer_comparison_failed`, `_compare_layer_order`, `_has_debt_checks`,
  `_layer_comparison_base`, `_print_record_report`, `_finish_prune`, `_pruned_result`,
  `_record_ratchet`, `_require_recordable_result`, `_recordable_check`, `_record_candidates`,
  `_stage_record`, `_write_recorded`, `_publish_recorded`, `_finish_record`.
- `quality_gate/cli.py` removed `_reject_affected_prune`, `_validate_record_options`,
  `_reject_record_conflicts`, `_reject_partial_options`.
- `quality_gate/clones.py` removed `_clone_domain`.
- `quality_gate/command.py` removed `_command_with_baseline_spec`, `_run_command_with_baseline`.
- `quality_gate/crap.py` removed `crap_domain`, `named_subject_domain`.
- `quality_gate/elisp_crap.py` removed `_domain`.
- `quality_gate/files.py` removed `replace_measured_file`.
- `quality_gate/gate_result.py` removed `CheckResult.stale_baseline_subjects`,
  `CheckResult.has_stale_baseline`, `load_check_baseline`, `configured_layers`,
  `baseline_entries`, `_covered_by_accepted`, `_MetricChange`, `BoundChanges`,
  `_baseline_growth`, `_new_fingerprints`, `_relocated_bounds`, `_candidate_bounds_by_subject`,
  `_check_baseline_growth`, `_metric_change`, `compare_layer_bounds`, `_baseline_exception`,
  `PruneReport`, `RecordReport`, `LayerOrderReport`, `worklist_max_bound`, `_rankable_baseline`,
  `_located_baselines`, `_map_baselines`, `_rank_direction`.
- `quality_gate/map_derived.py` removed `_finding_direction`.
- `quality_gate/map_rows.py` removed `_check_baselines`.
- `quality_gate/module_graph.py` removed `_graph_domain`.
- `quality_gate/policy.py` removed `BaselineEntry`, `SubjectPathRule`, `PolicyAdapter.extras`,
  `PolicyAdapter.subject_path_rule`, `PolicyAdapter.default_direction`,
  `PolicyAdapter.relocatable_subject_family`, `PolicyAdapter.direction_for_subject`,
  `baseline_path`, `direction_named`, `_parse_direction`, `_historical_baseline`,
  `_layer_fields`, `_header_string`, `_baseline_header`, `_baseline_key`,
  `_check_baseline_header`, `_validate_baselines`, `raw_baselines`.
- `quality_gate/ratchet.py` removed `_RatchetDescriptor.direction_for_subject`, `Domain`,
  `_longest_subject_path`, `_file_subject_paths`, `_existing_file_prefix_paths`,
  `_exclusions_file_paths`, `_listed_file_paths`, `_baseline_file_exists`, `_missing_paths`,
  `BaselineScope`, `baseline_scope`, `stale_findings`, `resolve_stale`, `_baseline_error`,
  `_date_value`, `_read_baseline`, `_check_header`, `_validate_extra`, `_extras`,
  `_entry_subject`, `_entry_bound`, `_entry_reason`, `_entry_expires`,
  `_require_accepted_reason`, `_entry_table`, `_parse_baseline_entry`, `BaselineMetric`,
  `_MetricSeverity`, `_FailureSeverity`, `_FindingStatus`, `_FindingRule`, `_FailureStatus`,
  `_FailureRule`, `_VerdictRule`, `_BaselineIndex`, `_RatchetMessages`, `load_baseline`,
  `_toml_list`, `_toml_json`, `_toml_value`, `_write_atomic`, `baseline_bytes`, `write_baseline`,
  `_subject_direction`, `_within`, `tighter_bound`, `_expiry_detail`, `_min_detail`,
  `_empty_reason_detail`, `_require_accepted_expiry`, `_scan_entries`, `_record_unmeasured`,
  `_missing_min`, `_valid_entry`, `baseline_subject_is_ineligible`, `_finding_result`, `_verdict_failure`, `_max_verdict`,
  `_min_verdict`, `_evaluate_finding`, `_accumulate_verdict`, `_prune_entry`, `pruned_entries`,
  `_needs_recording`, `_recorded_extras`, `_recorded_bound`, `recorded_entries`.
- `quality_gate/source_chars.py` removed `_unscanned`, `_domain_subjects`.
- `quality_gate/static_findings.py` removed `measured_subjects`.
- `quality_gate/test_cost.py` removed `_ConfirmedCosts.entries_with_evidence`,
  `_baseline_domain` and the baseline-only fields `_SuiteCosts.complete` and
  `_ConfirmedCosts.unmeasured`.
- `quality_gate/trust.py` (since removed with the protected-input mechanism) removed
  `_not_applied`, `Trust.publish_prune`, `_baseline_names`,
  `_entries_from_bytes`, `_rev_entries`, `_candidate_entries`, `_merge_entries`,
  `_check_baseline_name`, `_baseline_status`, `_CandidateBaseline`, `_merged_baseline`,
  `_required_candidate_entries`, `_candidate_baseline`, `_BaselinePolicies`,
  `_BaselineAuthorization`, `RevisionPolicyView`, `_apply_baselines`, `first_parent`,
  `layer_diff_base`, `revision_has_policy`, `_revision_content`, `_revision_relative_name`,
  `_stage_baseline`, `_drop_class_check_assignments`, `_unregistered_adapter`,
  `_drop_unregistered_checks`, `RevisionPolicyError`, `revision_config`,
  `_stage_revision_baselines`, `read_revision_config`, `_resolve_revision`,
  `revision_staging_area`, `revision_tree`.
- `quality_gate/variant_dispatch.py` removed `_variant_occurrence`, `_print_literal_violations`.
- `quality_gate/verification.py` removed `_verification_baseline`.
- `quality_gate/worklist.py` removed `_NoteReport`, `_SlackReport`, `_Note`, `_Slack`,
  `_qualifies`, `_finding_file`, `_churn`, `_debt_only`, `_debt_entries`, `_findings_by_subject`,
  `_missing_entry_note`, `_WorklistFinding`, `_entry_row`, `_check_debt`, `_collect`,
  `_collect_slack`, `_note_text`, `_print_slack`, `_print_notes`, `_print_layer_status`,
  `_worklist_output`, `_DebtRowReport`, `_CheckDebtReport`, `_DebtReport`, `_DebtRow`,
  `_CheckDebt`, `_read_debt_baselines`, `_check_debts`, `_debt_total`, `_print_debt_report`,
  `_debt_document`, `_read_debt`, `_debt_advisories`, `command_debt`.

The repository map still ranks blocking findings. Its worklist row types, ranking
function and location helper became private when their other callers were removed.
The Git churn reader is private to `quality_gate/gate_result.py`, its only user.

The unused check reaches a fixed point over live production reach across Python, Emacs
Lisp and shell. The chain-and-cycle fixtures exercise two links and two mutually recursive
definitions in each language. Running the same check on the gate’s own tree reports zero
unused definitions.
