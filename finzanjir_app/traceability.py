"""Honest requirement-to-test traceability for the 24 source requirements.

Only exact test function names found in the repository are listed. A test's presence
is not a claim that the source requirement is fully accepted or independently verified.
"""
from __future__ import annotations

from typing import Any

TRACE: dict[str, dict[str, Any]] = {
    "REQ-001": {"tests":["test_rules_and_case_evidence_are_traceable","test_case_evidence_requires_timezone_aware_iso_timestamp","test_indicator_provenance_is_explained_but_unverified_reliability_does_not_change_score"],"coverage":"partial","gap":"External source authentication and immutable source-to-result replay are not tested."},
    "REQ-002": {"tests":["test_synthetic_data_quality_detects_duplicates_missing_and_conflicts","test_data_quality_rejects_non_synthetic_and_sensitive_fields","test_data_quality_blocks_camelcase_secrets_and_raw_identifiers_but_allows_refs"],"coverage":"partial","gap":"Approved bank schemas, freshness contracts and temporal consistency are not tested."},
    "REQ-003": {"tests":["test_high_risk_synthetic_flow_opens_case_and_audit_verifies","test_indicator_provenance_is_explained_but_unverified_reliability_does_not_change_score","test_synthetic_event_detector_evaluates_all_15_source_signals_without_scoring"],"coverage":"partial","gap":"Formal uncertainty model, calibrated weights and independent FP/FN evaluation are absent."},
    "REQ-004": {"tests":["test_case_is_tenant_scoped_and_requires_human_review","test_synthetic_appeal_lifecycle_is_audited_without_mutating_evidence","test_appeal_requires_synthetic_mode_and_duplicate_request_ref_is_rejected","test_access_policy_defaults_to_deny_and_never_grants_bank_actions"],"coverage":"partial","gap":"Verified reviewer identity, RBAC and append-only downstream correction propagation are absent."},
    "REQ-005": {"tests":["test_source_signal_registry_is_complete_read_only_and_not_activated","test_research_validation_gate_is_persisted_and_never_activates_scoring"],"coverage":"partial","gap":"Authorised approvals, signed releases, shadow release gates and rollback are not implemented."},
    "REQ-006": {"tests":["test_production_mode_disables_all_writes_until_rbac_is_available","test_field_disclosure_contract_excludes_sensitive_fields_and_unknown_roles","test_l14_bank_data_contract_is_minimised_versioned_and_hash_verified","test_l14_bank_data_contract_rejects_sensitive_fields_non_synthetic_and_duplicate_version"],"coverage":"partial","gap":"A minimised, purpose/role/retention/channel data-contract metadata registry now exists, but it is not yet enforced by live serializers, exports or outbound connectors; recipient registry and lawful-basis enforcement remain absent."},
    "REQ-007": {"tests":["test_synthetic_event_detector_evaluates_all_15_source_signals_without_scoring","test_synthetic_signal_event_ingestion_is_idempotent_and_audited","test_signal_event_ingestion_rejects_non_synthetic_payload"],"coverage":"boundary_only","gap":"No bank action exists; timeout, retry orchestration and human escalation are not tested."},
    "REQ-008": {"tests":["test_case_graph_requires_existing_evidence_and_never_infers_links","test_case_graph_rejects_edges_without_case_evidence","test_cross_match_returns_only_explicit_exact_reference_links","test_case_signal_event_link_requires_explicit_review_and_is_idempotent"],"coverage":"partial","gap":"Authorised event contracts, event-time semantics and verified entity resolution are absent."},
    "REQ-009": {"tests":["test_synthetic_appeal_lifecycle_is_audited_without_mutating_evidence","test_appeal_requires_synthetic_mode_and_duplicate_request_ref_is_rejected","test_field_disclosure_contract_excludes_sensitive_fields_and_unknown_roles"],"coverage":"partial","gap":"Citizen authentication and privacy-filtered citizen portal are not implemented."},
    "REQ-010": {"tests":["test_privacy_retention_policy_and_disposition_workflow_is_audited_and_non_destructive","test_privacy_disposition_demo_mode_ignores_tenant_header_and_cannot_be_redecided","test_privacy_disposition_requires_matching_policy_category_and_separate_reviewer"],"coverage":"partial","gap":"Physical deletion/archive execution, lawful retention approval and backup expiry/restore are not implemented."},
    "REQ-011": {"tests":["test_security_incident_lifecycle_records_transitions_and_never_executes_actions","test_security_incidents_demo_mode_ignores_tenant_header_and_requires_timezone_aware_detection"],"coverage":"partial","gap":"Operational alerting, containment execution, credential revocation and recovery drills are not implemented."},
    "REQ-012": {"tests":["test_knowledge_entry_requires_review_and_returns_source_backed_demo_answer","test_knowledge_conflicts_cannot_be_approved_and_new_version_supersedes_old","test_knowledge_api_rejects_non_synthetic_and_personal_data"],"coverage":"partial","gap":"Source authentication, document ingestion, retrieval evaluation, answer quality metrics and independent review remain unimplemented."},
    "REQ-013": {"tests":["test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified","test_layer_requirements_registry_contains_24_unapproved_source_requirements","test_sixteen_layer_architecture_is_complete_and_explicit_about_gates","test_l13_verification_run_evidence_is_persisted_audited_and_immutable","test_l13_finding_chain_links_requirement_test_run_defect_change_and_retest","test_l13_finding_chain_rejects_unmapped_tests_invalid_transitions_and_bad_retests"],"coverage":"partial","gap":"A persisted append-only requirement→test→run→finding→defect/change→retest chain now exists for synthetic operator-supplied evidence; signed release provenance, authenticated reviewer identities and pinned fixture/environment reruns remain outstanding. A distinct actor can record a second-person review attestation, but its identity is operator-supplied and not authenticated."},
    "REQ-014": {"tests":["test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified","test_production_startup_fails_closed_without_postgres","test_production_mode_disables_all_writes_until_rbac_is_available","test_l14_bank_integration_readiness_is_audited_and_never_enables_connection","test_l14_bank_integration_readiness_rejects_non_synthetic_and_incomplete_gate_set","test_l14_readiness_record_integrity_detects_tampering_and_is_tenant_scoped","test_l14_bank_data_contract_is_minimised_versioned_and_hash_verified","test_l14_bank_data_contract_rejects_sensitive_fields_non_synthetic_and_duplicate_version"],"coverage":"blocked","gap":"A minimised versioned contract metadata record is validated and hash-checked, but bank authorisation, source-document authentication, sandbox connectivity, mTLS/OAuth and live integration tests do not exist."},
    "REQ-015": {"tests":["test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified","test_l15_bounded_performance_benchmark_is_read_only_and_reports_limits","test_l15_bounded_concurrency_probe_is_synthetic_and_has_no_side_effects","test_l15_storage_roundtrip_probe_cleans_synthetic_rows_and_is_write_guarded","test_readiness_reflects_l15_and_l16_measurement_harnesses"],"coverage":"partial","gap":"HTTP concurrency, database throughput, memory, saturation, recovery and SLO tests remain absent."},
    "REQ-016": {"tests":["test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified","test_case_outcome_is_audited_but_synthetic_labels_are_not_feedback_eligible","test_l16_synthetic_impact_metrics_have_correct_denominators_and_cohorts","test_l16_zero_denominator_is_null_and_non_synthetic_labels_are_rejected","test_l16_harm_metrics_are_denominated_and_fixture_digest_is_reproducible","test_l16_rejects_upheld_appeal_without_submission_and_duplicate_sample_refs","test_l16_kpi_governance_requires_full_specification_before_pilot"],"coverage":"partial","gap":"Synthetic appeal, correction, repeat-error, privacy-incident and recovery indicators are available, but no pilot baseline, authorised labels, subgroup adequacy or measured real-world harm reduction exists."},
    "REQ-017": {"tests":["test_layer_requirements_registry_contains_24_unapproved_source_requirements","test_l13_verification_run_evidence_is_persisted_audited_and_immutable","test_l13_finding_chain_links_requirement_test_run_defect_change_and_retest","test_l13_finding_chain_rejects_unmapped_tests_invalid_transitions_and_bad_retests"],"coverage":"partial","gap":"The append-only synthetic chain now links requirement, mapped test, source run, defect, change and successful retest. Artifact linkage is optional; source records are operator-supplied and independent review is still required."},
    "REQ-018": {"tests":["test_production_mode_disables_all_writes_until_rbac_is_available","test_access_policy_defaults_to_deny_and_never_grants_bank_actions"],"coverage":"partial","gap":"Write lock is not equivalent to tested egress denial or revoked-source permission enforcement."},
    "REQ-019": {"tests":["test_research_validation_migrates_legacy_table_with_source_reference","test_l13_verification_run_evidence_is_persisted_audited_and_immutable","test_l13_verification_evidence_rejects_non_synthetic_and_invalid_requirement_ids","test_l13_finding_chain_links_requirement_test_run_defect_change_and_retest","test_l13_finding_chain_rejects_unmapped_tests_invalid_transitions_and_bad_retests"],"coverage":"partial","gap":"No independent reviewer rerun with pinned environment and fixture digest is recorded."},
    "REQ-020": {"tests":["test_requirement_traceability_maps_only_existing_test_functions"],"coverage":"partial","gap":"The test verifies that every mapped test name exists in the current test module; a pinned before/after baseline comparison and explicit regression report are not yet retained."},
    "REQ-021": {"tests":["test_access_policy_defaults_to_deny_and_never_grants_bank_actions","test_field_disclosure_contract_excludes_sensitive_fields_and_unknown_roles","test_readiness_reflects_l04_l06_l09_access_contracts"],"coverage":"partial","gap":"The role/field policy is declarative only; verified principals, endpoint/serializer enforcement, export authorization and production RBAC/ABAC are not implemented."},
    "REQ-022": {"tests":["test_synthetic_signal_event_ingestion_is_idempotent_and_audited","test_case_signal_event_link_requires_explicit_review_and_is_idempotent"],"coverage":"partial","gap":"No timeout/disconnect fault-injection or transactional outbox recovery test exists."},
    "REQ-023": {"tests":["test_l16_synthetic_impact_metrics_have_correct_denominators_and_cohorts","test_l16_zero_denominator_is_null_and_non_synthetic_labels_are_rejected","test_l16_kpi_governance_requires_full_specification_before_pilot"],"coverage":"partial","gap":"Pilot baseline, authorised real labels, subgroup adequacy and independent harm evaluation remain absent."},
    "REQ-024": {"tests":["test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified","test_release_ci_workflow_contains_required_validation_jobs"],"coverage":"partial","gap":"The CI job fails when dashboard, SQLite or PostgreSQL checks fail, but GitHub branch protection and mandatory reviewer approval are not enabled; a merge can bypass the checks."},
}

def get_traceability() -> dict[str, Any]:
    rows = []
    counts: dict[str, int] = {}
    for index in range(1, 25):
        req_id = f"REQ-{index:03d}"
        item = TRACE[req_id]
        status = item["coverage"]
        counts[status] = counts.get(status, 0) + 1
        rows.append({
            "req_id": req_id,
            "test_names": item["tests"],
            "test_count": len(item["tests"]),
            "coverage": status,
            "test_source_present": bool(item["tests"]),
            "ci_pass_claim": False,
            "gap": item["gap"],
        })
    return {
        "source_status": "TAKLIF / TASDIQLANMAGAN",
        "requirement_count": len(rows),
        "mapped_test_count": sum(row["test_count"] for row in rows),
        "requirements_with_test_source": sum(1 for row in rows if row["test_source_present"]),
        "requirements_without_direct_test": [row["req_id"] for row in rows if not row["test_source_present"]],
        "coverage_counts": counts,
        "ci_pass_claim": False,
        "note": "This endpoint maps exact test function names found in the repository. It does not assert that each test passed, fully satisfies a source requirement, or constitutes independent evaluation.",
        "requirements": rows,
    }
