"""Governed catalogue for FINZANJIR's sixteen architecture layers.

Layer status is an engineering snapshot, not certification or source approval.
All runtime examples remain synthetic and production capabilities stay gated.
"""
from __future__ import annotations

from typing import Any

LAYERS: list[dict[str, Any]] = [
    {"id":"L01","name":"Evidence & Data Provenance","status":"partial","status_detail":"Synthetic provenance references exist; external source authentication is not implemented.","controls":["source_ref_required","observed_at_and_method","source_authentication_state","immutable_evidence_link"],"depends_on":[],"requirement_ids":["REQ-001"],"next_gate":"Authenticate authorised sources and make source-to-result replay reproducible."},
    {"id":"L02","name":"Data Quality & Reliability","status":"partial","status_detail":"Synthetic completeness, duplicate, stale and conflict checks exist; bank schemas and source freshness contracts do not.","controls":["required_field_completeness","duplicate_detection","staleness_detection","conflict_detection","quality_failure_propagation"],"depends_on":["L01"],"requirement_ids":["REQ-002"],"next_gate":"Define approved source schemas, temporal consistency and failure propagation."},
    {"id":"L03","name":"Risk & Uncertainty","status":"partial","status_detail":"Synthetic explainable scoring and shadow detection exist; weights are not calibrated and formal signals are not active.","controls":["reason_codes","missing_evidence_visibility","uncertainty_separation","uncalibrated_score_warning","no_guilt_inference"],"depends_on":["L01","L02"],"requirement_ids":["REQ-003"],"next_gate":"Approve formal signal mapping, uncertainty method, weights and independent FP/FN calibration."},
    {"id":"L04","name":"Human Oversight & Correction","status":"partial","status_detail":"Synthetic review and appeal workflows plus a declarative role policy exist; verified principal identity and production RBAC enforcement do not.","controls":["human_review_required","appeal_intake","correction_audit","role_permission_contract","reviewer_separation","reviewer_identity_gate"],"depends_on":["L01","L03"],"requirement_ids":["REQ-004"],"next_gate":"Implement verified reviewer identity, RBAC and append-only correction propagation."},
    {"id":"L05","name":"Rule & Model Governance","status":"partial","status_detail":"Read-only source registry and research validation exist; approval, release and rollback are not implemented.","controls":["versioned_registry","approval_separation","shadow_evaluation","signed_release","rollback"],"depends_on":["L03","L04","L13"],"requirement_ids":["REQ-005"],"next_gate":"Build approved rule registry, authorised approvals, signed releases and rollback."},
    {"id":"L06","name":"Data Disclosure & Sharing Control","status":"boundary_enforced","status_detail":"External sharing remains disabled; a declarative field-disclosure matrix exists but is not connected to production serializers or export enforcement.","controls":["external_sharing_disabled","purpose_binding","recipient_allowlist","field_minimisation_contract","consent_or_lawful_basis","export_execution_disabled"],"depends_on":["L01","L10"],"requirement_ids":["REQ-006"],"next_gate":"Implement purpose, recipient, lawful-basis and field-level disclosure policy before any sharing."},
    {"id":"L07","name":"Automation Safety & Control","status":"boundary_enforced","status_detail":"No bank actions are exposed; retry, timeout and action orchestration controls remain future work.","controls":["bank_actions_disabled","explicit_action_allowlist","safe_stop","human_escalation","idempotent_execution"],"depends_on":["L04","L05","L14"],"requirement_ids":["REQ-007"],"next_gate":"Keep bank actions disabled; design safe-stop, idempotency and human escalation controls."},
    {"id":"L08","name":"Transaction Chain & Case Correlation","status":"partial","status_detail":"Tenant-scoped synthetic events, explicit Case links, evidence graph and exact-reference Cross-Match exist.","controls":["event_provenance","explicit_case_link","exact_reference_match","missing_link_visibility","no_inferred_identity"],"depends_on":["L01","L02","L03"],"requirement_ids":["REQ-008"],"next_gate":"Define authorised event contracts, event-time semantics and verified entity-resolution policy."},
    {"id":"L09","name":"Citizen Transparency & Appeal","status":"partial","status_detail":"Synthetic appeal intake and review APIs plus a citizen field-visibility contract exist; citizen identity and privacy-filtered portal enforcement do not.","controls":["plain_language_status","appeal_intake","correction_request","citizen_field_visibility_contract","privacy_filtered_response","verified_citizen_identity"],"depends_on":["L04","L10"],"requirement_ids":["REQ-009"],"next_gate":"Design citizen identity, privacy-filtered access, notifications and approved statutory workflow."},
    {"id":"L10","name":"Privacy & Data Lifecycle","status":"partial","status_detail":"Synthetic retention policies and disposition review requests are persisted and audit-trailed; physical deletion, archive execution and backup expiry remain disabled.","controls":["data_inventory","purpose_and_legal_basis","synthetic_retention_policy","audited_disposition_request","reviewer_separation_of_duties","policy_category_match","manual_execution_gate","backup_expiry"],"depends_on":["L01","L06"],"requirement_ids":["REQ-010"],"next_gate":"Approve lawful retention schedule and implement verified data inventory, deletion/archive execution, backup expiry and restoration controls."},
    {"id":"L11","name":"Security Incident Response","status":"partial","status_detail":"Synthetic incident register, tenant-scoped status transitions and audit history exist; alerting, containment execution, credential revocation and recovery drills are disabled.","controls":["incident_classification","escalation_owner","audited_status_transitions","containment_recommendation","evidence_preservation","credential_revocation_gate","recovery_drill"],"depends_on":["L01","L10","L15"],"requirement_ids":["REQ-011"],"next_gate":"Define incident playbooks, operational alerting, evidence preservation, authorised containment, credential revocation and recovery exercises."},
    {"id":"L12","name":"Knowledge Governance & AI Reliability","status":"partial","status_detail":"Versioned synthetic knowledge entries, source locators, uncertainty, conflict review, human approval and abstention on unknown topics exist; source authentication and independent answer evaluation do not.","controls":["source_citations","source_authentication_state","unknown_answer_abstention","conflict_disclosure","knowledge_versioning","reviewer_separation","human_approval"],"depends_on":["L01","L02","L13"],"requirement_ids":["REQ-012"],"next_gate":"Connect approved source documents, verify source authenticity and evaluate retrieval/answer quality independently before any real knowledge use."},
    {"id":"L13","name":"Testing & Independent Evaluation","status":"partial","status_detail":"CI covers SQLite and PostgreSQL; independent evaluation and complete requirement-to-test evidence traceability remain open.","controls":["requirement_test_mapping","sqlite_ci","postgresql_ci","reproducible_fixtures","independent_evaluation"],"depends_on":["L01","L02"],"requirement_ids":["REQ-013","REQ-017","REQ-019","REQ-020","REQ-024"],"next_gate":"Link every requirement to real tests and retained run evidence; obtain independent evaluation."},
    {"id":"L14","name":"Bank Integration Readiness","status":"blocked","status_detail":"Bank integration is disabled pending written authorisation, data contract, security and sandbox approvals.","controls":["bank_integration_disabled","written_authorisation_required","field_level_contract_required","sandbox_required","signed_message_and_replay_controls","audited_readiness_register","independent_and_bank_approval_gate"],"depends_on":["L01","L06","L07","L10"],"requirement_ids":["REQ-014"],"next_gate":"Obtain bank agreement, approved data contract, sandbox and security integration design."},
    {"id":"L15","name":"Performance & Capacity Management","status":"partial","status_detail":"A bounded in-process synthetic rule-evaluation benchmark and explicit unmeasured capacity dimensions exist; HTTP concurrency, database throughput, memory and recovery are not measured.","controls":["bounded_latency_measurement","throughput_probe","explicit_unmeasured_dimensions","safe_benchmark_limits","slo_not_defined"],"depends_on":["L11","L13"],"requirement_ids":["REQ-015"],"next_gate":"Define workload model and SLOs; add reproducible HTTP/database load, resource, saturation and recovery tests."},
    {"id":"L16","name":"Impact & Harm Reduction","status":"partial","status_detail":"A synthetic confusion-matrix and cohort metric harness with explicit denominators exists; authorised labels, pilot baseline and real-world harm measurements do not.","controls":["false_positive_metrics","false_negative_metrics","metric_denominators","cohort_analysis","zero_denominator_null","harm_review","causal_claim_restriction"],"depends_on":["L03","L04","L13"],"requirement_ids":["REQ-016","REQ-023"],"next_gate":"Approve metric dictionary and pilot baseline, establish authorised labels, review cohort sample adequacy and independently assess harm."},
]

CROSS_CUTTING = [
    {"id":"X-SEC","name":"Security & access governance","requirement_ids":["REQ-018","REQ-021"],"status":"blocked","scope":"RBAC, least privilege, tenant isolation and egress controls."},
    {"id":"X-FAULT","name":"Fault tolerance & replay safety","requirement_ids":["REQ-022"],"status":"not_implemented","scope":"Idempotency keys, retry policy, outbox and fault-injection."},
    {"id":"X-RELEASE","name":"Release governance","requirement_ids":["REQ-024"],"status":"partial","scope":"Required CI checks, reviewer approval and signed release checklist."},
]

def get_layer_architecture() -> dict[str, Any]:
    counts: dict[str, int] = {}
    for layer in LAYERS:
        counts[layer["status"]] = counts.get(layer["status"], 0) + 1
    return {
        "product": "FINZANJIR",
        "architecture_version": "16-layer-governance-v1",
        "stage": "synthetic_prototype",
        "source_approval": "TAKLIF / TASDIQLANMAGAN",
        "production_certified": False,
        "bank_integration": "disabled",
        "transaction_actions": "not_supported",
        "layer_count": len(LAYERS),
        "status_counts": counts,
        "layers": LAYERS,
        "cross_cutting_controls": CROSS_CUTTING,
        "dependency_policy": "Dependencies describe design order, not proof that a dependency is production-ready.",
        "authority_boundary": "Signal is not proof; risk score is not guilt; Case is not a final decision; AI is not the decision-maker; only the bank may decide bank-side transaction actions.",
    }

def get_layer(layer_id: str) -> dict[str, Any] | None:
    return next((layer for layer in LAYERS if layer["id"] == layer_id), None)
