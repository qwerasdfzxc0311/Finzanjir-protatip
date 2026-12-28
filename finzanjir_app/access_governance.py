"""Declarative access policy and role-aware production read serializers.

OIDC identity is verified in authentication.py; main.py applies endpoint role gates.
Production writes and external exports remain disabled.
"""
from __future__ import annotations
from typing import Any

ROLE_PERMISSIONS:dict[str,set[str]]={
 "citizen":{"case.read_own","appeal.create_own","appeal.read_own","correction.request_own"},
 "analyst":{"case.read","evidence.read","graph.read","signals.read","knowledge.read","cross_match.read"},
 "reviewer":{"case.read","case.review","evidence.read","appeal.read","appeal.review","knowledge.read","knowledge.review"},
 "privacy_officer":{"privacy.policy.read","privacy.policy.manage","privacy.request.read","privacy.request.review","disclosure.review"},
 "security_officer":{"incident.read","incident.triage","incident.containment_recommend"},
 "auditor":{"audit.verify","audit.metadata.read","requirements.read","traceability.read"},
 "bank_operator":{"case.read_authorised","bank_action.request_review"},
 "system_admin":{"access.policy.read","access.principal.manage","audit.verify"},
}
DENIED_ACTIONS={"bank_action.execute","transaction.block","transaction.freeze","transaction.reverse",
 "credential.read","secret.read","pan.read","cvv.read","otp.read","pin.read","password.read"}
SENSITIVE_FIELDS={"pan","card_number","cvv","cvc","otp","otp_value","pin","pin_code","password","password_value",
 "private_key","secret","national_id","passport_number","full_account_number"}


def _normalise_field_name(name: str) -> str:
    return "".join(character for character in name.lower() if character.isalnum())


_SENSITIVE_FIELD_KEYS = frozenset(_normalise_field_name(name) for name in SENSITIVE_FIELDS)

FIELD_SETS:dict[str,dict[str,list[str]]]={
 "case":{
  "citizen":["case_id","status","created_at","appeal_status","masked_card_last4"],
  "analyst":["case_id","status","risk_band","risk_score","reason_codes","pseudonymous_refs","rule_version","rule_manifest_sha256","created_at"],
  "reviewer":["case_id","status","risk_band","risk_score","reason_codes","evidence_refs","rule_version","rule_manifest_sha256","created_at"],
  "auditor":["case_id","event_type","actor_role","occurred_at","record_hash"],
  "bank_operator":["case_id","authorised_transaction_ref","bank_review_status"],
 },
 "evidence":{
  "citizen":["evidence_ref","source_type","observed_at","limitations"],
  "analyst":["evidence_ref","source_type","observed_at","source_authentication","limitations","created_at"],
  "reviewer":["evidence_ref","source_type","observed_at","source_authentication","limitations","created_at"],
  "auditor":["evidence_ref","source_type","created_at","record_hash"],
 },
 "appeal":{
  "citizen":["appeal_id","status","resolution","created_at","reviewer_note"],
  "reviewer":["appeal_id","case_id","issue_type","message","requested_correction","status","created_at"],
  "auditor":["appeal_id","status","reviewer_role","created_at","resolved_at"],
 },
 "audit_event":{
  "analyst":["event_id","event_type","occurred_at"],
  "reviewer":["event_id","event_type","occurred_at"],
  "auditor":["event_id","event_type","occurred_at","record_hash"],
 },
 "privacy_policy":{
  "privacy_officer":["policy_id","category","purpose","lawful_basis_status","retention_days","trigger_event","policy_version","active","created_at","enforcement_enabled"],
  "auditor":["policy_id","category","policy_version","active","created_at","enforcement_enabled"],
 },
 "privacy_request":{
  "privacy_officer":["request_id","category","subject_ref","action","reason","policy_ref","status","created_at","reviewed_at","physical_action_executed"],
  "auditor":["request_id","category","action","status","created_at","reviewed_at","physical_action_executed"],
 },
 "security_incident":{
  "security_officer":["incident_id","incident_type","severity","summary","affected_service","status","detected_at","owner_role","containment_note","resolution_note","created_at","updated_at","bank_action_executed","credential_revocation_executed","data_mode","events"],
  "auditor":["incident_id","incident_type","severity","status","detected_at","created_at","updated_at","bank_action_executed","credential_revocation_executed","data_mode","events"],
 },
 "security_incident_event":{
  "security_officer":["event_type","note","occurred_at"],
  "auditor":["event_type","occurred_at"],
 },
 "case_outcome":{
  "reviewer":["outcome_id","outcome_type","source_type","source_ref","label_quality","recorded_by_role","feedback_eligible","created_at"],
  "auditor":["outcome_id","outcome_type","source_type","label_quality","feedback_eligible","created_at"],
 },
 "signal_event":{
  "analyst":["detector_version","created_at","detected_candidate_count","data_mode"],
  "reviewer":["detector_version","created_at","detected_candidate_count","data_mode"],
 },
 "case_signal_event":{
  "analyst":["created_at","detector_version","detected_candidate_count","risk_score_effect","bank_action"],
  "reviewer":["created_at","detector_version","detected_candidate_count","risk_score_effect","bank_action"],
 },
 "knowledge_entry":{
  "analyst":["topic_key","version","status","source_authentication","authority","data_mode","created_at"],
  "reviewer":["topic_key","version","status","source_authentication","authority","data_mode","created_at","reviewed_at"],
 },
 "bank_readiness":{
  "bank_operator":["readiness_id","partner_ref","integration_scope","gates","open_items","readiness_status","external_connection_enabled","source_verification","recorded_at"],
  "system_admin":["readiness_id","partner_ref","integration_scope","gates","open_items","readiness_status","external_connection_enabled","source_verification","recorded_at"],
  "auditor":["readiness_id","readiness_status","external_connection_enabled","source_verification","recorded_at"],
 },
 "bank_data_contract":{
  "bank_operator":["contract_id","partner_ref","contract_ref","version","purpose","authorised_role","allowed_fields","retention_days","retention_trigger","transmission_channel","lawful_basis_status","data_residency_status","external_connection_enabled","source_verification","recorded_at"],
  "system_admin":["contract_id","partner_ref","contract_ref","version","purpose","authorised_role","allowed_fields","retention_days","retention_trigger","transmission_channel","lawful_basis_status","data_residency_status","external_connection_enabled","source_verification","recorded_at"],
  "auditor":["contract_id","version","purpose","allowed_fields","lawful_basis_status","data_residency_status","external_connection_enabled","source_verification","recorded_at"],
 },
 "verification_run":{
  "auditor":["evidence_id","provider","run_number","workflow_name","event_name","conclusion","commit_sha","branch_name","requirement_ids","artifact_digest","artifact_status","source_verification","recorded_at"],
  "system_admin":["evidence_id","provider","run_number","workflow_name","event_name","conclusion","commit_sha","branch_name","requirement_ids","artifact_digest","artifact_status","source_verification","recorded_at"],
 },
 "verification_finding":{
  "auditor":["finding_id","current_status","independent_review","source_verification","events"],
  "system_admin":["finding_id","current_status","independent_review","source_verification","events"],
 },
 "verification_finding_event":{
  "auditor":["event_id","finding_id","requirement_id","test_name","severity","status","defect_ref","change_ref","retest_evidence_id","recorded_at"],
  "system_admin":["event_id","finding_id","requirement_id","test_name","severity","status","defect_ref","change_ref","retest_evidence_id","recorded_at"],
 },

 "verification_run_verification":{
  "auditor":["evidence_id","record_hash_valid","source_authenticity","note"],
  "system_admin":["evidence_id","record_hash_valid","source_authenticity","note"],
 },
 "verification_finding_verification":{
  "auditor":["finding_id","event_count","hash_chain_valid","independent_review","source_authentication"],
  "system_admin":["finding_id","event_count","hash_chain_valid","independent_review","source_authentication"],
 },
 "bank_readiness_verification":{
  "bank_operator":["readiness_id","record_integrity","source_verification","source_documents_authenticated","external_connection_enabled","note"],
  "system_admin":["readiness_id","record_integrity","source_verification","source_documents_authenticated","external_connection_enabled","note"],
  "auditor":["readiness_id","record_integrity","source_verification","source_documents_authenticated","external_connection_enabled","note"],
 },
 "bank_data_contract_verification":{
  "bank_operator":["contract_id","record_integrity","source_documents_authenticated","lawful_basis_approved","data_residency_approved","external_connection_enabled","source_verification","note"],
  "system_admin":["contract_id","record_integrity","source_documents_authenticated","lawful_basis_approved","data_residency_approved","external_connection_enabled","source_verification","note"],
  "auditor":["contract_id","record_integrity","source_documents_authenticated","lawful_basis_approved","data_residency_approved","external_connection_enabled","source_verification","note"],
 },
 "case_graph":{
  "analyst":["case_id","nodes","edges","inference_performed","cross_case_matching","data_mode"],
  "reviewer":["case_id","nodes","edges","inference_performed","cross_case_matching","data_mode"],
 },
 "case_graph_node":{
  "analyst":["entity_type","entity_ref"],
  "reviewer":["entity_type","entity_ref"],
 },
 "case_graph_edge":{
  "analyst":["source","target","relationship_type","observed_at","declared_confidence","source_authentication","risk_score_effect"],
  "reviewer":["source","target","relationship_type","observed_at","declared_confidence","source_authentication","risk_score_effect"],
 },
 "cross_match":{
  "analyst":["query","match_basis","matches","match_count","finding","risk_score_effect","cross_tenant_search","data_mode"],
  "reviewer":["query","match_basis","matches","match_count","finding","risk_score_effect","cross_tenant_search","data_mode"],
 },
 "cross_match_item":{
  "analyst":["case_id","source","target","relationship_type","observed_at","declared_confidence","source_authentication"],
  "reviewer":["case_id","source","target","relationship_type","observed_at","declared_confidence","source_authentication"],
 },
 "research_validation":{
  "reviewer":["validation_id","hypothesis_id","source_ref","period_start","period_end","minimised_fields","reviewer_role","decision","version","created_at","risk_engine_enabled","status_meaning"],
  "auditor":["validation_id","hypothesis_id","period_start","period_end","decision","version","created_at","risk_engine_enabled"],
 },

 "knowledge_answer":{
  "analyst":["status","answer","source","uncertainty","authority","risk_engine_effect","data_mode","reason","pending_review_count","conflicts_count"],
  "reviewer":["status","answer","source","uncertainty","authority","risk_engine_effect","data_mode","reason","pending_review_count","conflicts_count"],
 },
 "knowledge_answer_source":{
  "analyst":["source_ref","title","locator","authentication","version"],
  "reviewer":["source_ref","title","locator","authentication","version"],
 },

 "automation_intent":{
  "reviewer":["intent_id","action_type","target_ref","purpose","status","created_at","updated_at","execution","external_action_performed"],
  "security_officer":["intent_id","action_type","target_ref","purpose","status","created_at","updated_at","execution","external_action_performed"],
 },

}

def get_access_policy()->dict[str,Any]:
    return {
      "policy_version":"access-contract-v1",
      "default_decision":"DENY",
      "roles":{role:sorted(perms) for role,perms in ROLE_PERMISSIONS.items()},
      "explicit_denials":sorted(DENIED_ACTIONS),
      "sensitive_fields_never_exposed":sorted(SENSITIVE_FIELDS),
      "field_sets":FIELD_SETS,
      "identity_verification":"OIDC_JWKS_signature_issuer_audience_expiry_and_tenant_claim_validation_when_configured",
      "rbac_enforcement":"selected_production_read_routes_enforce_verified_role_claims; writes_disabled",
      "serializer_enforcement":"selected_production_read_allowlists_connected_with_least_privilege_multi_role_selection; export_serializers_not_connected",
      "production_writes_enabled":False,
      "export_execution":"disabled_pending_privacy_review",
      "tenant_isolation":"demo_pinned_in_demo; production_reads_bind_to_verified_oidc_tenant_claim; write_paths_disabled",
    }

def evaluate_access(role:str,action:str,resource:str)->dict[str,Any]:
    normal_role=role.strip().lower()
    normal_action=action.strip().lower()
    if normal_action in DENIED_ACTIONS:
        allowed=False; reason="Action is explicitly prohibited by the FINZANJIR authority boundary."
    elif normal_role not in ROLE_PERMISSIONS:
        allowed=False; reason="Unknown role; default-deny policy applies."
    elif normal_action not in ROLE_PERMISSIONS[normal_role]:
        allowed=False; reason="Role does not have this permission."
    else:
        allowed=True; reason="Permission exists in the declarative policy; identity and tenant enforcement are not verified."
    return {"role":normal_role,"action":normal_action,"resource":resource,
      "decision":"ALLOW_POLICY_ONLY" if allowed else "DENY",
      "allowed_by_policy":allowed,"enforced_in_production":False,
      "reason":reason,"identity_verified":False,"data_mode":"synthetic"}

def _allowed_fields(role: str, resource: str) -> list[str]:
    return [
        field for field in FIELD_SETS.get(resource, {}).get(role, [])
        if _normalise_field_name(field) not in _SENSITIVE_FIELD_KEYS
    ]


def visible_fields(role:str,resource:str)->dict[str,Any]:
    normal_role=role.strip().lower(); normal_resource=resource.strip().lower()
    fields=_allowed_fields(normal_role, normal_resource)
    return {"role":normal_role,"resource":normal_resource,"visible_fields":fields,
      "sensitive_fields_denied":sorted(SENSITIVE_FIELDS),
      "field_policy_defined":bool(fields),"enforcement":"policy_catalogue_with_selected_production_read_serializers_connected"}


# L06 disclosure preview policy. This is a dry-run evaluator, never an export executor.
DISCLOSURE_PURPOSES = {
    "case": {"fraud_case_review": {"analyst", "reviewer", "bank_operator"},
             "citizen_appeal": {"citizen", "reviewer"},
             "audit_review": {"auditor"}, "privacy_review": {"privacy_officer"}},
    "evidence": {"fraud_case_review": {"analyst", "reviewer"},
                 "audit_review": {"auditor"}, "privacy_review": {"privacy_officer"}},
    "appeal": {"citizen_appeal": {"citizen", "reviewer"},
               "audit_review": {"auditor"}, "privacy_review": {"privacy_officer"}},
}
DISCLOSURE_RECIPIENTS = {"SYN-PRIVACY-REVIEW", "SYN-BANK-PARTNER-01", "SYN-AUDIT-REVIEW"}


def evaluate_disclosure(role: str, resource: str, requested_fields: list[str],
                        purpose: str, recipient_ref: str,
                        lawful_basis_status: str, consent_status: str,
                        synthetic: bool) -> dict[str, Any]:
    normal_role = role.strip().lower()
    normal_resource = resource.strip().lower()
    purpose_roles = DISCLOSURE_PURPOSES.get(normal_resource, {}).get(purpose, set())
    field_policy = visible_fields(normal_role, normal_resource)
    requested = list(dict.fromkeys(field.strip().lower() for field in requested_fields if field.strip()))
    allowed_by_role = set(field_policy["visible_fields"])
    sensitive = set(SENSITIVE_FIELDS)
    denied_fields = sorted(field for field in requested if field in sensitive or field not in allowed_by_role)
    preview_fields = sorted(field for field in requested if field in allowed_by_role and field not in sensitive)
    checks = {
        "synthetic_only": synthetic is True,
        "purpose_resource_supported": bool(purpose_roles),
        "role_purpose_match": normal_role in purpose_roles,
        "recipient_allowlisted": recipient_ref in DISCLOSURE_RECIPIENTS,
        "lawful_basis_operator_marked_approved": lawful_basis_status == "approved",
        "consent_or_exception_operator_marked": consent_status in {"granted", "not_required"},
        "requested_fields_allowed": not denied_fields and bool(requested),
    }
    passed = all(checks.values())
    return {
        "decision": "PREVIEW_ONLY" if passed else "DENY",
        "role": normal_role, "resource": normal_resource, "purpose": purpose,
        "recipient_ref": recipient_ref,
        "requested_fields": requested, "preview_fields": preview_fields,
        "denied_fields": denied_fields, "checks": checks,
        "external_sharing_enabled": False, "export_execution": "disabled",
        "preview_only": True, "identity_verified": False,
        "lawful_basis_verified": False, "consent_verified": False,
        "source_verification": "operator_supplied_unverified",
        "limitations": [
            "This is a synthetic policy preview, not a disclosure authorisation.",
            "Identity, recipient ownership, lawful basis and consent are not authenticated.",
            "The result is not connected to production serializers, downloads or external sharing.",
        ],
    }


def filter_record_fields(role: str, resource: str, record: dict[str, Any]) -> dict[str, Any]:
    """Return only the role/resource allowlist; unknown roles/resources fail closed."""
    normal_role = role.strip().lower()
    normal_resource = resource.strip().lower()
    allowed = set(_allowed_fields(normal_role, normal_resource))
    if not allowed or not isinstance(record, dict):
        return {}

    candidate: dict[str, Any] = record
    if normal_resource in {"security_incident", "verification_finding"}:
        events = record.get("events")
        if isinstance(events, list):
            nested_resource = "security_incident_event" if normal_resource == "security_incident" else "verification_finding_event"
            candidate = dict(record)
            candidate["events"] = [
                filter_record_fields(normal_role, nested_resource, item)
                for item in events if isinstance(item, dict)
            ]
    if normal_resource == "case_graph":
        candidate = dict(record)
        candidate["nodes"] = [
            filter_record_fields(normal_role, "case_graph_node", item)
            for item in record.get("nodes", []) if isinstance(item, dict)
        ]
        candidate["edges"] = [
            filter_record_fields(normal_role, "case_graph_edge", item)
            for item in record.get("edges", []) if isinstance(item, dict)
        ]
    if normal_resource in {"case_graph_edge", "cross_match_item"}:
        candidate = dict(record)
        for key in ("source", "target"):
            if isinstance(record.get(key), dict):
                candidate[key] = filter_record_fields(normal_role, "case_graph_node", record[key])
    if normal_resource == "cross_match":
        candidate = dict(record)
        candidate["matches"] = [
            filter_record_fields(normal_role, "cross_match_item", item)
            for item in record.get("matches", []) if isinstance(item, dict)
        ]
    if normal_resource == "knowledge_answer":
        candidate = dict(record)
        if isinstance(record.get("source"), dict):
            candidate["source"] = filter_record_fields(normal_role, "knowledge_answer_source", record["source"])
        if isinstance(record.get("conflicts"), list):
            candidate["conflicts_count"] = len(record["conflicts"])
            candidate.pop("conflicts", None)
    if normal_resource == "signal_event":
        candidate = {
            "detector_version": record.get("detector_version"),
            "created_at": record.get("created_at"),
            "detected_candidate_count": (
                record.get("detected_candidate_count")
                if isinstance(record.get("detected_candidate_count"), int)
                else (record.get("detection", {}).get("detected_candidate_count")
                      if isinstance(record.get("detection"), dict) else None)
            ),
            "data_mode": "synthetic",
        }
    if normal_resource == "case_signal_event":
        candidate = {
            "created_at": record.get("created_at"),
            "detector_version": record.get("detector_version"),
            "detected_candidate_count": record.get("detected_candidate_count"),
            "risk_score_effect": False,
            "bank_action": False,
        }
    if normal_resource == "case":
        summary = record.get("summary") if isinstance(record.get("summary"), dict) else {}
        indicators = summary.get("indicators", []) if isinstance(summary, dict) else []
        if not isinstance(indicators, list):
            indicators = []
        valid_indicators = [item for item in indicators if isinstance(item, dict)]
        candidate = {
            "case_id": record.get("case_id"),
            "status": record.get("status"),
            "risk_score": record.get("risk_score"),
            "risk_band": record.get("risk_band"),
            "rule_version": record.get("rule_version"),
            "rule_manifest_sha256": record.get("rule_manifest_sha256"),
            "created_at": record.get("created_at"),
            "reason_codes": sorted({item["indicator_id"] for item in valid_indicators
                                    if isinstance(item.get("indicator_id"), str)}),
            "evidence_refs": sorted({item["evidence_ref"] for item in valid_indicators
                                     if isinstance(item.get("evidence_ref"), str) and item["evidence_ref"].startswith("SYN-")}),
            "pseudonymous_refs": [],
        }

    return {
        key: candidate[key]
        for key in sorted(allowed)
        if key in candidate and key not in SENSITIVE_FIELDS
    }
