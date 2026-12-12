"""Declarative access and field-disclosure policy contract.

This is a policy catalogue/evaluation helper, not verified identity, session auth,
or production enforcement. Production writes remain disabled in main.py.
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

FIELD_SETS:dict[str,dict[str,list[str]]]={
 "case":{
  "citizen":["case_id","status","created_at","appeal_status","masked_card_last4"],
  "analyst":["case_id","risk_band","risk_score","reason_codes","pseudonymous_refs","created_at"],
  "reviewer":["case_id","risk_band","risk_score","reason_codes","evidence_refs","review_history"],
  "auditor":["case_id","event_type","actor_role","occurred_at","record_hash"],
  "bank_operator":["case_id","authorised_transaction_ref","bank_review_status"],
 },
 "evidence":{
  "citizen":["evidence_ref","source_type","observed_at","limitations"],
  "analyst":["evidence_ref","source_type","observed_at","source_authentication","limitations"],
  "reviewer":["evidence_ref","source_type","observed_at","source_authentication","review_notes","limitations"],
  "auditor":["evidence_ref","source_type","created_at","record_hash"],
 },
 "appeal":{
  "citizen":["appeal_id","status","resolution","created_at","reviewer_note"],
  "reviewer":["appeal_id","case_id","issue_type","message","requested_correction","status"],
  "auditor":["appeal_id","status","reviewer_role","created_at","resolved_at"],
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
      "identity_verification":"not_implemented",
      "rbac_enforcement":"policy_contract_only",
      "production_writes_enabled":False,
      "export_execution":"disabled_pending_privacy_review",
      "tenant_isolation":"demo_pinned; production isolation not verified",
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

def visible_fields(role:str,resource:str)->dict[str,Any]:
    normal_role=role.strip().lower(); normal_resource=resource.strip().lower()
    fields=FIELD_SETS.get(normal_resource,{}).get(normal_role,[])
    return {"role":normal_role,"resource":normal_resource,"visible_fields":fields,
      "sensitive_fields_denied":sorted(SENSITIVE_FIELDS),
      "field_policy_defined":bool(fields),"enforcement":"not_connected_to_production_serializers"}
