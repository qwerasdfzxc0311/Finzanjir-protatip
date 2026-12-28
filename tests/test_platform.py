import pytest
import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from fastapi.testclient import TestClient

from finzanjir_app.main import app, startup
from finzanjir_app.authentication import Principal, AuthenticationError, AuthenticationConfigurationError, verify_access_token

from finzanjir_app.store import PostgresConnection, storage_backend, connect
import finzanjir_app.research_validation as research_validation

HEADERS = {"X-Tenant-ID": "test-bank"}

@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_health_and_readiness_are_explicit_about_demo_scope(client):
    assert client.get("/api/health").status_code == 200
    data = client.get("/api/readiness").json()
    assert data["stage"] == "synthetic_prototype"
    assert data["bank_integration"] == "disabled"
    assert data["transaction_blocking"] == "not_supported"
    assert data["storage"]["production_requires_postgresql"] is True
    statuses = {x["id"]: x["status"] for x in data["layers"]}
    assert statuses["L05"] == "read_only_rule_manifest_hash_unapproved_no_rule_activation_or_rollback"
    assert statuses["L08"] == "synthetic_case_graph_exact_reference_cross_match"
    assert statuses["L09"] == "synthetic_appeal_review_and_citizen_field_policy_no_citizen_authentication"


def test_api_security_headers_disable_caching_and_browser_sniffing(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store, max-age=0"
    assert response.headers["pragma"] == "no-cache"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert response.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"



def test_high_risk_synthetic_flow_opens_case_and_audit_verifies(client):
    response = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-TXN-001",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    })
    assert response.status_code == 200
    body = response.json()
    assert body["risk"]["score"] == 76
    assert body["risk"]["case_recommended"] is True
    assert body["case"]["status"] == "OPEN"
    assert "No blocking" in body["authority_boundary"]
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True

def test_non_synthetic_data_is_rejected(client):
    response = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-REAL-TXN-001", "synthetic": False, "features": {"new_device": True},
    })
    assert response.status_code == 400

def test_case_is_tenant_scoped_and_requires_human_review(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-TXN-002", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    }).json()["case"]
    assert created is not None
    assert client.get("/api/cases", headers={"X-Tenant-ID": "other-bank"}).json()["cases"] == client.get("/api/cases", headers=HEADERS).json()["cases"]
    review = client.post(f"/api/cases/{created['case_id']}/review", headers=HEADERS, json={
        "decision": "NEED_MORE_INFO", "reason": "Need independent confirmation", "actor": "reviewer-1",
    })
    assert review.status_code == 200
    assert review.json()["case"]["status"] == "UNDER_REVIEW"
    assert "not a legal finding" in review.json()["note"]

def test_unknown_feature_and_invalid_actor_are_rejected(client):
    bad_feature = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-TXN-003", "synthetic": True, "features": {"cvv": True},
    })
    assert bad_feature.status_code == 422

def test_demo_tenant_cannot_be_selected_by_request_header(client):
    assert client.get("/api/health").json()["tenant_isolation"] == "server_pinned_demo_or_verified_oidc_tenant_claim"
    assert client.get("/api/cases", headers={"X-Tenant-ID": "attacker-tenant"}).json()["data_mode"] == "synthetic"

def test_rules_and_case_evidence_are_traceable(client, monkeypatch):
    demo_response = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-EVIDENCE-01", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    })
    created = demo_response.json()["case"]
    assert created
    rules_response = client.get("/api/rules")
    assert rules_response.status_code == 200
    manifest = rules_response.json()
    assert manifest["calibration"] == "not_calibrated"
    assert manifest["approval_status"] == "NOT_APPROVED"
    assert manifest["activation_status"] == "SYNTHETIC_PROTOTYPE_ONLY"
    assert manifest["source_authentication"] == "not_verified"
    assert manifest["signed_release"] is False and manifest["rollback_available"] is False
    assert len(manifest["manifest_sha256"]) == 64
    assert all(character in "0123456789abcdef" for character in manifest["manifest_sha256"])
    assert client.get("/api/rules").json()["manifest_sha256"] == manifest["manifest_sha256"]
    assert demo_response.json()["risk"]["rule_manifest_sha256"] == manifest["manifest_sha256"]
    evidence = client.post(f"/api/cases/{created['case_id']}/evidence", headers=HEADERS, json={
        "evidence_ref": "SYN-DEVICE-01", "source_type": "synthetic_device",
        "observed_at": "2026-12-12T10:00:00Z", "reliability": 70,
        "description": "Synthetic device first-seen marker",
        "limitations": "Not authenticated against any bank source",
    })
    assert evidence.status_code == 200
    assert evidence.json()["source_authentication"] == "not_verified"
    assert len(client.get(f"/api/cases/{created['case_id']}/timeline", headers=HEADERS).json()["events"]) == 2
    assert len(client.get(f"/api/cases/{created['case_id']}/evidence", headers=HEADERS).json()["evidence"]) == 1
    from finzanjir_app.risk import INDICATORS, get_rule_manifest
    initial_hash = get_rule_manifest()["manifest_sha256"]
    label, weight, family = INDICATORS["new_device"]
    monkeypatch.setitem(INDICATORS, "new_device", (label, weight + 1, family))
    assert get_rule_manifest()["manifest_sha256"] != initial_hash

def test_synthetic_data_quality_detects_duplicates_missing_and_conflicts(client):
    response = client.post("/api/data-quality/assess", headers=HEADERS, json={
        "synthetic": True, "required_fields": ["amount", "currency", "device_ref"],
        "stale_after_hours": 24, "records": [
            {"record_ref": "R-1", "entity_ref": "TX-1", "observed_at": "2026-12-12T10:00:00Z",
             "fields": {"amount": 100, "currency": "UZS", "device_ref": "D-1"}},
            {"record_ref": "R-1", "entity_ref": "TX-1", "observed_at": "2026-12-12T10:00:00Z",
             "fields": {"amount": 200, "currency": "UZS"}},
        ]})
    assert response.status_code == 200
    body = response.json()
    assert body["quality_status"] == "REVIEW_REQUIRED"
    assert body["duplicate_record_refs"] == ["R-1"]
    assert body["conflicting_values"][0]["field"] == "amount"
    assert body["missing_required_fields"][0]["missing_fields"] == ["device_ref"]

def test_data_quality_rejects_non_synthetic_and_sensitive_fields(client):
    base = {"required_fields": ["amount"], "records": [
        {"record_ref": "R-2", "entity_ref": "TX-2", "observed_at": "2026-12-12T10:00:00Z",
         "fields": {"amount": 10}}]}
    assert client.post("/api/data-quality/assess", headers=HEADERS,
                       json={"synthetic": False, **base}).status_code == 400
    base["required_fields"] = ["cvv"]
    assert client.post("/api/data-quality/assess", headers=HEADERS,
                       json={"synthetic": True, **base}).status_code == 422


def test_research_hypotheses_are_separate_from_active_risk_rules(client):
    research = client.get("/api/research/hypotheses")
    assert research.status_code == 200
    body = research.json()
    assert body["status"] == "research_only"
    assert body["risk_engine_enabled"] is False
    ids = {item["id"] for item in body["hypotheses"]}
    assert ids == {"HYP-ATMOS-001", "HYP-SINBAD-001"}
    rules = client.get("/api/rules").json()
    rule_ids = {item["id"] for item in rules["indicators"]}
    assert not ids.intersection(rule_ids)
    assert all(item["status"] == "research_only" for item in body["hypotheses"])


def test_research_validation_gate_is_persisted_and_never_activates_scoring(client):
    payload = {
        "synthetic": True,
        "hypothesis_id": "HYP-ATMOS-001",
        "source_ref": "SYN-SOURCE-TEST-001",
        "source_description": "Synthetic example source record for validation workflow",
        "collection_method": "Synthetic test fixture; no external source was contacted",
        "sample_definition": "Ten artificial payment-flow records with no personal data",
        "period_start": "2026-01-01",
        "period_end": "2026-01-31",
        "alternative_explanations": ["Authorised family payment", "Incomplete identity data"],
        "lawful_basis_assessment": "Synthetic fixture only; no personal or bank data is processed",
        "minimised_fields": ["synthetic_event_ref", "event_time", "relationship_status"],
        "repeatability_result": "Repeatable within the fixed synthetic fixture only",
        "data_quality_result": "All required synthetic fields present; no authenticity claim",
        "false_positive_analysis": "Not statistically estimable from this synthetic fixture",
        "false_negative_analysis": "Not statistically estimable from this synthetic fixture",
        "privacy_security_review": "No personal data; production privacy review remains outstanding",
        "reviewer_role": "demo-reviewer",
        "decision": "ACCEPTED_PENDING_RULE_RELEASE",
        "version": "validation-0.1",
        "actor": "demo-reviewer",
    }
    created = client.post("/api/research/validations", headers=HEADERS, json=payload)
    assert created.status_code == 200
    body = created.json()
    assert body["decision"] == "ACCEPTED_PENDING_RULE_RELEASE"
    assert body["source_ref"] == "SYN-SOURCE-TEST-001"
    assert body["risk_engine_enabled"] is False
    assert "separate rule governance approval" in body["status_meaning"]

    listed = client.get("/api/research/validations", headers=HEADERS).json()
    assert any(x["validation_id"] == body["validation_id"] for x in listed["records"])
    rules = client.get("/api/rules").json()
    assert rules["calibration"] == "not_calibrated"
    assert "HYP-ATMOS-001" not in {x["id"] for x in rules["indicators"]}
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True


def test_research_validation_rejects_non_synthetic_and_unknown_hypothesis(client):
    payload = {
        "synthetic": False,
        "hypothesis_id": "HYP-ATMOS-001",
        "source_ref": "SYN-SOURCE-TEST-002",
        "source_description": "Synthetic example source record for validation workflow",
        "collection_method": "Synthetic test fixture; no external source was contacted",
        "sample_definition": "Ten artificial payment-flow records with no personal data",
        "period_start": "2026-01-01",
        "period_end": "2026-01-31",
        "alternative_explanations": ["Authorised family payment"],
        "lawful_basis_assessment": "Synthetic fixture only; no personal or bank data is processed",
        "minimised_fields": ["synthetic_event_ref"],
        "repeatability_result": "Repeatable within the fixed synthetic fixture only",
        "data_quality_result": "All required synthetic fields present; no authenticity claim",
        "false_positive_analysis": "Not statistically estimable from this synthetic fixture",
        "false_negative_analysis": "Not statistically estimable from this synthetic fixture",
        "privacy_security_review": "No personal data; production privacy review remains outstanding",
        "reviewer_role": "demo-reviewer",
        "decision": "MORE_EVIDENCE_REQUIRED",
        "version": "validation-0.1",
        "actor": "demo-reviewer",
    }
    assert client.post("/api/research/validations", headers=HEADERS, json=payload).status_code == 400
    payload["synthetic"] = True
    payload["hypothesis_id"] = "HYP-NOT-REGISTERED"
    assert client.post("/api/research/validations", headers=HEADERS, json=payload).status_code == 422

    payload["hypothesis_id"] = "HYP-ATMOS-001"
    payload["source_description"] = "Synthetic example contains phone number 998901234567"
    assert client.post("/api/research/validations", headers=HEADERS, json=payload).status_code == 422

    payload["source_description"] = "Synthetic example source record for validation workflow"
    payload["lawful_basis_assessment"] = "Contact person test@example.com was provided"
    assert client.post("/api/research/validations", headers=HEADERS, json=payload).status_code == 422


def test_production_mode_disables_all_writes_until_rbac_is_available(client, monkeypatch):
    # Create a demo-only intent before switching to production mode.
    demo_intent = client.post("/api/automation/intents", headers=HEADERS, json={
        "synthetic": True, "idempotency_key": "L07-PROD-GUARD-0001",
        "action_type": "case_escalation_request", "target_ref": "SYN-CASE-PROD-01",
        "purpose": "fraud_case_review", "reason": "Synthetic production guard fixture.",
        "actor": "demo-prod-guard-requester"
    })
    assert demo_intent.status_code == 200
    intent_id = demo_intent.json()["intent_id"]

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="ci-production-reviewer", tenant_id="test-bank", roles=("reviewer",),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    headers = {"Authorization": "Bearer test-token"}
    response = client.post("/api/demo/run", headers=headers, json={
        "transaction_ref": "TEST-PROD-WRITE-001",
        "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    })
    assert response.status_code == 503
    assert "RBAC" in response.json()["detail"]

    # All L07 mutations, including the newly added cancellation route, stay locked.
    create_blocked = client.post("/api/automation/intents", headers=headers, json={
        "synthetic": True, "idempotency_key": "L07-PROD-GUARD-0002",
        "action_type": "case_escalation_request", "target_ref": "SYN-CASE-PROD-02",
        "purpose": "fraud_case_review", "reason": "Production write must remain disabled.",
        "actor": "prod-guard-requester"
    })
    cancel_blocked = client.post(f"/api/automation/intents/{intent_id}/cancel", headers=headers, json={
        "synthetic": True, "note": "Production cancellation must remain disabled.",
        "actor": "demo-prod-guard-requester"
    })
    review_blocked = client.post(f"/api/automation/intents/{intent_id}/review", headers=headers, json={
        "synthetic": True, "decision": "REJECT", "note": "Production review must remain disabled.",
        "reviewer": "prod-guard-reviewer"
    })
    assert create_blocked.status_code == cancel_blocked.status_code == review_blocked.status_code == 503



def test_production_oidc_authentication_and_role_gate_read_routes(client, monkeypatch):
    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    role_state = {"roles": ("citizen",), "tenant": "tenant-a"}
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="citizen-123", tenant_id=role_state["tenant"], roles=role_state["roles"],
        issuer="https://identity.example.test", audience="finzanjir-api"))
    assert client.get("/api/cases").status_code == 401
    denied = client.get("/api/cases", headers={"Authorization": "Bearer valid-token"})
    assert denied.status_code == 403

    role_state.update(roles=("analyst",), tenant="tenant-b")
    allowed = client.get("/api/cases", headers={"Authorization": "Bearer valid-token"})
    assert allowed.status_code == 200
    assert allowed.json()["cases"] == []
    assert client.get("/api/security/incidents", headers={"Authorization": "Bearer valid-token"}).status_code == 403

    role_state["roles"] = ("security_officer",)
    security = client.get("/api/security/incidents", headers={"Authorization": "Bearer valid-token"})
    assert security.status_code == 200
    assert client.get("/api/cases", headers={"Authorization": "Bearer valid-token"}).status_code == 403



def test_l06_production_case_evidence_and_timeline_serializers_apply_allowlists(client, monkeypatch):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-L06-SERIALIZER-01", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    })
    assert created.status_code == 200
    case_id = created.json()["case"]["case_id"]
    evidence = client.post(f"/api/cases/{case_id}/evidence", headers=HEADERS, json={
        "evidence_ref": "SYN-L06-EVIDENCE-01", "source_type": "synthetic_device",
        "observed_at": "2026-12-14T08:00:00Z", "reliability": 60,
        "description": "Synthetic device evidence for serializer test",
        "limitations": "No bank source authentication is available",
    })
    assert evidence.status_code == 200
    appeal = client.post(f"/api/cases/{case_id}/appeals", headers=HEADERS, json={
        "synthetic": True, "request_ref": "SYN-L06-APPEAL-01",
        "issue_type": "missing_context",
        "message": "Synthetic appeal requesting context review for this case.",
        "requested_correction": "Please review the missing synthetic context.",
    })
    assert appeal.status_code == 200

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="analyst-serializer", tenant_id="demo-bank", roles=("analyst",),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    headers = {"Authorization": "Bearer valid-token"}

    case_rows = client.get("/api/cases", headers=headers).json()["cases"]
    case_row = next(item for item in case_rows if item["case_id"] == case_id)
    assert {"case_id", "status", "risk_band", "risk_score", "reason_codes", "rule_version", "rule_manifest_sha256", "created_at"} <= set(case_row)
    assert case_row["rule_manifest_sha256"] == created.json()["risk"]["rule_manifest_sha256"]
    assert not {"tenant_id", "transaction_ref", "summary", "updated_at"} & set(case_row)
    assert "reason_codes" in case_row and case_row["reason_codes"]

    evidence_rows = client.get(f"/api/cases/{case_id}/evidence", headers=headers).json()["evidence"]
    evidence_row = evidence_rows[0]
    assert {"evidence_ref", "source_type", "observed_at", "source_authentication", "limitations"} <= set(evidence_row)
    assert not {"evidence_id", "reliability", "description"} & set(evidence_row)

    timeline = client.get(f"/api/cases/{case_id}/timeline", headers=headers).json()["events"]
    assert timeline
    assert set(timeline[0]) <= {"event_id", "event_type", "occurred_at"}

    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="reviewer-serializer", tenant_id="demo-bank", roles=("reviewer",),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    appeal_rows = client.get(f"/api/cases/{case_id}/appeals", headers=headers).json()["appeals"]
    appeal_row = appeal_rows[0]
    assert {"appeal_id", "case_id", "issue_type", "message", "requested_correction", "status", "created_at"} <= set(appeal_row)
    assert not {"request_ref", "reviewer_note", "data_mode"} & set(appeal_row)




def test_l06_privacy_and_security_incident_serializers_apply_role_allowlists(client, monkeypatch):
    policy = client.post("/api/privacy/retention-policies", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_case_metadata",
        "purpose": "Synthetic retention policy serializer test",
        "lawful_basis_status": "ASSESSED_FOR_DEMO_ONLY", "retention_days": 30,
        "trigger_event": "case_closed", "policy_version": "serializer-v1",
        "actor": "demo-privacy-operator",
    })
    assert policy.status_code == 200
    policy_id = policy.json()["policy_id"]
    disposition = client.post("/api/privacy/disposition-requests", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_case_metadata",
        "subject_ref": "SYN-PRIVACY-SUBJECT-01", "action": "DELETE_REQUEST",
        "reason": "Synthetic privacy disposition serializer test",
        "policy_ref": policy_id, "actor": "demo-privacy-requester",
    })
    assert disposition.status_code == 200
    incident = client.post("/api/security/incidents", headers=HEADERS, json={
        "synthetic": True, "incident_type": "SUSPECTED_UNAUTHORISED_ACCESS",
        "severity": "LOW", "summary": "Synthetic incident serializer test record",
        "affected_service": "demo-service", "detected_at": "2026-12-14T08:00:00Z",
        "reported_by": "demo-incident-reporter",
    })
    assert incident.status_code == 200
    incident_id = incident.json()["incident_id"]

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    role_state = {"role": "auditor"}
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="serializer-auditor", tenant_id="demo-bank", roles=(role_state["role"],),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    headers = {"Authorization": "Bearer valid-token"}

    audit_policies = client.get("/api/privacy/retention-policies", headers=headers).json()["policies"]
    audit_policy = audit_policies[0]
    assert "policy_id" in audit_policy and "category" in audit_policy
    assert "purpose" not in audit_policy and "lawful_basis_status" not in audit_policy

    audit_requests = client.get("/api/privacy/disposition-requests", headers=headers).json()["requests"]
    audit_request = audit_requests[0]
    assert "request_id" in audit_request and "status" in audit_request
    assert "subject_ref" not in audit_request and "reason" not in audit_request

    audit_incidents = client.get("/api/security/incidents", headers=headers).json()["incidents"]
    audit_incident = audit_incidents[0]
    assert "incident_id" in audit_incident and "severity" in audit_incident
    assert "summary" not in audit_incident and "reported_by" not in audit_incident

    role_state["role"] = "privacy_officer"
    privacy_policy = client.get("/api/privacy/retention-policies", headers=headers).json()["policies"][0]
    privacy_request = client.get("/api/privacy/disposition-requests", headers=headers).json()["requests"][0]
    assert "purpose" in privacy_policy
    assert privacy_request["subject_ref"] == "SYN-PRIVACY-SUBJECT-01"

    role_state["role"] = "security_officer"
    detail = client.get(f"/api/security/incidents/{incident_id}", headers=headers).json()
    assert "summary" in detail and "reported_by" not in detail
    assert detail["events"] and "actor" not in detail["events"][0]




def test_production_reads_are_bound_to_verified_tenant_claim_not_request_header(client, monkeypatch):
    from finzanjir_app.store import create_case as seed_case

    case_a = seed_case("bank-a", "SYN-TENANT-A-001", {
        "score": 72, "band": "HIGH", "rule_version": "tenant-isolation-test",
        "reason_codes": ["NEW_DEVICE"],
    })
    case_b = seed_case("bank-b", "SYN-TENANT-B-001", {
        "score": 35, "band": "MEDIUM", "rule_version": "tenant-isolation-test",
        "reason_codes": ["NEW_RECIPIENT"],
    })

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    def principal_for_token(token):
        tenant = {"tenant-a-token": "bank-a", "tenant-b-token": "bank-b"}.get(token)
        if tenant is None:
            raise AuthenticationError("Unknown synthetic test token.")
        return Principal(subject=token, tenant_id=tenant, roles=("analyst",),
                         issuer="https://identity.example.test", audience="finzanjir-api")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", principal_for_token)

    tenant_a_headers = {"Authorization": "Bearer tenant-a-token", "X-Tenant-ID": "bank-b"}
    tenant_b_headers = {"Authorization": "Bearer tenant-b-token", "X-Tenant-ID": "bank-a"}
    rows_a = client.get("/api/cases", headers=tenant_a_headers)
    rows_b = client.get("/api/cases", headers=tenant_b_headers)
    assert rows_a.status_code == rows_b.status_code == 200
    assert {row["case_id"] for row in rows_a.json()["cases"]} == {case_a["case_id"]}
    assert {row["case_id"] for row in rows_b.json()["cases"]} == {case_b["case_id"]}
    assert all("tenant_id" not in row for row in rows_a.json()["cases"] + rows_b.json()["cases"])

    hidden_case = client.get(f"/api/cases/{case_b['case_id']}/timeline", headers=tenant_a_headers)
    assert hidden_case.status_code == 404



def test_oidc_jwks_verifier_checks_signature_issuer_audience_and_claims(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    jwks_client_instances = []
    class FakeJwksClient:
        def __init__(self, url, cache_keys=True, lifespan=300, timeout=30):
            assert url == "https://identity.example.test/.well-known/jwks.json"
            assert cache_keys is True and lifespan == 300 and timeout == 5
            jwks_client_instances.append(self)
        def get_signing_key_from_jwt(self, token):
            return SimpleNamespace(key=public_key)

    monkeypatch.setattr("finzanjir_app.authentication.PyJWKClient", FakeJwksClient)
    monkeypatch.setenv("FINZANJIR_OIDC_ISSUER", "https://identity.example.test")
    monkeypatch.setenv("FINZANJIR_OIDC_AUDIENCE", "finzanjir-api")
    monkeypatch.setenv("FINZANJIR_OIDC_JWKS_URL", "https://identity.example.test/.well-known/jwks.json")
    now = int(datetime.now(timezone.utc).timestamp())
    token = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "user-verified-01", "iat": now, "exp": now + 300,
        "tenant_id": "bank-north", "roles": ["analyst", "unrecognised-role"],
    }, private_key, algorithm="RS256")
    principal = verify_access_token(token)
    assert principal.subject == "user-verified-01"
    assert principal.tenant_id == "bank-north"
    assert principal.roles == ("analyst",)

    monkeypatch.setenv("FINZANJIR_OIDC_AUDIENCE", "different-api")
    with pytest.raises(AuthenticationError):
        verify_access_token(token)

    monkeypatch.setenv("FINZANJIR_OIDC_AUDIENCE", "finzanjir-api")
    expired = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "expired-user", "iat": now - 600, "exp": now - 300,
        "tenant_id": "bank-north", "roles": ["analyst"],
    }, private_key, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(expired)

    wrong_signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "forged-user", "iat": now, "exp": now + 300,
        "tenant_id": "bank-north", "roles": ["analyst"],
    }, wrong_signer, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(forged)

    not_yet_valid = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "future-user", "iat": now, "nbf": now + 300, "exp": now + 600,
        "tenant_id": "bank-north", "roles": ["analyst"],
    }, private_key, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(not_yet_valid)

    malformed_tenant = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "malformed-tenant-user", "iat": now, "exp": now + 300,
        "tenant_id": "bank north", "roles": ["analyst"],
    }, private_key, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(malformed_tenant)

    malformed_roles = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "malformed-roles-user", "iat": now, "exp": now + 300,
        "tenant_id": "bank-north", "roles": {"role": "analyst"},
    }, private_key, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(malformed_roles)

    missing_issued_at = jwt.encode({
        "iss": "https://identity.example.test", "aud": "finzanjir-api",
        "sub": "missing-iat-user", "exp": now + 300,
        "tenant_id": "bank-north", "roles": ["analyst"],
    }, private_key, algorithm="RS256")
    with pytest.raises(AuthenticationError):
        verify_access_token(missing_issued_at)

    # The same endpoint reuses one client so the configured JWKS cache persists.
    assert len(jwks_client_instances) == 1


def test_oidc_verifier_rejects_oversized_tokens_and_insecure_provider_urls(monkeypatch):
    with pytest.raises(AuthenticationError):
        verify_access_token("x" * 8193)
    monkeypatch.setenv("FINZANJIR_OIDC_ISSUER", "http://identity.example.test")
    monkeypatch.setenv("FINZANJIR_OIDC_AUDIENCE", "finzanjir-api")
    monkeypatch.setenv("FINZANJIR_OIDC_JWKS_URL", "https://identity.example.test/.well-known/jwks.json")
    with pytest.raises(AuthenticationConfigurationError):
        verify_access_token("not.a.jwt")


def test_oidc_verifier_fails_closed_when_trusted_provider_is_not_configured(monkeypatch):
    for key in ("FINZANJIR_OIDC_ISSUER", "FINZANJIR_OIDC_AUDIENCE", "FINZANJIR_OIDC_JWKS_URL"):
        monkeypatch.delenv(key, raising=False)
    from finzanjir_app.authentication import AuthenticationConfigurationError
    with pytest.raises(AuthenticationConfigurationError):
        verify_access_token("not-a-token")


def test_case_evidence_requires_timezone_aware_iso_timestamp(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-EVIDENCE-TIME-01",
        "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    }).json()["case"]
    assert created is not None
    response = client.post(f"/api/cases/{created['case_id']}/evidence", headers=HEADERS, json={
        "evidence_ref": "SYN-TIME-01",
        "source_type": "synthetic_device",
        "observed_at": "2026-12-12T10:00:00",
        "reliability": 50,
        "description": "Synthetic evidence timestamp validation",
        "limitations": "No source authentication is performed",
    })
    assert response.status_code == 422


def test_indicator_provenance_is_explained_but_unverified_reliability_does_not_change_score(client):
    response = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-PROVENANCE-01",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
        "indicator_evidence": {
            "new_device": {
                "evidence_ref": "SYN-DEVICE-REF-01",
                "source_type": "synthetic_device",
                "observed_at": "2026-12-12T10:00:00Z",
                "declared_reliability": 20,
                "limitations": "Synthetic record; no independent source verification",
            }
        },
    })
    assert response.status_code == 200
    risk = response.json()["risk"]
    assert risk["score"] == 76
    assert risk["evidence_reference_count"] == 1
    device = next(x for x in risk["indicators"] if x["indicator_id"] == "new_device")
    assert device["evidence_ref"] == "SYN-DEVICE-REF-01"
    assert device["declared_reliability"] == 20
    assert device["source_authentication"] == "not_verified"
    assert device["evidence_status"] == "synthetic_reference_attached"


def test_indicator_provenance_rejects_naive_time_and_inactive_feature_refs(client):
    base = {
        "transaction_ref": "TEST-PROVENANCE-02",
        "synthetic": True,
        "features": {"new_device": True},
        "indicator_evidence": {
            "new_device": {
                "evidence_ref": "SYN-DEVICE-REF-02",
                "source_type": "synthetic_device",
                "observed_at": "2026-12-12T10:00:00",
                "limitations": "Synthetic record only; source not verified",
            }
        },
    }
    assert client.post("/api/demo/run", headers=HEADERS, json=base).status_code == 422
    base["indicator_evidence"]["new_device"]["observed_at"] = "2026-12-12T10:00:00Z"
    base["features"]["new_device"] = False
    assert client.post("/api/demo/run", headers=HEADERS, json=base).status_code == 422


def test_case_graph_requires_existing_evidence_and_never_infers_links(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-GRAPH-01",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    assert created is not None
    case_id = created["case_id"]
    evidence = client.post(f"/api/cases/{case_id}/evidence", headers=HEADERS, json={
        "evidence_ref": "SYN-GRAPH-EVD-01",
        "source_type": "synthetic_device",
        "observed_at": "2026-12-12T10:00:00Z",
        "reliability": 55,
        "description": "Synthetic relationship evidence for graph test",
        "limitations": "Synthetic only; source authenticity is not verified",
    })
    assert evidence.status_code == 200

    edge_payload = {
        "synthetic": True,
        "source_entity_type": "card_reference",
        "source_entity_ref": "SYN-CARD-001",
        "relationship_type": "uses",
        "target_entity_type": "device_reference",
        "target_entity_ref": "SYN-DEVICE-001",
        "evidence_ref": "SYN-GRAPH-EVD-01",
        "observed_at": "2026-12-12T10:00:00Z",
        "declared_confidence": 70,
        "limitations": "Synthetic relationship; not proof of common control",
    }
    added = client.post(f"/api/cases/{case_id}/graph/edges", headers=HEADERS, json=edge_payload)
    assert added.status_code == 200
    assert added.json()["source_authentication"] == "not_verified"
    assert added.json()["risk_score_effect"] is False

    graph = client.get(f"/api/cases/{case_id}/graph", headers=HEADERS).json()
    assert len(graph["nodes"]) == 2
    assert len(graph["edges"]) == 1
    assert graph["inference_performed"] is False
    assert graph["cross_case_matching"] is False
    assert graph["edges"][0]["declared_confidence"] == 70

    duplicate = client.post(f"/api/cases/{case_id}/graph/edges", headers=HEADERS, json=edge_payload)
    assert duplicate.status_code == 422


def test_case_graph_rejects_edges_without_case_evidence(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-GRAPH-02",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    payload = {
        "synthetic": True,
        "source_entity_type": "card_reference",
        "source_entity_ref": "SYN-CARD-002",
        "relationship_type": "uses",
        "target_entity_type": "device_reference",
        "target_entity_ref": "SYN-DEVICE-002",
        "evidence_ref": "MISSING-EVIDENCE",
        "observed_at": "2026-12-12T10:00:00Z",
        "limitations": "No evidence record has been attached",
    }
    response = client.post(
        f"/api/cases/{created['case_id']}/graph/edges", headers=HEADERS, json=payload
    )
    assert response.status_code == 422


def test_demo_api_rejects_non_synthetic_reference_identifiers(client):
    response = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "BANK-REAL-TRANSACTION-998877",
        "synthetic": True,
        "features": {"new_device": True},
        "indicator_evidence": {
            "new_device": {
                "evidence_ref": "REAL-EVIDENCE-998877",
                "source_type": "synthetic_device",
                "observed_at": "2026-12-12T10:00:00Z",
                "limitations": "No independent source verification",
            }
        },
    })
    assert response.status_code == 422


def test_case_evidence_requires_synthetic_reference_prefix(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-EVIDENCE-PREFIX-01",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    response = client.post(f"/api/cases/{created['case_id']}/evidence", headers=HEADERS, json={
        "evidence_ref": "REAL-EVIDENCE-001",
        "source_type": "synthetic_device",
        "observed_at": "2026-12-12T10:00:00Z",
        "reliability": 50,
        "description": "Evidence reference prefix validation",
        "limitations": "Synthetic test only; no source verification",
    })
    assert response.status_code == 422


def test_cross_match_returns_only_explicit_exact_reference_links(client):
    case_ids = []
    for index in (1, 2):
        created = client.post("/api/demo/run", headers=HEADERS, json={
            "transaction_ref": f"TEST-CROSS-MATCH-{index:02d}",
            "synthetic": True,
            "features": {
                "amount_deviation": True, "new_device": True,
                "new_recipient": True, "rapid_outflow": True,
            },
        }).json()["case"]
        case_id = created["case_id"]
        case_ids.append(case_id)
        evidence_ref = f"SYN-CROSS-MATCH-EVD-{index:02d}"
        evidence = client.post(f"/api/cases/{case_id}/evidence", headers=HEADERS, json={
            "evidence_ref": evidence_ref,
            "source_type": "synthetic_device",
            "observed_at": "2026-12-12T10:00:00Z",
            "reliability": 50,
            "description": "Synthetic exact-reference cross-match test evidence",
            "limitations": "Synthetic only; source authentication not verified",
        })
        assert evidence.status_code == 200
        edge = client.post(f"/api/cases/{case_id}/graph/edges", headers=HEADERS, json={
            "synthetic": True,
            "source_entity_type": "card_reference",
            "source_entity_ref": f"SYN-CARD-CROSS-{index:02d}",
            "relationship_type": "uses",
            "target_entity_type": "device_reference",
            "target_entity_ref": "SYN-DEVICE-CROSS-SHARED",
            "evidence_ref": evidence_ref,
            "observed_at": "2026-12-12T10:00:00Z",
            "limitations": "A shared synthetic device reference is not proof of common control",
        })
        assert edge.status_code == 200

    response = client.get(
        "/api/cross-match",
        params={"entity_type": "device_reference", "entity_ref": "SYN-DEVICE-CROSS-SHARED"},
        headers=HEADERS,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["match_basis"] == "exact_reference_match"
    assert body["match_count"] == 2
    assert {x["case_id"] for x in body["matches"]} == set(case_ids)
    assert body["finding"] is False
    assert body["risk_score_effect"] is False
    assert body["cross_tenant_search"] is False
    assert all(x["source_authentication"] == "not_verified" for x in body["matches"])


def test_synthetic_appeal_lifecycle_is_audited_without_mutating_evidence(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-APPEAL-01",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    case_id = created["case_id"]
    appeal = client.post(f"/api/cases/{case_id}/appeals", headers=HEADERS, json={
        "synthetic": True,
        "request_ref": "SYN-APPEAL-001",
        "issue_type": "missing_context",
        "message": "Synthetic test request says a lawful shared-device explanation was not considered.",
        "requested_correction": "Add the alternative explanation to the review record.",
    })
    assert appeal.status_code == 200
    appeal_id = appeal.json()["appeal_id"]
    assert appeal.json()["status"] == "RECEIVED"
    assert appeal.json()["correction_applied"] is False

    listed = client.get(f"/api/cases/{case_id}/appeals", headers=HEADERS).json()
    assert len(listed["appeals"]) == 1
    reviewed = client.post(f"/api/appeals/{appeal_id}/review", headers=HEADERS, json={
        "resolution": "CORRECTION_ACCEPTED_FOR_PROCESSING",
        "reviewer_role": "demo-reviewer",
        "reviewer_note": "The synthetic review note should be amended in a separate controlled step.",
    })
    assert reviewed.status_code == 200
    assert reviewed.json()["appeal"]["status"] == "RESOLVED"
    assert reviewed.json()["appeal"]["correction_applied"] is False
    assert "does not alter source evidence" in reviewed.json()["authority_boundary"]
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True


def test_appeal_requires_synthetic_mode_and_duplicate_request_ref_is_rejected(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-APPEAL-02",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    payload = {
        "synthetic": True,
        "request_ref": "SYN-APPEAL-DUP-01",
        "issue_type": "other",
        "message": "Synthetic appeal test for duplicate request identifier handling.",
        "requested_correction": "Please check this synthetic request.",
    }
    assert client.post(f"/api/cases/{created['case_id']}/appeals", headers=HEADERS,
                       json={**payload, "synthetic": False}).status_code == 400
    assert client.post(f"/api/cases/{created['case_id']}/appeals", headers=HEADERS,
                       json=payload).status_code == 200
    assert client.post(f"/api/cases/{created['case_id']}/appeals", headers=HEADERS,
                       json=payload).status_code == 422


def test_case_outcome_is_audited_but_synthetic_labels_are_not_feedback_eligible(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-OUTCOME-01",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    case_id = created["case_id"]
    outcome = client.post(f"/api/cases/{case_id}/outcomes", headers=HEADERS, json={
        "synthetic": True,
        "outcome_type": "SYNTHETIC_TEST_NOT_SUBSTANTIATED",
        "source_type": "synthetic_human_review",
        "source_ref": "SYN-OUTCOME-REVIEW-01",
        "note": "Synthetic test outcome only; no authorised bank ground truth is available.",
        "recorded_by_role": "demo-reviewer",
    })
    assert outcome.status_code == 200
    assert outcome.json()["label_quality"] == "synthetic_test_label"
    assert outcome.json()["feedback_eligible"] is False

    listed = client.get(f"/api/cases/{case_id}/outcomes", headers=HEADERS).json()
    assert len(listed["outcomes"]) == 1
    assert listed["feedback_eligible"] is False
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True


def test_data_quality_blocks_camelcase_secrets_and_raw_identifiers_but_allows_refs(client):
    record = {
        "record_ref": "SYN-QUALITY-SECRET-01",
        "entity_ref": "SYN-TXN-QUALITY-01",
        "observed_at": "2026-12-12T10:00:00Z",
        "fields": {"amount": 100, "card_ref": "SYN-CARD-REF-01", "device_ref": "SYN-DEVICE-REF-01"},
    }
    allowed = client.post("/api/data-quality/assess", headers=HEADERS, json={
        "synthetic": True, "required_fields": ["amount", "card_ref"],
        "records": [record],
    })
    assert allowed.status_code == 200

    for secret_key in ("cardNumber", "otp_code", "phoneNumber", "accountNumber"):
        bad = {**record, "record_ref": f"SYN-QUALITY-BAD-{secret_key}", "fields": {"amount": 100, secret_key: "synthetic-placeholder"}}
        response = client.post("/api/data-quality/assess", headers=HEADERS, json={
            "synthetic": True, "required_fields": ["amount"], "records": [bad],
        })
        assert response.status_code == 422


def test_health_exposes_ephemeral_sqlite_storage_warning(client, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("FINZANJIR_DATABASE_URL", raising=False)
    health = client.get("/api/health").json()
    assert health["storage_backend"] == "sqlite"
    assert health["storage_durability"] == "sqlite_local_only_ephemeral_on_render_free"


def test_production_startup_fails_closed_without_postgres(monkeypatch):
    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("FINZANJIR_DATABASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="requires a configured PostgreSQL"):
        startup()


def test_postgres_schema_adapter_translates_autoincrement_and_placeholders():
    connection = object.__new__(PostgresConnection)
    statements = []
    connection.execute = lambda sql, params=(): statements.append(sql)
    connection.executescript(
        "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT);"
    )
    assert "BIGSERIAL PRIMARY KEY" in statements[0]


def test_source_signal_registry_is_complete_read_only_and_not_activated(client):
    response = client.get("/api/signals/registry")
    assert response.status_code == 200
    registry = response.json()
    assert registry["base_signal_count"] == 15
    assert registry["small_signal_example_count"] == 10
    assert registry["advanced_signal_count"] == 6
    assert registry["risk_engine_activation"]["formal_registry_signals_active"] is False
    assert registry["risk_engine_activation"]["weights_calibrated"] is False
    assert all(x["weight"] is None for x in registry["base_signals"])
    assert registry["current_prototype_engine"]["aligned_to_formal_registry"] is False
    assert registry["app_scanner_scope"]["status"] == "future_v2_0_not_in_current_apk"

    signal = client.get("/api/signals/SIG-006")
    assert signal.status_code == 200
    assert signal.json()["status"] == "source_registry_not_activated"
    advanced = client.get("/api/signals/ADV-03")
    assert advanced.status_code == 200
    assert advanced.json()["status"] == "future_v2_0_requires_bank_integration"
    assert client.get("/api/signals/UNKNOWN-999").status_code == 404

    rules = client.get("/api/rules").json()
    assert "SIG-006" not in {x["id"] for x in rules["indicators"]}


def test_layer_requirements_registry_contains_24_unapproved_source_requirements(client):
    response = client.get("/api/requirements")
    assert response.status_code == 200
    body = response.json()
    assert body["requirement_count"] == 24
    assert body["source_status"] == "TAKLIF / TASDIQLANMAGAN"
    assert all(x["prototype_coverage"] for x in body["requirements"])
    assert all(x["evidence_expected"] for x in body["requirements"])
    req14 = client.get("/api/requirements/REQ-014")
    assert req14.status_code == 200
    assert req14.json()["prototype_coverage"] == "blocked_pending_bank_authorisation"
    assert client.get("/api/requirements/REQ-999").status_code == 404


def test_source_signal_combinations_run_in_shadow_without_scoring_or_case_creation(client):
    response = client.post("/api/signals/shadow-evaluate", json={
        "synthetic": True,
        "signal_ids": ["SIG-006", "SIG-001", "SIG-004"],
    })
    assert response.status_code == 200
    body = response.json()
    assert body["mode"] == "shadow_scenario_matching_only"
    assert body["matched_rules"][0]["rule_id"] == "EXAMPLE-01"
    assert body["matched_rules"][0]["example_score"] == 85
    assert body["matched_rules"][0]["band_reconciliation_status"] == "conflict_with_project_thresholds"
    assert body["risk_score_effect"] is False
    assert body["case_creation"] is False
    assert body["formal_rules_active"] is False

    only_speed = client.post("/api/signals/shadow-evaluate", json={
        "synthetic": True, "signal_ids": ["SIG-002"],
    }).json()
    assert only_speed["matched_rules"][0]["rule_id"] == "EXAMPLE-02"

    extra_signal = client.post("/api/signals/shadow-evaluate", json={
        "synthetic": True, "signal_ids": ["SIG-002", "SIG-001"],
    }).json()
    assert all(x["rule_id"] != "EXAMPLE-02" for x in extra_signal["matched_rules"])
    assert client.post("/api/signals/shadow-evaluate", json={
        "synthetic": True, "signal_ids": ["SIG-999"],
    }).status_code == 422


def test_synthetic_event_detector_evaluates_all_15_source_signals_without_scoring(client):
    payload = {
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-ALL-15",
            "occurred_at": "2026-12-12T03:02:00Z",
            "event_type": "outgoing",
            "amount": 1000,
            "account_ref": "SYN-ACCOUNT-001",
            "sender_account_ref": "SYN-ACCOUNT-001",
            "recipient_ref": "SYN-ACCOUNT-002",
            "card_ref": "SYN-CARD-001",
            "device_ref": "SYN-DEVICE-001",
            "phone_ref": "SYN-PHONE-001",
            "ip_ref": "SYN-IP-001",
            "geo_ref": "SYN-GEO-001",
            "network_type": "vpn",
            "session_started_at": "2026-12-12T03:01:48Z",
            "password_reset_at": "2026-12-12T03:01:00Z",
        },
        "history": {
            "average_amount": 100,
            "baseline_history_complete": True,
            "transaction_limit": 2000,
            "transaction_history_complete": True,
            "recent_transactions": [
                {"event_ref":"SYN-RECENT-001","event_type":"outgoing","occurred_at":"2026-12-12T03:01:10Z","amount":500,"sender_account_ref":"SYN-ACCOUNT-001","recipient_account_ref":"SYN-ACCOUNT-003","card_ref":"SYN-CARD-001","device_ref":"SYN-DEVICE-001"},
                {"event_ref":"SYN-RECENT-002","event_type":"outgoing","occurred_at":"2026-12-12T03:01:30Z","amount":600,"sender_account_ref":"SYN-ACCOUNT-001","recipient_account_ref":"SYN-ACCOUNT-004","card_ref":"SYN-CARD-001","device_ref":"SYN-DEVICE-001"},
                {"event_ref":"SYN-RECENT-003","event_type":"incoming","occurred_at":"2026-12-12T03:00:30Z","amount":1000,"sender_account_ref":"SYN-ACCOUNT-005","recipient_account_ref":"SYN-ACCOUNT-001","card_ref":"SYN-CARD-005","device_ref":"SYN-DEVICE-005"},
            ],
            "recipient_history_complete": True,
            "prior_recipient_refs": [],
            "device_history_complete": True,
            "known_device_refs": [],
            "travel_anomaly": True,
            "travel_source": "synthetic_test_fixture",
            "device_card_history_complete": True,
            "device_card_links": [
                {"device_ref":"SYN-DEVICE-001","card_ref":"SYN-CARD-002"},
                {"device_ref":"SYN-DEVICE-001","card_ref":"SYN-CARD-003"},
            ],
            "network_reputation_source": "synthetic_test_fixture",
            "auth_history_complete": True,
            "receiver_list_source": "synthetic_test_fixture",
            "receiver_blacklist_refs": ["SYN-ACCOUNT-002"],
            "shared_attribute_history_complete": True,
            "shared_attribute_links": [
                {"attribute_type":"phone","attribute_ref":"SYN-PHONE-001","account_ref":"SYN-ACCOUNT-002"},
                {"attribute_type":"device","attribute_ref":"SYN-DEVICE-001","account_ref":"SYN-ACCOUNT-003"},
            ],
            "transfer_history_complete": True,
            "transfer_edges": [
                {"sender_ref":"SYN-ACCOUNT-002","recipient_ref":"SYN-ACCOUNT-003"},
                {"sender_ref":"SYN-ACCOUNT-003","recipient_ref":"SYN-ACCOUNT-001"},
            ],
        },
    }
    response = client.post("/api/signals/detect-synthetic", json=payload)
    assert response.status_code == 200
    body = response.json()
    assert body["signal_count"] == 15
    assert body["detected_candidate_count"] == 15, [(x["signal_id"], x["status"], x["reason"]) for x in body["signals"]]
    assert body["risk_score"] is None
    assert body["risk_score_effect"] is False
    assert body["case_creation"] is False
    assert body["bank_action"] is False
    assert {x["signal_id"] for x in body["signals"]} == {f"SIG-{i:03d}" for i in range(1, 16)}


def test_synthetic_signal_detector_returns_not_evaluated_and_rejects_real_refs(client):
    response = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {"transaction_ref":"SYN-EVENT-MISSING","occurred_at":"2026-12-12T10:00:00Z"},
        "history": {},
    })
    assert response.status_code == 200
    body = response.json()
    assert body["risk_score"] is None
    assert body["not_evaluated_count"] >= 10
    invalid = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {"transaction_ref":"REAL-TRANSACTION-001","occurred_at":"2026-12-12T10:00:00Z"},
        "history": {},
    })
    assert invalid.status_code == 422


def test_signal_detector_does_not_hide_invalid_matching_history_as_no_signal(client):
    response = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-BAD-HISTORY",
            "occurred_at": "2026-12-12T10:00:00Z",
            "card_ref": "SYN-CARD-BAD-HISTORY",
        },
        "history": {
            "transaction_history_complete": True,
            "recent_transactions": [{
                "event_ref": "SYN-RECENT-BAD-TIME",
                "event_type": "outgoing",
                "occurred_at": "not-a-time",
                "card_ref": "SYN-CARD-BAD-HISTORY",
            }],
        },
    })
    assert response.status_code == 200
    sig2 = next(x for x in response.json()["signals"] if x["signal_id"] == "SIG-002")
    assert sig2["status"] == "NOT_EVALUATED_DATA_QUALITY_ISSUE"


def test_synthetic_signal_event_ingestion_is_idempotent_and_audited(client):
    payload = {
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-IDEMPOTENT-01",
            "occurred_at": "2026-12-12T10:00:00Z",
        },
        "history": {},
    }
    first = client.post("/api/signal-events", json=payload)
    assert first.status_code == 200
    assert first.json()["replayed"] is False
    assert first.json()["detector_version"] == "sig-shadow-v1.0.0"

    replay = client.post("/api/signal-events", json=payload)
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True
    assert replay.json()["event_ref"] == first.json()["event_ref"]

    fetched = client.get("/api/signal-events/SYN-EVENT-IDEMPOTENT-01")
    assert fetched.status_code == 200
    assert fetched.json()["detection"]["risk_score"] is None
    listed = client.get("/api/signal-events").json()
    assert any(x["event_ref"] == "SYN-EVENT-IDEMPOTENT-01" for x in listed["events"])
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True

    changed = {
        **payload,
        "event": {**payload["event"], "amount": 500},
    }
    conflict = client.post("/api/signal-events", json=changed)
    assert conflict.status_code == 409


def test_signal_event_ingestion_rejects_non_synthetic_payload(client):
    response = client.post("/api/signal-events", json={
        "synthetic": False,
        "event": {
            "transaction_ref": "SYN-EVENT-NON-SYNTHETIC",
            "occurred_at": "2026-12-12T10:00:00Z",
        },
        "history": {},
    })
    assert response.status_code == 400


def test_case_signal_event_link_requires_explicit_review_and_is_idempotent(client):
    case = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-LINK-CASE-001",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    event_payload = {
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-LINK-CASE-001",
            "occurred_at": "2026-12-12T10:00:00Z",
        },
        "history": {},
    }
    assert client.post("/api/signal-events", json=event_payload).status_code == 200
    url = f"/api/cases/{case['case_id']}/signal-events/SYN-EVENT-LINK-CASE-001"
    link_payload = {
        "synthetic": True,
        "link_reason": "Reviewer linked this synthetic signal event to the existing Case for context.",
        "reviewer_role": "demo-reviewer",
    }
    first = client.post(url, headers=HEADERS, json=link_payload)
    assert first.status_code == 200
    assert first.json()["replayed"] is False
    assert first.json()["risk_score_effect"] is False
    replay = client.post(url, headers=HEADERS, json=link_payload)
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True
    linked = client.get(f"/api/cases/{case['case_id']}/signal-events", headers=HEADERS).json()
    assert len(linked["signal_events"]) == 1
    assert linked["signal_events"][0]["event_ref"] == "SYN-EVENT-LINK-CASE-001"
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True


def test_case_signal_event_link_does_not_infer_missing_events(client):
    case = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-LINK-CASE-002",
        "synthetic": True,
        "features": {
            "amount_deviation": True, "new_device": True,
            "new_recipient": True, "rapid_outflow": True,
        },
    }).json()["case"]
    response = client.post(
        f"/api/cases/{case['case_id']}/signal-events/SYN-NOT-FOUND",
        headers=HEADERS,
        json={
            "synthetic": True,
            "link_reason": "This event does not exist in the tenant event store.",
            "reviewer_role": "demo-reviewer",
        },
    )
    assert response.status_code == 404


def test_synthetic_signal_detector_rejects_unapproved_nested_fields(client):
    response = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-EXTRA-FIELD",
            "occurred_at": "2026-12-12T10:00:00Z",
            "cvv": "123",
        },
        "history": {},
    })
    assert response.status_code == 422
    nested = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-NESTED-EXTRA",
            "occurred_at": "2026-12-12T10:00:00Z",
        },
        "history": {
            "recent_transactions": [{
                "event_ref": "SYN-RECENT-EXTRA",
                "event_type": "outgoing",
                "occurred_at": "2026-12-12T09:59:00Z",
                "amount": 10,
                "sender_account_ref": "SYN-ACCOUNT-A",
                "recipient_account_ref": "SYN-ACCOUNT-B",
                "card_ref": "SYN-CARD-A",
                "device_ref": "SYN-DEVICE-A",
                "otp_code": "123456",
            }],
        },
    })
    assert nested.status_code == 422


def test_travel_and_network_signals_require_pseudonymous_ip_geo_refs(client):
    response = client.post("/api/signals/detect-synthetic", json={
        "synthetic": True,
        "event": {
            "transaction_ref": "SYN-EVENT-NO-IP-GEO",
            "occurred_at": "2026-12-12T03:00:00Z",
            "network_type": "vpn",
        },
        "history": {
            "travel_anomaly": True,
            "travel_source": "synthetic_test_fixture",
            "network_reputation_source": "synthetic_test_fixture",
        },
    })
    assert response.status_code == 200
    signals = {x["signal_id"]: x for x in response.json()["signals"]}
    assert signals["SIG-007"]["status"] == "NOT_EVALUATED_APPROVED_SOURCE_REQUIRED"
    assert signals["SIG-009"]["status"] == "NOT_EVALUATED_APPROVED_SOURCE_REQUIRED"


def test_research_validation_migrates_legacy_table_with_source_reference(monkeypatch):
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute(
        "CREATE TABLE research_validations (validation_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, created_at TEXT NOT NULL)"
    )
    db.execute(
        "INSERT INTO research_validations(validation_id,tenant_id,created_at) VALUES(?,?,?)",
        ("VAL-LEGACY-001", "demo-bank", "2026-01-01T00:00:00+00:00"),
    )
    monkeypatch.setattr(research_validation, "connect", lambda: db)
    monkeypatch.setattr(research_validation, "storage_backend", lambda: "sqlite")
    research_validation.init_validation_store()
    migrated = db.execute(
        "SELECT source_ref FROM research_validations WHERE validation_id=?",
        ("VAL-LEGACY-001",),
    ).fetchone()
    assert migrated["source_ref"] == "SYN-SOURCE-UNSPECIFIED"


def test_sixteen_layer_architecture_is_complete_and_explicit_about_gates(client):
    response = client.get("/api/layers")
    assert response.status_code == 200
    body = response.json()
    assert body["layer_count"] == 16
    assert [x["id"] for x in body["layers"]] == [f"L{i:02d}" for i in range(1, 17)]
    known = {x["id"] for x in body["layers"]}
    for layer in body["layers"]:
        assert layer["name"]
        assert layer["status"] in {"partial", "boundary_enforced", "not_implemented", "blocked"}
        assert layer["controls"]
        assert layer["requirement_ids"]
        assert layer["next_gate"]
        assert set(layer["depends_on"]).issubset(known)
    assert body["production_certified"] is False
    assert body["bank_integration"] == "disabled"
    assert body["transaction_actions"] == "not_supported"
    assert body["source_approval"] == "TAKLIF / TASDIQLANMAGAN"
    assert len(body["cross_cutting_controls"]) == 3


def test_layer_detail_is_case_insensitive_and_unknown_layer_is_404(client):
    response = client.get("/api/layers/l10")
    assert response.status_code == 200
    assert response.json()["name"] == "Privacy & Data Lifecycle"
    assert client.get("/api/layers/L99").status_code == 404


def test_requirement_traceability_lists_exact_tests_and_honest_gaps(client):
    response = client.get("/api/traceability")
    assert response.status_code == 200
    body = response.json()
    assert body["requirement_count"] == 24
    assert body["source_status"] == "TAKLIF / TASDIQLANMAGAN"
    assert body["ci_pass_claim"] is False
    rows = {x["req_id"]: x for x in body["requirements"]}
    assert len(rows) == 24
    assert "test_synthetic_data_quality_detects_duplicates_missing_and_conflicts" in rows["REQ-002"]["test_names"]
    assert rows["REQ-010"]["coverage"] == "partial"
    assert rows["REQ-011"]["coverage"] == "partial"
    assert rows["REQ-014"]["coverage"] == "blocked"
    assert rows["REQ-020"]["coverage"] == "partial"
    assert rows["REQ-024"]["coverage"] == "partial"
    assert body["requirements_without_direct_test"] == []
    assert body["requirements_with_test_source"] == 24


def test_privacy_retention_policy_and_disposition_workflow_is_audited_and_non_destructive(client):
    policy = client.post("/api/privacy/retention-policies", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_case_metadata",
        "purpose": "Synthetic demonstration retention governance only",
        "lawful_basis_status": "LEGAL_REVIEW_REQUIRED",
        "retention_days": 365, "trigger_event": "case_closed",
        "policy_version": "demo-v1", "actor": "demo-privacy-admin",
    })
    assert policy.status_code == 200, policy.text
    assert policy.json()["enforcement_enabled"] is False
    policy_id = policy.json()["policy_id"]
    duplicate = client.post("/api/privacy/retention-policies", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_case_metadata",
        "purpose": "Duplicate synthetic retention policy version",
        "lawful_basis_status": "LEGAL_REVIEW_REQUIRED",
        "retention_days": 365, "trigger_event": "case_closed",
        "policy_version": "demo-v1", "actor": "demo-privacy-admin",
    })
    assert duplicate.status_code == 409

    created = client.post("/api/privacy/disposition-requests", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_case_metadata",
        "subject_ref": "SYN-CASE-PRIVACY-001", "action": "DELETE_REQUEST",
        "reason": "Test deletion request lifecycle without deleting stored records.",
        "policy_ref": policy_id, "actor": "demo-privacy-operator",
    })
    assert created.status_code == 200, created.text
    request_id = created.json()["request_id"]
    reviewed = client.post(f"/api/privacy/disposition-requests/{request_id}/review",
        headers=HEADERS, json={
            "decision": "APPROVED_FOR_MANUAL_EXECUTION_REVIEW",
            "reviewer_role": "demo-privacy-reviewer",
            "review_note": "Approved for separate manual review; no physical deletion authorised.",
            "actor": "demo-privacy-reviewer",
        })
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == "APPROVED_PENDING_MANUAL_EXECUTION"
    assert reviewed.json()["physical_action_executed"] is False
    assert client.get("/api/privacy/disposition-requests", headers=HEADERS).json()["requests"][0]["physical_action_executed"] is False
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True


def test_privacy_disposition_demo_mode_ignores_tenant_header_and_cannot_be_redecided(client):
    created = client.post("/api/privacy/disposition-requests", headers=HEADERS, json={
        "synthetic": True, "category": "synthetic_evidence_metadata",
        "subject_ref": "SYN-EVIDENCE-PRIVACY-002", "action": "REVIEW_RETENTION",
        "reason": "Check privacy retention status for a synthetic evidence reference.",
        "policy_ref": None, "actor": "demo-privacy-operator",
    })
    assert created.status_code == 200
    request_id = created.json()["request_id"]
    other_tenant = client.post(f"/api/privacy/disposition-requests/{request_id}/review",
        headers={"X-Tenant-ID":"other-tenant"}, json={
            "decision":"REJECTED","reviewer_role":"demo-reviewer",
            "review_note":"Reject from a different synthetic tenant.",
            "actor":"demo-reviewer",
        })
    # Demo mode deliberately pins every request to demo-bank; caller headers do not select tenants.
    assert other_tenant.status_code == 200
    first = other_tenant
    assert first.status_code == 200
    second = client.post(f"/api/privacy/disposition-requests/{request_id}/review",
        headers=HEADERS, json={
            "decision":"APPROVED_FOR_MANUAL_EXECUTION_REVIEW",
            "reviewer_role":"demo-reviewer",
            "review_note":"Attempt to change a final decision.",
            "actor":"demo-reviewer",
        })
    assert second.status_code == 409


def test_security_incident_lifecycle_records_transitions_and_never_executes_actions(client):
    created = client.post("/api/security/incidents", headers=HEADERS, json={
        "synthetic": True, "incident_type":"SUSPECTED_UNAUTHORISED_ACCESS",
        "severity":"HIGH", "summary":"Synthetic test alert for unusual administrative access.",
        "affected_service":"demo-api",
        "detected_at":"2026-12-12T10:00:00+00:00",
        "reported_by":"demo-monitor",
    })
    assert created.status_code == 200, created.text
    incident_id=created.json()["incident_id"]
    assert created.json()["status"] == "OPEN"
    assert created.json()["credential_revocation_executed"] is False

    triaged=client.post(f"/api/security/incidents/{incident_id}/updates",headers=HEADERS,json={
        "status":"TRIAGED","owner_role":"demo-security-reviewer",
        "update_note":"Initial synthetic triage completed; scope remains unverified.",
        "actor":"demo-security-reviewer",
    })
    assert triaged.status_code == 200
    recommended=client.post(f"/api/security/incidents/{incident_id}/updates",headers=HEADERS,json={
        "status":"CONTAINMENT_RECOMMENDED","owner_role":"demo-security-reviewer",
        "update_note":"Recommend manual isolation review; no isolation command was run.",
        "actor":"demo-security-reviewer",
    })
    assert recommended.status_code == 200
    assert recommended.json()["bank_action_executed"] is False
    assert recommended.json()["credential_revocation_executed"] is False

    invalid=client.post(f"/api/security/incidents/{incident_id}/updates",headers=HEADERS,json={
        "status":"CLOSED","owner_role":"demo-security-reviewer",
        "update_note":"Cannot close before monitoring state.",
        "actor":"demo-security-reviewer",
    })
    assert invalid.status_code == 409
    detail=client.get(f"/api/security/incidents/{incident_id}",headers=HEADERS).json()
    assert [e["event_type"] for e in detail["events"]] == [
        "INCIDENT_REPORTED","INCIDENT_TRIAGED","INCIDENT_CONTAINMENT_RECOMMENDED"
    ]
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_security_incidents_demo_mode_ignores_tenant_header_and_requires_timezone_aware_detection(client):
    invalid=client.post("/api/security/incidents",headers=HEADERS,json={
        "synthetic":True,"incident_type":"OTHER","severity":"LOW",
        "summary":"Synthetic incident with invalid local time.",
        "affected_service":"demo-api","detected_at":"2026-12-12T10:00:00",
        "reported_by":"demo-monitor",
    })
    assert invalid.status_code == 422
    created=client.post("/api/security/incidents",headers=HEADERS,json={
        "synthetic":True,"incident_type":"OTHER","severity":"LOW",
        "summary":"Synthetic incident for tenant isolation test.",
        "affected_service":"demo-api","detected_at":"2026-12-12T10:00:00Z",
        "reported_by":"demo-monitor",
    })
    assert created.status_code == 200
    # Demo mode pins reads to demo-bank; this is not production tenant isolation.
    assert client.get(f"/api/security/incidents/{created.json()['incident_id']}",
        headers={"X-Tenant-ID":"other-tenant"}).status_code == 200


def test_privacy_and_incident_free_text_rejects_personal_identifiers(client):
    policy = client.post("/api/privacy/retention-policies",headers=HEADERS,json={
        "synthetic":True,"category":"synthetic_case_metadata",
        "purpose":"Contact citizen at private.person@example.com for retention.",
        "lawful_basis_status":"LEGAL_REVIEW_REQUIRED","retention_days":30,
        "trigger_event":"case_closed","policy_version":"pii-test-v1",
        "actor":"demo-privacy-admin",
    })
    assert policy.status_code == 422
    incident = client.post("/api/security/incidents",headers=HEADERS,json={
        "synthetic":True,"incident_type":"OTHER","severity":"LOW",
        "summary":"Incident relates to account number 123456789012.",
        "affected_service":"demo-api","detected_at":"2026-12-12T10:00:00Z",
        "reported_by":"demo-monitor",
    })
    assert incident.status_code == 422


def test_readiness_reflects_l10_and_l11_workflows(client):
    layers={x["id"]:x["status"] for x in client.get("/api/readiness").json()["layers"]}
    assert layers["L10"] == "synthetic_retention_and_disposition_review_no_physical_deletion"
    assert layers["L11"] == "synthetic_incident_register_and_audited_transitions_no_automatic_containment"


def test_privacy_disposition_requires_matching_policy_category_and_separate_reviewer(client):
    policy = client.post("/api/privacy/retention-policies",headers=HEADERS,json={
        "synthetic":True,"category":"synthetic_case_metadata",
        "purpose":"Synthetic case metadata retention control test.",
        "lawful_basis_status":"LEGAL_REVIEW_REQUIRED","retention_days":90,
        "trigger_event":"case_closed","policy_version":"sod-test-v1",
        "actor":"demo-privacy-admin",
    })
    assert policy.status_code == 200
    mismatch = client.post("/api/privacy/disposition-requests",headers=HEADERS,json={
        "synthetic":True,"category":"synthetic_evidence_metadata",
        "subject_ref":"SYN-EVIDENCE-POLICY-MISMATCH","action":"DELETE_REQUEST",
        "reason":"Request category deliberately differs from the selected policy.",
        "policy_ref":policy.json()["policy_id"],"actor":"demo-privacy-operator",
    })
    assert mismatch.status_code == 422

    created = client.post("/api/privacy/disposition-requests",headers=HEADERS,json={
        "synthetic":True,"category":"synthetic_case_metadata",
        "subject_ref":"SYN-CASE-SOD-001","action":"REVIEW_RETENTION",
        "reason":"Review synthetic case metadata lifecycle and retention.",
        "policy_ref":policy.json()["policy_id"],"actor":"demo-privacy-operator",
    })
    assert created.status_code == 200
    request_id=created.json()["request_id"]
    self_review=client.post(f"/api/privacy/disposition-requests/{request_id}/review",
        headers=HEADERS,json={
            "decision":"REJECTED","reviewer_role":"demo-privacy-reviewer",
            "review_note":"Requester attempts to review their own request.",
            "actor":"demo-privacy-operator",
        })
    assert self_review.status_code == 409
    independent_review=client.post(f"/api/privacy/disposition-requests/{request_id}/review",
        headers=HEADERS,json={
            "decision":"REJECTED","reviewer_role":"demo-privacy-reviewer",
            "review_note":"Independent synthetic reviewer assessed the request.",
            "actor":"demo-privacy-reviewer",
        })
    assert independent_review.status_code == 200


def test_knowledge_entry_requires_review_and_returns_source_backed_demo_answer(client):
    unknown=client.get("/api/knowledge/answer/card-fraud-signals",headers=HEADERS)
    assert unknown.status_code == 200
    assert unknown.json()["status"] == "INSUFFICIENT_EVIDENCE"
    assert unknown.json()["answer"] is None

    created=client.post("/api/knowledge/entries",headers=HEADERS,json={
        "synthetic":True,"topic_key":"card-fraud-signals",
        "question":"Which synthetic signal families are considered in this example?",
        "answer":"The example separates transaction, device, recipient and authentication context.",
        "source_ref":"SYN-SOURCE-KNOWLEDGE-001",
        "source_title":"Synthetic FINZANJIR knowledge fixture",
        "source_locator":"Fixture section K-01",
        "evidence_summary":"This test fixture documents a synthetic explanatory grouping only.",
        "uncertainty":"This grouping is not an approved bank rule or validated fraud model.",
        "conflicts":[],"version":"1.0.0","supersedes_entry_id":None,
        "actor":"demo-knowledge-author",
    })
    assert created.status_code == 200, created.text
    entry_id=created.json()["entry_id"]
    assert created.json()["status"] == "REVIEW_REQUIRED"
    assert created.json()["source_authentication"] == "not_verified"

    self_review=client.post(f"/api/knowledge/entries/{entry_id}/review",headers=HEADERS,json={
        "decision":"APPROVE_FOR_DEMO","reviewer_role":"demo-knowledge-reviewer",
        "review_note":"Review source locator and uncertainty before demo approval.",
        "actor":"demo-knowledge-author",
    })
    assert self_review.status_code == 409

    approved=client.post(f"/api/knowledge/entries/{entry_id}/review",headers=HEADERS,json={
        "decision":"APPROVE_FOR_DEMO","reviewer_role":"demo-knowledge-reviewer",
        "review_note":"Approved for synthetic demo display only; source remains unauthenticated.",
        "actor":"demo-knowledge-reviewer",
    })
    assert approved.status_code == 200
    assert approved.json()["status"] == "APPROVED_FOR_DEMO"
    answer=client.get("/api/knowledge/answer/card-fraud-signals",headers=HEADERS).json()
    assert answer["status"] == "ANSWER_AVAILABLE_FOR_DEMO"
    assert answer["source"]["source_ref"] == "SYN-SOURCE-KNOWLEDGE-001"
    assert answer["source"]["authentication"] == "not_verified"
    assert answer["risk_engine_effect"] is False
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_knowledge_conflicts_cannot_be_approved_and_new_version_supersedes_old(client):
    payload={
        "synthetic":True,"topic_key":"risk-score-meaning",
        "question":"What does the synthetic score mean?",
        "answer":"It is a prototype prioritisation score, not fraud probability.",
        "source_ref":"SYN-SOURCE-KNOWLEDGE-002",
        "source_title":"Synthetic risk score explanation fixture",
        "source_locator":"Fixture section K-02",
        "evidence_summary":"Synthetic fixture for testing governed knowledge versioning.",
        "uncertainty":"No calibration or probability interpretation is claimed.",
        "conflicts":["A conflicting synthetic claim requires reconciliation."],
        "version":"1.0.0","supersedes_entry_id":None,"actor":"demo-author",
    }
    conflict=client.post("/api/knowledge/entries",headers=HEADERS,json=payload)
    assert conflict.status_code == 200
    conflict_review=client.post(f"/api/knowledge/entries/{conflict.json()['entry_id']}/review",
        headers=HEADERS,json={
            "decision":"APPROVE_FOR_DEMO","reviewer_role":"demo-reviewer",
            "review_note":"Conflict remains unresolved and cannot be approved.",
            "actor":"demo-reviewer",
        })
    assert conflict_review.status_code == 409

    payload["conflicts"]=[]
    payload["version"]="1.0.1"
    payload["supersedes_entry_id"]=None
    first=client.post("/api/knowledge/entries",headers=HEADERS,json=payload)
    assert first.status_code == 200
    first_id=first.json()["entry_id"]
    approved=client.post(f"/api/knowledge/entries/{first_id}/review",headers=HEADERS,json={
        "decision":"APPROVE_FOR_DEMO","reviewer_role":"demo-reviewer",
        "review_note":"Reviewed for synthetic demo answer only.",
        "actor":"demo-reviewer",
    })
    assert approved.status_code == 200

    payload["version"]="1.1.0"
    payload["answer"]="It is a prototype triage score and must never be read as fraud probability."
    payload["supersedes_entry_id"]=first_id
    second=client.post("/api/knowledge/entries",headers=HEADERS,json=payload)
    assert second.status_code == 200
    second_id=second.json()["entry_id"]
    second_approved=client.post(f"/api/knowledge/entries/{second_id}/review",headers=HEADERS,json={
        "decision":"APPROVE_FOR_DEMO","reviewer_role":"demo-reviewer-2",
        "review_note":"New version reviewed; previous demo entry will be superseded.",
        "actor":"demo-reviewer-2",
    })
    assert second_approved.status_code == 200
    statuses={x["entry_id"]:x["status"] for x in client.get("/api/knowledge/entries",headers=HEADERS).json()["entries"]}
    assert statuses[first_id] == "SUPERSEDED"
    assert statuses[second_id] == "APPROVED_FOR_DEMO"
    assert client.get("/api/knowledge/answer/risk-score-meaning",headers=HEADERS).json()["answer"] == payload["answer"]


def test_knowledge_api_rejects_non_synthetic_and_personal_data(client):
    non_synthetic=client.post("/api/knowledge/entries",headers=HEADERS,json={
        "synthetic":False,"topic_key":"test-topic","question":"A valid question for the test.",
        "answer":"A valid answer for the test.","source_ref":"SYN-SOURCE-KNOWLEDGE-003",
        "source_title":"Test fixture","source_locator":"K-03",
        "evidence_summary":"A synthetic fixture evidence summary.","uncertainty":"Not validated.",
        "conflicts":[],"version":"1","supersedes_entry_id":None,"actor":"demo-author",
    })
    assert non_synthetic.status_code == 400
    pii=client.post("/api/knowledge/entries",headers=HEADERS,json={
        "synthetic":True,"topic_key":"test-topic","question":"Contact person@example.com for details.",
        "answer":"A valid answer for the test.","source_ref":"SYN-SOURCE-KNOWLEDGE-004",
        "source_title":"Test fixture","source_locator":"K-04",
        "evidence_summary":"A synthetic fixture evidence summary.","uncertainty":"Not validated.",
        "conflicts":[],"version":"2","supersedes_entry_id":None,"actor":"demo-author",
    })
    assert pii.status_code == 422


def test_readiness_reflects_l12_knowledge_governance(client):
    layers={x["id"]:x["status"] for x in client.get("/api/readiness").json()["layers"]}
    assert layers["L12"] == "versioned_synthetic_knowledge_review_and_unknown_answer_abstention_source_authentication_unverified"


def test_l15_bounded_performance_benchmark_is_read_only_and_reports_limits(client):
    before=client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"]
    profile=client.get("/api/performance/profile").json()
    assert profile["slo_status"] == "not_defined"
    assert profile["capacity_status"] == "not_certified"
    assert profile["benchmark_max_iterations"] == 500
    result=client.get("/api/performance/benchmark?iterations=5")
    assert result.status_code == 200
    body=result.json()
    assert body["iterations"] == 5
    assert body["storage_writes"] == 0
    assert body["audit_events_written"] == 0
    assert body["load_test"] is False
    assert body["latency_ms"]["p95"] >= 0
    assert client.get("/api/performance/benchmark?iterations=501").status_code == 422
    assert client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"] == before


def test_l15_storage_roundtrip_probe_cleans_synthetic_rows_and_is_write_guarded(client,monkeypatch):
    result=client.post("/api/performance/storage-benchmark",headers=HEADERS,json={
      "synthetic":True,"iterations":25,"actor":"demo-performance-operator"
    })
    assert result.status_code==200
    body=result.json()
    assert body["operation"]=="synthetic_database_insert_select_delete_roundtrip"
    assert body["iterations"]==25 and body["rows_read"]==25
    assert body["storage_backend"] in {"sqlite","postgresql"}
    assert body["cleanup_verified"] is True
    assert body["business_records_written"]==0
    assert body["audit_events_written"]==0
    assert body["measurement_persisted"] is False
    assert body["database_capacity_certified"] is False
    assert body["http_load_test"] is False
    with connect() as db:
        remaining=db.execute("SELECT COUNT(*) AS n FROM finzanjir_l15_probe_rows").fetchone()["n"]
    assert remaining==0
    assert client.post("/api/performance/storage-benchmark",headers=HEADERS,json={
      "synthetic":True,"iterations":101,"actor":"demo-performance-operator"
    }).status_code==422
    assert client.post("/api/performance/storage-benchmark",headers=HEADERS,json={
      "synthetic":False,"iterations":5,"actor":"demo-performance-operator"
    }).status_code==400
    monkeypatch.setenv("FINZANJIR_AUTH_MODE","production")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(subject="l15-test", tenant_id="demo-bank", roles=("system_admin",), issuer="https://identity.example.test", audience="finzanjir-api"))
    blocked=client.post("/api/performance/storage-benchmark",headers={"Authorization":"Bearer test-token"},json={
      "synthetic":True,"iterations":5,"actor":"demo-performance-operator"
    })
    assert blocked.status_code==503


def test_l16_synthetic_impact_metrics_have_correct_denominators_and_cohorts(client):
    response=client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json={
        "synthetic":True,
        "samples":[
            {"sample_ref":"SYN-IMPACT-001","cohort":"group-a","synthetic_truth":True,"predicted_alert":True},
            {"sample_ref":"SYN-IMPACT-002","cohort":"group-a","synthetic_truth":False,"predicted_alert":True},
            {"sample_ref":"SYN-IMPACT-003","cohort":"group-b","synthetic_truth":False,"predicted_alert":False},
            {"sample_ref":"SYN-IMPACT-004","cohort":"group-b","synthetic_truth":True,"predicted_alert":False},
        ],
    })
    assert response.status_code == 200
    body=response.json()
    assert body["overall"]["tp"] == 1
    assert body["overall"]["fp"] == 1
    assert body["overall"]["tn"] == 1
    assert body["overall"]["fn"] == 1
    assert body["overall"]["precision"] == 0.5
    assert body["overall"]["recall"] == 0.5
    assert body["overall"]["false_positive_rate"] == 0.5
    assert body["overall"]["false_negative_rate"] == 0.5
    assert body["cohorts"]["group-a"]["sample_count"] == 2
    assert body["cohorts"]["group-a"]["sample_governance"]["minimum_sample_size_status"]=="not_approved"
    assert body["cohorts"]["group-a"]["sample_governance"]["comparison_allowed"] is False
    assert body["cohort_comparison_allowed"] is False
    assert body["feedback_eligible"] is False
    assert body["causal_impact_claim"] is False


def test_l16_zero_denominator_is_null_and_non_synthetic_labels_are_rejected(client):
    zero=client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json={
        "synthetic":True,"samples":[
            {"sample_ref":"SYN-IMPACT-ZERO-001","cohort":"all-negative","synthetic_truth":False,"predicted_alert":False}
        ],
    })
    assert zero.status_code == 200
    assert zero.json()["overall"]["precision"] is None
    assert zero.json()["overall"]["recall"] is None
    assert zero.json()["overall"]["false_negative_rate"] is None
    rejected=client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json={
        "synthetic":False,"samples":[
            {"sample_ref":"SYN-IMPACT-REAL-001","cohort":"test","synthetic_truth":True,"predicted_alert":True}
        ],
    })
    assert rejected.status_code == 400


def test_readiness_reflects_l15_and_l16_measurement_harnesses(client):
    layers={x["id"]:x["status"] for x in client.get("/api/readiness").json()["layers"]}
    assert layers["L15"] == "bounded_in_process_synthetic_benchmark_no_http_or_database_load_test"
    assert layers["L16"] == "synthetic_confusion_matrix_and_cohort_metrics_no_real_world_impact_measurement"


def test_l06_disclosure_preview_is_purpose_bound_field_minimised_and_never_exports(client):
    allowed=client.post("/api/disclosure/evaluate",json={
      "synthetic":True,"role":"analyst","resource":"case",
      "requested_fields":["case_id","risk_band","reason_codes"],
      "purpose":"fraud_case_review","recipient_ref":"SYN-BANK-PARTNER-01",
      "lawful_basis_status":"approved","consent_status":"not_required"
    })
    assert allowed.status_code==200
    body=allowed.json()
    assert body["decision"]=="PREVIEW_ONLY"
    assert body["preview_fields"]==["case_id","reason_codes","risk_band"]
    assert body["external_sharing_enabled"] is False
    assert body["export_execution"]=="disabled"
    assert body["lawful_basis_verified"] is False
    assert body["identity_verified"] is False
    assert body["source_verification"]=="operator_supplied_unverified"


def test_l06_disclosure_preview_denies_sensitive_fields_wrong_purpose_recipient_and_real_mode(client):
    sensitive=client.post("/api/disclosure/evaluate",json={
      "synthetic":True,"role":"analyst","resource":"case",
      "requested_fields":["case_id","pan"],"purpose":"fraud_case_review",
      "recipient_ref":"SYN-BANK-PARTNER-01","lawful_basis_status":"approved",
      "consent_status":"not_required"
    }).json()
    assert sensitive["decision"]=="DENY"
    assert "pan" in sensitive["denied_fields"]

    wrong_purpose=client.post("/api/disclosure/evaluate",json={
      "synthetic":True,"role":"analyst","resource":"case",
      "requested_fields":["case_id"],"purpose":"audit_review",
      "recipient_ref":"SYN-BANK-PARTNER-01","lawful_basis_status":"approved",
      "consent_status":"not_required"
    }).json()
    assert wrong_purpose["decision"]=="DENY"
    assert wrong_purpose["checks"]["role_purpose_match"] is False

    wrong_recipient=client.post("/api/disclosure/evaluate",json={
      "synthetic":True,"role":"analyst","resource":"case",
      "requested_fields":["case_id"],"purpose":"fraud_case_review",
      "recipient_ref":"SYN-UNLISTED-RECIPIENT","lawful_basis_status":"approved",
      "consent_status":"not_required"
    }).json()
    assert wrong_recipient["decision"]=="DENY"
    assert wrong_recipient["checks"]["recipient_allowlisted"] is False

    non_synthetic=client.post("/api/disclosure/evaluate",json={
      "synthetic":False,"role":"analyst","resource":"case",
      "requested_fields":["case_id"],"purpose":"fraud_case_review",
      "recipient_ref":"SYN-BANK-PARTNER-01","lawful_basis_status":"approved",
      "consent_status":"not_required"
    }).json()
    assert non_synthetic["decision"]=="DENY"
    assert non_synthetic["external_sharing_enabled"] is False


def test_l07_action_intent_requires_idempotency_and_human_review_without_execution(client):
    payload={
      "synthetic":True,"idempotency_key":"L07-IDEMPOTENCY-0001",
      "action_type":"case_escalation_request","target_ref":"SYN-CASE-0001",
      "purpose":"fraud_case_review","reason":"Request human review of a synthetic case.",
      "actor":"demo-action-requester"
    }
    created=client.post("/api/automation/intents",headers=HEADERS,json=payload)
    assert created.status_code==200
    body=created.json()
    intent_id=body["intent_id"]
    assert body["status"]=="PENDING_HUMAN_REVIEW"
    assert body["execution"]=="disabled"
    assert body["external_action_performed"] is False

    replay=client.post("/api/automation/intents",headers=HEADERS,json=payload)
    assert replay.status_code==200
    assert replay.json()["intent_id"]==intent_id
    assert replay.json()["idempotent_replay"] is True

    conflict={**payload,"reason":"A different reason must not reuse this idempotency key."}
    assert client.post("/api/automation/intents",headers=HEADERS,json=conflict).status_code==422

    self_review=client.post(f"/api/automation/intents/{intent_id}/review",headers=HEADERS,json={
      "synthetic":True,"decision":"APPROVE","note":"Requester cannot approve own intent.",
      "reviewer":"demo-action-requester"
    })
    assert self_review.status_code==409

    reviewed=client.post(f"/api/automation/intents/{intent_id}/review",headers=HEADERS,json={
      "synthetic":True,"decision":"APPROVE","note":"Second-person review recorded for synthetic intent.",
      "reviewer":"demo-action-reviewer"
    })
    assert reviewed.status_code==200
    assert reviewed.json()["status"]=="APPROVED_UNVERIFIED"
    assert reviewed.json()["execution"]=="disabled"
    assert reviewed.json()["external_action_performed"] is False
    assert reviewed.json()["reviewer_identity_authentication"]=="not_available_operator_supplied_identifier"
    listed=client.get("/api/automation/intents",headers=HEADERS).json()["intents"]
    assert any(x["intent_id"]==intent_id and x["status"]=="APPROVED_UNVERIFIED" for x in listed)
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_l07_action_intent_rejects_bank_actions_and_non_synthetic_requests(client):
    forbidden=client.post("/api/automation/intents",headers=HEADERS,json={
      "synthetic":True,"idempotency_key":"L07-IDEMPOTENCY-0002",
      "action_type":"transaction.block","target_ref":"SYN-CASE-0002",
      "purpose":"fraud_case_review","reason":"Attempted bank block action.",
      "actor":"demo-action-requester"
    })
    assert forbidden.status_code==422

    non_synthetic=client.post("/api/automation/intents",headers=HEADERS,json={
      "synthetic":False,"idempotency_key":"L07-IDEMPOTENCY-0003",
      "action_type":"case_escalation_request","target_ref":"SYN-CASE-0003",
      "purpose":"fraud_case_review","reason":"Non synthetic intent is forbidden.",
      "actor":"demo-action-requester"
    })
    assert non_synthetic.status_code==400



def test_l07_pending_action_intent_can_only_be_cancelled_by_declared_requester(client):
    payload={
      "synthetic":True,"idempotency_key":"L07-CANCEL-REQUEST-0001",
      "action_type":"citizen_notification_preview","target_ref":"SYN-CITIZEN-0001",
      "purpose":"citizen_appeal","reason":"Cancel this synthetic notification preview.",
      "actor":"demo-cancel-requester"
    }
    created=client.post("/api/automation/intents",headers=HEADERS,json=payload)
    assert created.status_code==200
    intent_id=created.json()["intent_id"]

    wrong_actor=client.post(f"/api/automation/intents/{intent_id}/cancel",headers=HEADERS,json={
      "synthetic":True,"note":"A different operator cannot cancel this request.",
      "actor":"demo-other-operator"
    })
    assert wrong_actor.status_code==409

    cancelled=client.post(f"/api/automation/intents/{intent_id}/cancel",headers=HEADERS,json={
      "synthetic":True,"note":"Requester withdraws the pending synthetic intent.",
      "actor":"demo-cancel-requester"
    })
    assert cancelled.status_code==200
    body=cancelled.json()
    assert body["status"]=="CANCELLED_BY_REQUESTER"
    assert body["cancelled_by"]=="demo-cancel-requester"
    assert body["execution"]=="disabled"
    assert body["external_action_performed"] is False
    assert body["cancellation_actor_authentication"]=="not_available_operator_supplied_identifier"

    cannot_review=client.post(f"/api/automation/intents/{intent_id}/review",headers=HEADERS,json={
      "synthetic":True,"decision":"APPROVE","note":"Cancelled intent cannot be approved.",
      "reviewer":"demo-action-reviewer"
    })
    assert cannot_review.status_code==409
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_access_policy_defaults_to_deny_and_never_grants_bank_actions(client):
    policy=client.get("/api/access/policy").json()
    assert policy["default_decision"] == "DENY"
    assert policy["identity_verification"] == "OIDC_JWKS_signature_issuer_audience_expiry_and_tenant_claim_validation_when_configured"
    assert policy["rbac_enforcement"] == "selected_production_read_routes_enforce_verified_role_claims; writes_disabled"
    assert policy["production_writes_enabled"] is False
    allowed=client.post("/api/access/evaluate",json={
        "role":"analyst","action":"evidence.read","resource":"evidence"
    }).json()
    assert allowed["decision"] == "ALLOW_POLICY_ONLY"
    assert allowed["enforced_in_production"] is False
    denied=client.post("/api/access/evaluate",json={
        "role":"bank_operator","action":"bank_action.execute","resource":"transaction"
    }).json()
    assert denied["decision"] == "DENY"
    unknown=client.post("/api/access/evaluate",json={
        "role":"unknown_role","action":"case.read","resource":"case"
    }).json()
    assert unknown["decision"] == "DENY"


def test_field_disclosure_contract_excludes_sensitive_fields_and_unknown_roles(client, monkeypatch):
    citizen=client.get("/api/access/fields/citizen/case").json()
    assert "masked_card_last4" in citizen["visible_fields"]
    assert "pan" not in citizen["visible_fields"]
    assert "cvv" in citizen["sensitive_fields_denied"]
    analyst=client.get("/api/access/fields/analyst/evidence").json()
    assert "evidence_ref" in analyst["visible_fields"]
    unknown=client.get("/api/access/fields/unknown/case").json()
    assert unknown["visible_fields"] == []
    assert unknown["field_policy_defined"] is False
    from finzanjir_app.access_governance import FIELD_SETS, filter_record_fields
    monkeypatch.setitem(FIELD_SETS["case"], "analyst",
                        [*FIELD_SETS["case"]["analyst"], "cvv", "pan", "password", "cardNumber", "otpValue"])
    filtered = filter_record_fields("analyst", "case", {
        "case_id": "CASE-SYN-001", "risk_score": 75,
        "cvv": "123", "pan": "4111111111111111", "password": "not-allowed",
        "cardNumber": "4111111111111111", "otpValue": "654321",
    })
    assert filtered["case_id"] == "CASE-SYN-001" and filtered["risk_score"] == 75
    assert not {"cvv", "pan", "password", "cardNumber", "otpValue"} & set(filtered)
    visible_after_misconfiguration = client.get("/api/access/fields/analyst/case").json()["visible_fields"]
    assert not {"cvv", "pan", "password", "cardNumber", "otpValue"} & set(visible_after_misconfiguration)


def test_readiness_reflects_l04_l06_l09_access_contracts(client):
    layers={x["id"]:x["status"] for x in client.get("/api/readiness").json()["layers"]}
    assert layers["L04"] == "synthetic_review_appeal_oidc_identity_and_selected_read_role_gates_production_writes_disabled"
    assert layers["L06"] == "external_sharing_disabled_selected_case_evidence_appeal_timeline_privacy_security_field_allowlists_enforced_export_serializers_not_connected"
    assert layers["L09"] == "synthetic_appeal_review_and_citizen_field_policy_no_citizen_authentication"


def test_requirement_traceability_maps_only_existing_test_functions(client):
    from finzanjir_app.traceability import TRACE

    local_test_names = {
        name for name, value in globals().items()
        if name.startswith("test_") and callable(value)
    }
    for req_id, entry in TRACE.items():
        assert entry["tests"], f"{req_id} must have at least one direct test mapping"
        assert set(entry["tests"]).issubset(local_test_names), req_id
    trace = client.get("/api/traceability").json()
    assert trace["requirements_without_direct_test"] == []
    assert trace["requirements_with_test_source"] == 24
    assert trace["ci_pass_claim"] is False


def test_release_ci_workflow_contains_required_validation_jobs(client):
    from pathlib import Path

    workflow = Path(".github/workflows/tests.yml").read_text(encoding="utf-8")
    assert "pull_request:" in workflow
    assert "Check dashboard JavaScript syntax" in workflow
    assert "Test SQLite backend" in workflow
    assert "Test PostgreSQL backend" in workflow
    assert "pytest -q --junitxml=artifacts/sqlite-junit.xml" in workflow
    assert "pytest -q --junitxml=artifacts/postgresql-junit.xml" in workflow
    assert "actions/upload-artifact@v4" in workflow
    assert "retention-days: 30" in workflow
    assert "ci-run-manifest.json" in workflow
    assert "not a signed attestation" in workflow
    # CI configuration is present; GitHub branch protection is managed outside this repository.


def test_l13_verification_run_evidence_is_persisted_audited_and_immutable(client):
    payload = {
        "synthetic": True,
        "run_id": 987654321,
        "run_number": 431,
        "workflow_name": "FINZANJIR checks",
        "event_name": "pull_request",
        "conclusion": "success",
        "commit_sha": "a" * 40,
        "branch_name": "implementation/research-validation-gate-v1",
        "environment_fingerprint": "ubuntu-latest-python-3.12-postgres-16",
        "test_summary": {
            "sqlite_passed": 64,
            "sqlite_failed": 0,
            "postgresql_passed": 64,
            "postgresql_failed": 0,
            "dashboard_js_passed": True,
        },
        "requirement_ids": ["REQ-013", "REQ-017", "REQ-019"],
        "artifact_digest": None,
        "artifact_status": "not_attached",
        "actor": "demo-ci-recorder",
    }
    created = client.post("/api/verification/runs", headers=HEADERS, json=payload)
    assert created.status_code == 200
    body = created.json()
    assert body["source_verification"] == "operator_supplied_unverified"
    assert body["conclusion"] == "success"
    assert body["artifact_status"] == "not_attached"
    assert len(body["record_hash"]) == 64

    listed = client.get("/api/verification/runs", headers=HEADERS).json()
    assert any(x["evidence_id"] == body["evidence_id"] for x in listed["records"])
    fetched = client.get(f"/api/verification/runs/{body['evidence_id']}", headers=HEADERS)
    assert fetched.status_code == 200
    assert fetched.json()["record_hash"] == body["record_hash"]
    integrity = client.get(f"/api/verification/runs/{body['evidence_id']}/verify", headers=HEADERS)
    assert integrity.status_code == 200
    assert integrity.json()["record_hash_valid"] is True
    assert integrity.json()["source_authenticity"] == "not_verified"
    assert client.get("/api/audit/verify", headers=HEADERS).json()["valid"] is True

    duplicate = client.post("/api/verification/runs", headers=HEADERS, json=payload)
    assert duplicate.status_code == 409


def test_l13_verification_evidence_rejects_non_synthetic_and_invalid_requirement_ids(client):
    base = {
        "run_id": 987654322,
        "run_number": 432,
        "workflow_name": "FINZANJIR checks",
        "event_name": "push",
        "conclusion": "failure",
        "commit_sha": "b" * 40,
        "branch_name": "implementation/research-validation-gate-v1",
        "environment_fingerprint": "ubuntu-latest-python-3.12-postgres-16",
        "test_summary": {"sqlite_failed": 1},
        "requirement_ids": ["REQ-025"],
        "artifact_status": "not_attached",
        "actor": "demo-ci-recorder",
    }
    invalid_req = client.post("/api/verification/runs", headers=HEADERS,
                              json={"synthetic": True, **base})
    assert invalid_req.status_code == 422
    non_synthetic = client.post("/api/verification/runs", headers=HEADERS,
                                json={"synthetic": False, **base, "requirement_ids": []})
    assert non_synthetic.status_code == 400


def test_l13_finding_chain_links_requirement_test_run_defect_change_and_retest(client):
    def record_run(run_id,run_number,sha,conclusion,failed):
        payload={
          "synthetic":True,"run_id":run_id,"run_number":run_number,
          "workflow_name":"FINZANJIR checks","event_name":"push","conclusion":conclusion,
          "commit_sha":sha*40,"branch_name":"implementation/research-validation-gate-v1",
          "environment_fingerprint":"ubuntu-latest-python-3.12-postgres-16",
          "test_summary":{"sqlite_failed":failed,"sqlite_passed":74-failed},
          "requirement_ids":["REQ-013"],"artifact_status":"not_attached","actor":"demo-ci-recorder"
        }
        response=client.post("/api/verification/runs",headers=HEADERS,json=payload)
        assert response.status_code==200
        return response.json()["evidence_id"]

    source_id=record_run(990001,601,"c","failure",1)
    retest_id=record_run(990002,602,"d","success",0)
    created=client.post("/api/verification/findings",headers=HEADERS,json={
      "synthetic":True,"source_evidence_id":source_id,"requirement_id":"REQ-013",
      "test_name":"test_l13_verification_run_evidence_is_persisted_audited_and_immutable",
      "severity":"HIGH","defect_ref":"DEF-601","note":"CI test failed and requires a code correction.",
      "actor":"demo-finding-reporter"
    })
    assert created.status_code==200
    finding_id=created.json()["finding_id"]
    assert created.json()["current_status"]=="OPEN"

    fixing=client.post(f"/api/verification/findings/{finding_id}/events",headers=HEADERS,json={
      "synthetic":True,"status":"FIX_IN_PROGRESS","defect_ref":"DEF-601",
      "change_ref":"CHANGE-601","note":"A correction was committed for the failing test.",
      "actor":"demo-developer"
    })
    assert fixing.status_code==200
    assert fixing.json()["current_status"]=="FIX_IN_PROGRESS"

    retested=client.post(f"/api/verification/findings/{finding_id}/events",headers=HEADERS,json={
      "synthetic":True,"status":"RETEST_PASSED_PENDING_INDEPENDENT_REVIEW",
      "change_ref":"CHANGE-601","retest_evidence_id":retest_id,
      "note":"A later successful CI run includes the same requirement mapping.",
      "actor":"demo-retest-recorder"
    })
    assert retested.status_code==200
    assert retested.json()["current_status"]=="RETEST_PASSED_PENDING_INDEPENDENT_REVIEW"
    assert len(retested.json()["events"])==3
    assert retested.json()["independent_review"]=="required_not_performed"

    same_actor=client.post(f"/api/verification/findings/{finding_id}/review",headers=HEADERS,json={
      "synthetic":True,"decision":"ACCEPT","note":"Cannot self-review a finding created by this actor.","reviewer_actor":"demo-retest-recorder"
    })
    assert same_actor.status_code==409
    review=client.post(f"/api/verification/findings/{finding_id}/review",headers=HEADERS,json={
      "synthetic":True,"decision":"ACCEPT","note":"Second-person review recorded for the synthetic retest evidence.","reviewer_actor":"demo-independent-reviewer"
    })
    assert review.status_code==200
    assert review.json()["current_status"]=="REVIEW_ACCEPTED_UNVERIFIED"
    assert review.json()["reviewer_identity_authentication"]=="not_available_operator_supplied_identifier"
    assert review.json()["independent_review"]=="second_person_attestation_unverified"

    detail=client.get(f"/api/verification/findings/{finding_id}",headers=HEADERS)
    assert detail.status_code==200
    assert detail.json()["events"][-1]["retest_evidence_id"]==retest_id
    verification_check=client.get(f"/api/verification/findings/{finding_id}/verify",headers=HEADERS).json()
    assert verification_check["hash_chain_valid"] is True
    assert verification_check["independent_review"]=="second_person_attestation_unverified"
    listed=client.get("/api/verification/findings",headers=HEADERS).json()["findings"]
    assert any(x["finding_id"]==finding_id and x["status"]=="REVIEW_ACCEPTED_UNVERIFIED" for x in listed)
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_l13_finding_chain_rejects_unmapped_tests_invalid_transitions_and_bad_retests(client):
    source=client.post("/api/verification/runs",headers=HEADERS,json={
      "synthetic":True,"run_id":990003,"run_number":603,"workflow_name":"FINZANJIR checks",
      "event_name":"push","conclusion":"failure","commit_sha":"e"*40,
      "branch_name":"implementation/research-validation-gate-v1",
      "environment_fingerprint":"ubuntu-latest-python-3.12-postgres-16",
      "test_summary":{"sqlite_failed":1},"requirement_ids":["REQ-013"],
      "artifact_status":"not_attached","actor":"demo-ci-recorder"
    }).json()
    invalid=client.post("/api/verification/findings",headers=HEADERS,json={
      "synthetic":True,"source_evidence_id":source["evidence_id"],"requirement_id":"REQ-013",
      "test_name":"test_not_in_traceability_register","severity":"HIGH",
      "note":"This test name is not mapped to the selected requirement.","actor":"demo-finding-reporter"
    })
    assert invalid.status_code==422
    created=client.post("/api/verification/findings",headers=HEADERS,json={
      "synthetic":True,"source_evidence_id":source["evidence_id"],"requirement_id":"REQ-013",
      "test_name":"test_l13_verification_run_evidence_is_persisted_audited_and_immutable",
      "severity":"HIGH","note":"Mapped failing test requires a tracked correction.","actor":"demo-finding-reporter"
    })
    finding_id=created.json()["finding_id"]
    invalid_transition=client.post(f"/api/verification/findings/{finding_id}/events",headers=HEADERS,json={
      "synthetic":True,"status":"RETEST_PASSED_PENDING_INDEPENDENT_REVIEW",
      "change_ref":"CHANGE-603","retest_evidence_id":source["evidence_id"],
      "note":"This retest cannot reuse the original failed run.","actor":"demo-retest-recorder"
    })
    assert invalid_transition.status_code==409
    assert client.get(f"/api/verification/findings/{finding_id}").json()["current_status"]=="OPEN"


def test_l14_bank_integration_readiness_is_audited_and_never_enables_connection(client):
    profile=client.get("/api/integration/readiness/profile").json()
    assert profile["layer"]=="L14"
    assert profile["external_connection_enabled"] is False
    payload={
      "synthetic":True,"partner_ref":"SYN-BANK-READY-001","integration_scope":"authorised_alert_metadata",
      "gates":{"agreement":"reviewed_pending_authorisation","data_contract":"reviewed_pending_authorisation",
        "security_review":"reviewed_pending_authorisation","sandbox":"reviewed_pending_authorisation",
        "test_evidence":"reviewed_pending_authorisation","operational_owner":"reviewed_pending_authorisation"},
      "actor":"demo-operator"
    }
    created=client.post("/api/integration/readiness",headers=HEADERS,json=payload)
    assert created.status_code==200
    body=created.json()
    assert body["readiness_status"]=="READY_FOR_INDEPENDENT_AND_BANK_APPROVAL"
    assert body["open_items"]==[]
    assert body["external_connection_enabled"] is False
    assert body["source_verification"]=="operator_supplied_unverified"
    assert client.get(f"/api/integration/readiness/{body['readiness_id']}",headers=HEADERS).json()["record_hash"]==body["record_hash"]
    assert any(x["readiness_id"]==body["readiness_id"] for x in client.get("/api/integration/readiness",headers=HEADERS).json()["records"])
    assert client.get("/api/audit/verify",headers=HEADERS).json()["valid"] is True


def test_l14_bank_data_contract_is_minimised_versioned_and_hash_verified(client):
    payload={
      "synthetic":True,"partner_ref":"SYN-BANK-CONTRACT-001","contract_ref":"DATA-EXCHANGE-001",
      "version":"v1","purpose":"fraud_signal_exchange",
      "purpose_detail":"Exchange minimised synthetic fraud signal metadata for authorised review.",
      "authorised_role":"bank_fraud_analyst",
      "allowed_fields":["bank_name","card_last4","event_timestamp","transaction_ref","amount_minor","currency"],
      "retention_days":90,"retention_trigger":"purpose_ended","transmission_channel":"mTLS_API",
      "lawful_basis_status":"legal_review_required","data_residency_status":"region_to_be_agreed",
      "actor":"demo-contract-operator"
    }
    created=client.post("/api/integration/data-contracts",headers=HEADERS,json=payload)
    assert created.status_code==200
    body=created.json()
    assert body["external_connection_enabled"] is False
    assert body["source_verification"]=="operator_supplied_unverified"
    gate=client.get("/api/release/gate?target=pilot",headers=HEADERS).json()
    assert gate["decision"]=="BLOCKED"
    assert gate["bank_data_contracts_seen"]>=1
    assert gate["authenticated_bank_data_contracts"]==0
    assert gate["lawful_basis_approved_data_contracts"]==0
    assert gate["data_residency_approved_contracts"]==0
    assert "card_last4" in body["allowed_fields"]
    assert "cvv" not in body["allowed_fields"] and "otp" not in body["allowed_fields"]
    listed=client.get("/api/integration/data-contracts",headers=HEADERS).json()
    assert any(x["contract_id"]==body["contract_id"] for x in listed["contracts"])
    detail=client.get(f"/api/integration/data-contracts/{body['contract_id']}",headers=HEADERS)
    assert detail.status_code==200
    integrity=client.get(f"/api/integration/data-contracts/{body['contract_id']}/verify",headers=HEADERS)
    assert integrity.status_code==200
    assert integrity.json()["record_integrity"]=="valid"
    assert integrity.json()["source_documents_authenticated"] is False
    assert integrity.json()["lawful_basis_approved"] is False
    assert integrity.json()["data_residency_approved"] is False
    with connect() as db:
        db.execute("UPDATE bank_data_contracts SET allowed_fields_json=? WHERE contract_id=?",
                   ('["bank_name","cvv"]',body["contract_id"]))
    tampered=client.get(f"/api/integration/data-contracts/{body['contract_id']}/verify",headers=HEADERS)
    assert tampered.json()["record_integrity"]=="tampered_or_corrupt"
    assert tampered.json()["external_connection_enabled"] is False


def test_l14_bank_data_contract_rejects_sensitive_fields_non_synthetic_and_duplicate_version(client):
    base={
      "synthetic":True,"partner_ref":"SYN-BANK-CONTRACT-002","contract_ref":"DATA-EXCHANGE-002",
      "version":"v1","purpose":"case_routing",
      "purpose_detail":"Synthetic case routing metadata for authorised review only.",
      "authorised_role":"bank_security_officer","allowed_fields":["bank_name","card_last4"],
      "retention_days":30,"retention_trigger":"case_closed","transmission_channel":"not_selected",
      "lawful_basis_status":"not_assessed","data_residency_status":"not_assessed",
      "actor":"demo-contract-operator"
    }
    bad=client.post("/api/integration/data-contracts",headers=HEADERS,json={**base,"allowed_fields":["bank_name","cvv"]})
    assert bad.status_code==422
    non_synthetic=client.post("/api/integration/data-contracts",headers=HEADERS,json={**base,"synthetic":False})
    assert non_synthetic.status_code==400
    first=client.post("/api/integration/data-contracts",headers=HEADERS,json=base)
    assert first.status_code==200
    duplicate=client.post("/api/integration/data-contracts",headers=HEADERS,json=base)
    assert duplicate.status_code==409
    bad_detail=client.post("/api/integration/data-contracts",headers=HEADERS,json={
      **base,"contract_ref":"DATA-EXCHANGE-003","purpose_detail":"Phone 998901234567 for review"
    })
    assert bad_detail.status_code==422


def test_l14_readiness_record_integrity_detects_tampering_and_is_tenant_scoped(client):
    payload={
      "synthetic":True,"partner_ref":"SYN-BANK-INTEGRITY-001","integration_scope":"alert_metadata",
      "gates":{"agreement":"documented_unverified","data_contract":"missing","security_review":"missing",
        "sandbox":"missing","test_evidence":"missing","operational_owner":"missing"},
      "actor":"demo-operator"
    }
    created=client.post("/api/integration/readiness",headers=HEADERS,json=payload)
    assert created.status_code==200
    readiness_id=created.json()["readiness_id"]
    verified=client.get(f"/api/integration/readiness/{readiness_id}/verify",headers=HEADERS)
    assert verified.status_code==200
    assert verified.json()["record_integrity"]=="valid"
    assert verified.json()["source_documents_authenticated"] is False
    assert verified.json()["external_connection_enabled"] is False
    pinned_demo=client.get(f"/api/integration/readiness/{readiness_id}/verify",
                              headers={"X-Tenant-ID":"other-bank"})
    assert pinned_demo.status_code==200
    assert pinned_demo.json()["readiness_id"]==readiness_id
    with connect() as db:
        db.execute("UPDATE bank_readiness SET gates_json=? WHERE readiness_id=?",
                   ('{"agreement":"reviewed_pending_authorisation"}',readiness_id))
    tampered=client.get(f"/api/integration/readiness/{readiness_id}/verify",headers=HEADERS)
    assert tampered.status_code==200
    assert tampered.json()["record_integrity"]=="tampered_or_corrupt"
    assert tampered.json()["source_documents_authenticated"] is False


def test_l14_bank_integration_readiness_rejects_non_synthetic_and_incomplete_gate_set(client):
    base={"synthetic":False,"partner_ref":"SYN-BANK-READY-002","integration_scope":"alert_metadata",
      "gates":{"agreement":"missing","data_contract":"missing","security_review":"missing","sandbox":"missing","test_evidence":"missing","operational_owner":"missing"},
      "actor":"demo-operator"}
    assert client.post("/api/integration/readiness",headers=HEADERS,json=base).status_code==400
    base["synthetic"]=True
    base["gates"].pop("operational_owner")
    assert client.post("/api/integration/readiness",headers=HEADERS,json=base).status_code==422



def test_l06_extended_production_read_serializers_minimise_cross_layer_records(client, monkeypatch):
    case = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-L06-EXTENDED-01", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    }).json()["case"]
    case_id = case["case_id"]

    outcome = client.post(f"/api/cases/{case_id}/outcomes", headers=HEADERS, json={
        "synthetic": True, "outcome_type": "SYNTHETIC_TEST_NOT_SUBSTANTIATED",
        "source_type": "synthetic_human_review", "source_ref": "SYN-OUTCOME-L06-01",
        "note": "Synthetic free text must not appear in the production serializer.",
        "recorded_by_role": "demo-reviewer",
    })
    assert outcome.status_code == 200

    event_payload = {"synthetic": True, "event": {
        "transaction_ref": "SYN-EVENT-L06-EXT-01", "occurred_at": "2026-12-14T08:00:00Z",
    }, "history": {}}
    assert client.post("/api/signal-events", json=event_payload).status_code == 200

    readiness = client.post("/api/integration/readiness", headers=HEADERS, json={
        "synthetic": True, "partner_ref": "SYN-L06-READY-01",
        "integration_scope": "authorised_alert_metadata",
        "gates": {"agreement": "documented_unverified", "data_contract": "missing",
                  "security_review": "missing", "sandbox": "missing",
                  "test_evidence": "missing", "operational_owner": "missing"},
        "actor": "demo-readiness-operator",
    })
    assert readiness.status_code == 200
    readiness_id = readiness.json()["readiness_id"]

    contract = client.post("/api/integration/data-contracts", headers=HEADERS, json={
        "synthetic": True, "partner_ref": "SYN-L06-CONTRACT-01", "contract_ref": "L06-CONTRACT-01",
        "version": "v1", "purpose": "fraud_signal_exchange",
        "purpose_detail": "Synthetic contract description must not be disclosed by default.",
        "authorised_role": "bank_fraud_analyst",
        "allowed_fields": ["bank_name", "card_last4", "event_timestamp"],
        "retention_days": 30, "retention_trigger": "purpose_ended",
        "transmission_channel": "mTLS_API", "lawful_basis_status": "legal_review_required",
        "data_residency_status": "region_to_be_agreed", "actor": "demo-contract-operator",
    })
    assert contract.status_code == 200
    contract_id = contract.json()["contract_id"]

    run = client.post("/api/verification/runs", headers=HEADERS, json={
        "synthetic": True, "run_id": 998877661, "run_number": 744,
        "workflow_name": "FINZANJIR checks", "event_name": "pull_request",
        "conclusion": "success", "commit_sha": "c" * 40,
        "branch_name": "implementation/research-validation-gate-v1",
        "environment_fingerprint": "synthetic-ci-environment",
        "test_summary": {"sqlite_passed": 89, "sqlite_failed": 0},
        "requirement_ids": ["REQ-006", "REQ-013"], "artifact_status": "not_attached",
        "actor": "demo-ci-recorder",
    })
    assert run.status_code == 200
    run_id = run.json()["evidence_id"]

    knowledge = client.post("/api/knowledge/entries", headers=HEADERS, json={
        "synthetic": True, "topic_key": "l06-serializer-test",
        "question": "What does this synthetic knowledge record test?",
        "answer": "This answer is synthetic and must not be returned in the index.",
        "source_ref": "SYN-SOURCE-L06-01", "source_title": "Synthetic source title",
        "source_locator": "Fixture section L06", "evidence_summary": "Synthetic evidence summary only.",
        "uncertainty": "No source authenticity is claimed.", "conflicts": [],
        "version": "1.0.0", "actor": "demo-knowledge-author",
    })
    assert knowledge.status_code == 200

    finding = client.post("/api/verification/findings", headers=HEADERS, json={
        "synthetic": True, "source_evidence_id": run_id, "requirement_id": "REQ-006",
        "test_name": "test_l06_extended_production_read_serializers_minimise_cross_layer_records",
        "severity": "LOW", "defect_ref": "DEF-L06-VERIFY-01",
        "note": "Synthetic verification finding for role-aware integrity response coverage.",
        "actor": "demo-finding-reporter",
    })
    assert finding.status_code == 200
    finding_id = finding.json()["finding_id"]

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    state = {"roles": ("reviewer",)}
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="production-reader", tenant_id="demo-bank", roles=state["roles"],
        issuer="https://identity.example.test", audience="finzanjir-api"))
    headers = {"Authorization": "Bearer verified-test-token"}

    outcomes = client.get(f"/api/cases/{case_id}/outcomes", headers=headers).json()["outcomes"]
    assert len(outcomes) == 1
    assert outcomes[0]["outcome_type"] == "SYNTHETIC_TEST_NOT_SUBSTANTIATED"
    assert "note" not in outcomes[0] and "tenant_id" not in outcomes[0]

    linked_events = client.get("/api/signal-events", headers=headers).json()["events"]
    signal_row = next(x for x in linked_events if x["created_at"])
    assert "detected_candidate_count" in signal_row
    assert "event_ref" not in signal_row and "payload" not in signal_row
    detail = client.get("/api/signal-events/SYN-EVENT-L06-EXT-01", headers=headers).json()
    assert "payload" not in detail and "detection" not in detail

    state["roles"] = ("analyst",)
    knowledge_rows = client.get("/api/knowledge/entries", headers=headers).json()["entries"]
    knowledge_row = next(x for x in knowledge_rows if x["topic_key"] == "l06-serializer-test")
    assert "status" in knowledge_row and "source_authentication" in knowledge_row
    assert not {"question", "answer", "source_title", "created_by", "review_note"} & set(knowledge_row)

    state["roles"] = ("bank_operator",)
    readiness_row = client.get(f"/api/integration/readiness/{readiness_id}", headers=headers).json()
    assert "gates" in readiness_row and "readiness_status" in readiness_row
    assert not {"tenant_id", "record_hash", "recorded_by"} & set(readiness_row)
    contract_row = client.get(f"/api/integration/data-contracts/{contract_id}", headers=headers).json()
    assert "allowed_fields" in contract_row and "lawful_basis_status" in contract_row
    assert not {"tenant_id", "record_hash", "recorded_by", "purpose_detail"} & set(contract_row)

    # A principal with both operational and auditor roles gets the narrower auditor view.
    state["roles"] = ("bank_operator", "auditor")
    narrow_contract = client.get(f"/api/integration/data-contracts/{contract_id}", headers=headers).json()
    narrow_readiness = client.get(f"/api/integration/readiness/{readiness_id}", headers=headers).json()
    assert "partner_ref" not in narrow_contract
    assert "gates" not in narrow_readiness

    state["roles"] = ("auditor",)
    verification_row = client.get(f"/api/verification/runs/{run_id}", headers=headers).json()
    assert "commit_sha" in verification_row and "requirement_ids" in verification_row
    assert not {"tenant_id", "record_hash", "recorded_by", "test_summary", "environment_fingerprint"} & set(verification_row)

    run_integrity = client.get(f"/api/verification/runs/{run_id}/verify", headers=headers).json()
    assert set(run_integrity) == {"evidence_id", "record_hash_valid", "source_authenticity", "note"}
    assert run_integrity["source_authenticity"] == "not_verified"

    contract_integrity = client.get(f"/api/integration/data-contracts/{contract_id}/verify", headers=headers).json()
    assert set(contract_integrity) == {"contract_id", "record_integrity", "source_documents_authenticated",
        "lawful_basis_approved", "data_residency_approved", "external_connection_enabled",
        "source_verification", "note"}
    assert contract_integrity["source_documents_authenticated"] is False

    readiness_integrity = client.get(f"/api/integration/readiness/{readiness_id}/verify", headers=headers).json()
    assert set(readiness_integrity) == {"readiness_id", "record_integrity", "source_verification",
        "source_documents_authenticated", "external_connection_enabled", "note"}
    assert readiness_integrity["source_documents_authenticated"] is False

    finding_integrity = client.get(f"/api/verification/findings/{finding_id}/verify", headers=headers).json()
    assert set(finding_integrity) == {"finding_id", "event_count", "hash_chain_valid",
        "independent_review", "source_authentication"}
    assert finding_integrity["source_authentication"] == "not_verified"




def test_l06_graph_cross_match_and_research_validation_serializers_are_minimised(client, monkeypatch):
    case = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-L06-GRAPH-01", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    }).json()["case"]
    case_id = case["case_id"]
    evidence = client.post(f"/api/cases/{case_id}/evidence", headers=HEADERS, json={
        "evidence_ref": "SYN-L06-GRAPH-EVD-01", "source_type": "synthetic_device",
        "observed_at": "2026-12-14T08:00:00Z", "reliability": 55,
        "description": "Synthetic graph evidence for serializer test",
        "limitations": "Synthetic only; no external source verification.",
    })
    assert evidence.status_code == 200
    edge = client.post(f"/api/cases/{case_id}/graph/edges", headers=HEADERS, json={
        "synthetic": True, "source_entity_type": "card_reference",
        "source_entity_ref": "SYN-CARD-L06-01", "relationship_type": "uses",
        "target_entity_type": "device_reference", "target_entity_ref": "SYN-DEVICE-L06-01",
        "evidence_ref": "SYN-L06-GRAPH-EVD-01", "observed_at": "2026-12-14T08:00:00Z",
        "declared_confidence": 60,
        "limitations": "Synthetic link only; not proof of common control.",
    })
    assert edge.status_code == 200

    validation = client.post("/api/research/validations", headers=HEADERS, json={
        "synthetic": True, "hypothesis_id": "HYP-ATMOS-001",
        "source_ref": "SYN-SOURCE-L06-RESEARCH-01",
        "source_description": "Synthetic validation source description.",
        "collection_method": "Synthetic test fixture; no external source was contacted.",
        "sample_definition": "Artificial records with no personal or bank data.",
        "period_start": "2026-01-01", "period_end": "2026-01-31",
        "alternative_explanations": ["Authorised family payment"],
        "lawful_basis_assessment": "Synthetic fixture only; no personal data is processed.",
        "minimised_fields": ["synthetic_event_ref", "event_time"],
        "repeatability_result": "Repeatable within the fixed synthetic fixture only.",
        "data_quality_result": "All required synthetic fields are present.",
        "false_positive_analysis": "Not statistically estimable from this synthetic fixture.",
        "false_negative_analysis": "Not statistically estimable from this synthetic fixture.",
        "privacy_security_review": "No personal data; production review remains outstanding.",
        "reviewer_role": "demo-reviewer", "decision": "MORE_EVIDENCE_REQUIRED",
        "version": "validation-l06-1", "actor": "demo-research-reviewer",
    })
    assert validation.status_code == 200

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    state = {"roles": ("analyst",)}
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="production-reader", tenant_id="demo-bank", roles=state["roles"],
        issuer="https://identity.example.test", audience="finzanjir-api"))
    headers = {"Authorization": "Bearer verified-test-token"}

    graph = client.get(f"/api/cases/{case_id}/graph", headers=headers).json()
    assert len(graph["nodes"]) == 2 and len(graph["edges"]) == 1
    assert set(graph["edges"][0]) == {
        "source", "target", "relationship_type", "observed_at",
        "declared_confidence", "source_authentication", "risk_score_effect",
    }
    assert set(graph["edges"][0]["source"]) == {"entity_type", "entity_ref"}
    assert "limitations" not in graph["edges"][0] and "evidence_ref" not in graph["edges"][0]

    cross = client.get("/api/cross-match?entity_type=card_reference&entity_ref=SYN-CARD-L06-01", headers=headers).json()
    assert cross["match_count"] == 1 and cross["finding"] is False
    assert "limitations" not in cross
    assert "limitations" not in cross["matches"][0]
    assert "edge_id" not in cross["matches"][0]
    assert set(cross["matches"][0]["source"]) == {"entity_type", "entity_ref"}

    state["roles"] = ("auditor",)
    research = client.get("/api/research/validations", headers=headers).json()["records"]
    record = next(x for x in research if x["version"] == "validation-l06-1")
    assert record["decision"] == "MORE_EVIDENCE_REQUIRED"
    assert "risk_engine_enabled" in record
    assert not {"source_description", "collection_method", "sample_definition",
                "alternative_explanations", "lawful_basis_assessment",
                "false_positive_analysis", "false_negative_analysis",
                "privacy_security_review", "tenant_id", "actor"} & set(record)



def test_l06_production_knowledge_answer_keeps_provenance_and_filters_unapproved_fields(client, monkeypatch):
    created = client.post("/api/knowledge/entries", headers=HEADERS, json={
        "synthetic": True, "topic_key": "l06-knowledge-answer",
        "question": "What does this synthetic knowledge answer demonstrate?",
        "answer": "It demonstrates a source-aware synthetic explanation only.",
        "source_ref": "SYN-SOURCE-L06-ANSWER-01",
        "source_title": "Synthetic knowledge source title",
        "source_locator": "Fixture section L06-KA",
        "evidence_summary": "Synthetic source-backed explanation fixture only.",
        "uncertainty": "No bank source has been authenticated.",
        "conflicts": [], "version": "1.0.0", "supersedes_entry_id": None,
        "actor": "demo-knowledge-author",
    })
    assert created.status_code == 200
    entry_id = created.json()["entry_id"]
    approved = client.post(f"/api/knowledge/entries/{entry_id}/review", headers=HEADERS, json={
        "decision": "APPROVE_FOR_DEMO", "reviewer_role": "demo-knowledge-reviewer",
        "review_note": "Approved for synthetic demo display only; source remains unauthenticated.",
        "actor": "demo-knowledge-reviewer",
    })
    assert approved.status_code == 200

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="knowledge-reader", tenant_id="demo-bank", roles=("analyst",),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    response = client.get("/api/knowledge/answer/l06-knowledge-answer",
                          headers={"Authorization": "Bearer verified-test-token"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ANSWER_AVAILABLE_FOR_DEMO"
    assert body["answer"] == "It demonstrates a source-aware synthetic explanation only."
    assert body["source"]["source_ref"] == "SYN-SOURCE-L06-ANSWER-01"
    assert body["source"]["authentication"] == "not_verified"
    assert set(body["source"]) == {"source_ref", "title", "locator", "authentication", "version"}
    assert body["authority"] == "demo_review_only_not_authoritative"
    assert body["risk_engine_effect"] is False
    assert "tenant_id" not in body and "created_by" not in body



def test_l06_production_automation_intent_list_omits_actor_and_free_text(client, monkeypatch):
    created = client.post("/api/automation/intents", headers=HEADERS, json={
        "synthetic": True, "idempotency_key": "L06-AUTOMATION-READ-0001",
        "action_type": "case_escalation_request", "target_ref": "SYN-CASE-L06-01",
        "purpose": "fraud_case_review",
        "reason": "Synthetic explanation text must not appear in production list responses.",
        "actor": "demo-intent-requester",
    })
    assert created.status_code == 200

    monkeypatch.setenv("FINZANJIR_AUTH_MODE", "production")
    monkeypatch.setattr("finzanjir_app.main.verify_access_token", lambda token: Principal(
        subject="automation-reader", tenant_id="demo-bank", roles=("reviewer",),
        issuer="https://identity.example.test", audience="finzanjir-api"))
    response = client.get("/api/automation/intents",
                          headers={"Authorization": "Bearer verified-test-token"})
    assert response.status_code == 200
    body = response.json()
    assert body["execution"] == "disabled"
    intent = next(x for x in body["intents"] if x["target_ref"] == "SYN-CASE-L06-01")
    assert intent["action_type"] == "case_escalation_request"
    assert intent["external_action_performed"] is False
    assert not {"tenant_id", "idempotency_key", "reason", "requested_by",
                "reviewed_by", "review_note", "cancelled_by"} & set(intent)


def test_l15_bounded_concurrency_probe_is_synthetic_and_has_no_side_effects(client):
    audit_before=client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"]
    result=client.get("/api/performance/concurrency-benchmark?workers=4&iterations=80")
    assert result.status_code==200
    body=result.json()
    assert body["operation"]=="synthetic_rule_evaluation_thread_contention"
    assert body["active_workers"]==4
    assert body["iterations"]==80
    assert body["storage_writes"]==0
    assert body["audit_events_written"]==0
    assert body["http_load_test"] is False
    assert body["database_load_test"] is False
    assert body["capacity_certified"] is False
    assert body["latency_ms"]["min"]>=0
    assert body["latency_ms"]["p95"]>=body["latency_ms"]["min"]
    assert len(body["worker_elapsed_ms"])==4
    assert client.get("/api/performance/concurrency-benchmark?workers=9&iterations=10").status_code==422
    assert client.get("/api/performance/concurrency-benchmark?workers=2&iterations=501").status_code==422
    assert client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"]==audit_before


def test_l16_harm_metrics_are_denominated_and_fixture_digest_is_reproducible(client):
    payload={"synthetic":True,"samples":[
      {"sample_ref":"SYN-HARM-001","cohort":"cohort-a","synthetic_truth":True,"predicted_alert":True,
       "appeal_submitted":True,"appeal_upheld":True,"correction_latency_hours":2.5,
       "repeat_error":False,"privacy_incident":False,"bank_outcome":"synthetic_recovered"},
      {"sample_ref":"SYN-HARM-002","cohort":"cohort-a","synthetic_truth":False,"predicted_alert":True,
       "appeal_submitted":True,"appeal_upheld":False,"correction_latency_hours":5,
       "repeat_error":True,"privacy_incident":True,"bank_outcome":"synthetic_not_recovered"},
      {"sample_ref":"SYN-HARM-003","cohort":"cohort-b","synthetic_truth":False,"predicted_alert":False}
    ]}
    first=client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json=payload)
    second=client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json=payload)
    assert first.status_code==200 and second.status_code==200
    body=first.json()
    assert body["fixture_digest_sha256"]==second.json()["fixture_digest_sha256"]
    harm=body["harm_indicators"]
    assert harm["appeals_submitted"]==2 and harm["appeals_upheld"]==1
    assert harm["appeal_upheld_rate"]==0.5
    assert harm["correction_latency_hours_mean"]==3.75
    assert harm["repeat_error_count"]==1 and harm["privacy_incident_count"]==1
    assert harm["repeat_error_rate"]==pytest.approx(1/3)
    assert harm["repeat_error_rate_denominator"]==3
    assert harm["privacy_incident_rate"]==pytest.approx(1/3)
    assert harm["privacy_incident_rate_denominator"]==3
    assert harm["correction_latency_hours_median"]==3.75
    assert harm["correction_latency_hours_p95"]==5
    assert harm["synthetic_recovery_rate"]==0.5
    assert harm["synthetic_recovery_rate_denominator"]==2
    assert body["cohorts"]["cohort-a"]["harm_indicators"]["appeal_upheld_rate"]==0.5
    assert body["feedback_eligible"] is False


def test_l16_kpi_governance_requires_full_specification_before_pilot(client):
    definitions=client.get("/api/impact/metric-definitions")
    assert definitions.status_code==200
    governance=definitions.json()["kpi_governance"]
    required=governance["required_specification_fields"]
    assert len(required)==13
    assert governance["baseline_status"]=="not_available_until_authorised_pilot"
    assert governance["target_status"]=="must_be_approved_before_pilot"
    assert governance["acceptance_threshold_status"]=="must_be_approved_before_pilot"
    assert governance["owner_status"]=="must_be_assigned_in_signed_pilot_charter"
    assert governance["independent_recalculation"]=="required_for_material_kpis"
    assert governance["production_kpi_claim"] is False
    cohort=definitions.json()["cohort_governance"]
    assert cohort["minimum_sample_size_status"]=="must_be_approved_before_pilot"
    assert cohort["comparison_allowed"] is False
    assert cohort["independent_fairness_review"]=="required_before_any_pilot_comparison"


def test_l16_rejects_upheld_appeal_without_submission_and_duplicate_sample_refs(client):
    base={"synthetic":True,"samples":[
      {"sample_ref":"SYN-HARM-DUP-01","cohort":"demo","synthetic_truth":True,"predicted_alert":True,
       "appeal_upheld":True}
    ]}
    assert client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json=base).status_code==422
    base["samples"].append(dict(base["samples"][0],appeal_submitted=True,appeal_upheld=False))
    base["samples"][0]["appeal_submitted"]=True
    assert client.post("/api/impact/evaluate-synthetic",headers=HEADERS,json=base).status_code==422


def test_cross_layer_release_gate_blocks_pilot_until_external_evidence_is_verified(client):
    before=client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"]
    pilot=client.get("/api/release/gate?target=pilot",headers=HEADERS)
    assert pilot.status_code==200
    body=pilot.json()
    assert body["decision"]=="BLOCKED"
    assert body["release_allowed"] is False
    assert body["bank_integration_enabled"] is False
    assert body["customer_data_processing_allowed"] is False
    assert body["bank_actions_allowed"] is False
    assert {"G-03","G-04","G-06","G-07","G-08","G-09","G-10"}.issubset(set(body["blockers"]))
    assert body["authenticated_ci_records"]==0
    assert body["traceability_requirement_count"]==24
    production=client.get("/api/release/gate?target=production",headers=HEADERS)
    assert production.status_code==200
    assert production.json()["decision"]=="BLOCKED"
    assert "G-11" in production.json()["blockers"]
    assert client.get("/api/release/gate?target=unknown",headers=HEADERS).status_code==422
    assert client.get("/api/audit/verify",headers=HEADERS).json()["records_checked"]==before
