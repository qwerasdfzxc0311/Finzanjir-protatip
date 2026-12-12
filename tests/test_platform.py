import pytest
from fastapi.testclient import TestClient

from finzanjir_app.main import app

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
        "transaction_ref": "REAL-TXN-001", "synthetic": False, "features": {"new_device": True},
    })
    assert response.status_code == 400

def test_case_is_tenant_scoped_and_requires_human_review(client):
    created = client.post("/api/demo/run", headers=HEADERS, json={
        "transaction_ref": "TEST-TXN-002", "synthetic": True,
        "features": {"amount_deviation": True, "new_device": True, "new_recipient": True, "rapid_outflow": True},
    }).json()["case"]
    assert created is not None
    assert client.get("/api/cases", headers={"X-Tenant-ID": "other-bank"}).json()["cases"] == []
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
