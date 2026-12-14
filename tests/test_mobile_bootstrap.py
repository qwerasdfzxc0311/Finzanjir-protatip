from fastapi.testclient import TestClient

from finzanjir_app.main import app


def test_versioned_mobile_bootstrap_is_read_only_and_explicit_about_limits():
    with TestClient(app) as client:
        response = client.get("/api/v1/mobile/bootstrap")
    assert response.status_code == 200
    body = response.json()
    assert body["api_version"] == "v1"
    assert body["product"] == "FINZANJIR"
    assert body["backend"]["data_mode"] == "synthetic"
    assert body["readiness"]["stage"] == "synthetic_prototype"
    assert len(body["readiness"]["layers"]) == 16
    assert body["readiness"]["storage"]["schema"]["consistent"] is True
    assert body["readiness"]["storage"]["schema"]["current_version"] == 2
    assert body["capabilities"]["signal_catalogue_read"] is True
    assert body["capabilities"]["citizen_portal"] is False
    assert body["capabilities"]["citizen_authentication"] is False
    assert body["capabilities"]["bank_integration"] is False
    assert body["capabilities"]["production_writes"] is False
    assert body["capabilities"]["transaction_blocking"] is False
    assert body["capabilities"]["transaction_freezing"] is False
    assert body["capabilities"]["transaction_reversal"] is False
    assert body["client_contract"]["health_probe_sends_customer_data"] is False
    assert body["client_contract"]["signal_is_proof"] is False


def test_versioned_mobile_bootstrap_does_not_accept_or_echo_customer_data():
    with TestClient(app) as client:
        response = client.get("/api/v1/mobile/bootstrap?customer_name=example&card_number=1234")
    assert response.status_code == 200
    body = response.json()
    assert "customer_name" not in body
    assert "card_number" not in body
