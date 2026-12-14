"""Contract tests for the synthetic bank adapter; no live bank is contacted."""
from fastapi.testclient import TestClient

from finzanjir_app.main import app


def test_demo_bank_overview_is_explicitly_synthetic_and_masked():
    with TestClient(app) as client:
        response = client.get("/api/v1/demo-bank/overview")
        assert response.status_code == 200
        body = response.json()

    assert body["provider"]["adapter_type"] == "synthetic_sandbox"
    assert body["provider"]["connection_status"] == "DEMO_CONNECTED"
    assert body["provider"]["is_live_connection"] is False
    assert body["provider"]["external_bank_authorised"] is False
    assert body["customer"]["identity_verified"] is False
    assert len(body["cards"]) == 2
    assert len(body["transactions"]) == 3
    for card in body["cards"]:
        assert card["is_synthetic"] is True
        assert card["masked_pan"].count("*") >= 8
        assert len(card["last4"]) == 4
        assert "pan" not in card
        assert "cvv" not in card
        assert "otp" not in card
    for transaction in body["transactions"]:
        assert transaction["is_synthetic"] is True
        assert transaction["card_ref"].startswith("SYN-CARD-")
        assert "pan" not in transaction
        assert "cvv" not in transaction
        assert "otp" not in transaction

    policy = body["data_policy"]
    assert policy["data_mode"] == "synthetic_only"
    assert policy["pan_storage"] is False
    assert policy["cvv_storage"] is False
    assert policy["otp_storage"] is False
    assert policy["real_customer_data_accepted"] is False
    assert policy["outbound_bank_requests"] is False
    assert policy["bank_actions_enabled"] is False


def test_mobile_bootstrap_discloses_demo_bank_without_claiming_live_connection():
    with TestClient(app) as client:
        response = client.get("/api/v1/mobile/bootstrap")
        assert response.status_code == 200
        capabilities = response.json()["capabilities"]
    assert capabilities["demo_bank_sandbox_read"] is True
    assert capabilities["demo_bank_synthetic_assessment"] is True
    assert capabilities["live_bank_assessment"] is False
    assert capabilities["live_bank_connection"] is False
    assert capabilities["bank_integration"] is False
