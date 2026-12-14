"""Integration tests: synthetic bank transaction -> risk evaluation -> Case -> Timeline."""
from fastapi.testclient import TestClient

from finzanjir_app.main import app


def test_demo_bank_transaction_enters_existing_risk_and_case_workflow():
    with TestClient(app) as client:
        overview = client.get("/api/v1/demo-bank/overview")
        assert overview.status_code == 200
        transaction = overview.json()["transactions"][0]
        transaction_ref = transaction["transaction_ref"]

        assessment = client.post(
            f"/api/v1/demo-bank/transactions/{transaction_ref}/assess",
            json={
                "synthetic": True,
                "features": {
                    "amount_deviation": True,
                    "new_device": True,
                    "new_recipient": True,
                    "rapid_outflow": True,
                },
                "threshold": 61,
            },
        )
        assert assessment.status_code == 200
        body = assessment.json()
        assert body["transaction_ref"] == transaction_ref
        assert body["risk"]["data_mode"] == "synthetic"
        assert body["risk"]["score_meaning"] != "fraud_probability"
        assert body["case"] is not None
        case_id = body["case"]["case_id"]

        timeline = client.get(f"/api/cases/{case_id}/timeline")
        assert timeline.status_code == 200
        assert len(timeline.json()["events"]) >= 1


def test_demo_bank_assessment_rejects_unknown_and_non_synthetic_transactions():
    with TestClient(app) as client:
        unknown = client.post(
            "/api/v1/demo-bank/transactions/SYN-TXN-DOES-NOT-EXIST/assess",
            json={"synthetic": True, "features": {"new_device": True}},
        )
        assert unknown.status_code == 404

        real_data = client.post(
            "/api/v1/demo-bank/transactions/SYN-TXN-0003/assess",
            json={"synthetic": False, "features": {"new_device": True}},
        )
        assert real_data.status_code == 400
