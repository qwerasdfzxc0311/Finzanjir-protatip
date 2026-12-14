import pytest
from fastapi.testclient import TestClient

from finzanjir_app.main import app
from finzanjir_app.false_positive_guard import evaluate_synthetic_signal_batch

client = TestClient(app)


def _payload():
    rows = []
    for i in range(20):
        rows.append({
            "record_ref": f"SYN-SAFE-{i:03d}",
            "signal_id": "SIG-001",
            "detection_state": "not_detected",
            "ground_truth": "safe",
        })
    for i in range(5):
        rows.append({
            "record_ref": f"SYN-FRAUD-{i:03d}",
            "signal_id": "SIG-002",
            "detection_state": "candidate",
            "ground_truth": "fraud",
        })
    return {
        "synthetic": True,
        "records": rows,
        "max_signal_rate": 0.30,
        "max_false_positive_rate": 0.05,
        "baseline_signal_rate": 0.10,
        "max_baseline_multiple": 2.0,
        "minimum_labelled_safe": 20,
    }


def test_clean_synthetic_batch_is_within_configured_limits():
    result = evaluate_synthetic_signal_batch(_payload())
    assert result["status"] == "WITHIN_SYNTHETIC_LIMITS"
    assert result["counts"]["false_positive"] == 0
    assert result["rates"]["false_positive_rate"] == 0.0
    assert result["signal_release_authorised"] is False
    assert result["bank_action_allowed"] is False


def test_legal_only_mass_signal_batch_recommends_quarantine():
    payload = _payload()
    payload["records"] = [{
        "record_ref": f"SYN-LEGAL-{i:03d}",
        "signal_id": "SIG-001",
        "detection_state": "candidate",
        "ground_truth": "safe",
    } for i in range(20)]
    result = evaluate_synthetic_signal_batch(payload)
    assert result["status"] == "QUARANTINE_RECOMMENDED"
    assert "candidate_signal_volume_exceeded_configured_limit" in result["reasons"]
    assert "false_positive_rate_exceeded_configured_limit" in result["reasons"]
    assert result["automatic_pause_executed"] is False


def test_low_sample_does_not_claim_safe_result():
    payload = _payload()
    payload["records"] = payload["records"][:5]
    result = evaluate_synthetic_signal_batch(payload)
    assert result["status"] == "INSUFFICIENT_LABELLED_EVIDENCE"
    assert result["signal_release_authorised"] is False


def test_threshold_breach_is_quarantined_even_when_label_sample_is_small():
    payload = _payload()
    payload["records"] = [{
        "record_ref": f"SYN-LOW-{i:03d}",
        "signal_id": "SIG-001",
        "detection_state": "candidate",
        "ground_truth": "safe",
    } for i in range(5)]
    result = evaluate_synthetic_signal_batch(payload)
    assert result["status"] == "QUARANTINE_RECOMMENDED"
    assert result["labelled_evidence_sufficient"] is False
    assert result["quarantine_recommended"] is True
    assert result["signal_release_authorised"] is False


def test_duplicate_or_non_synthetic_references_are_rejected():
    payload = _payload()
    payload["records"][1]["record_ref"] = payload["records"][0]["record_ref"]
    with pytest.raises(ValueError, match="duplicate"):
        evaluate_synthetic_signal_batch(payload)
    payload = _payload()
    payload["synthetic"] = False
    with pytest.raises(ValueError, match="synthetic"):
        evaluate_synthetic_signal_batch(payload)


def test_endpoint_exposes_guard_without_enabling_any_bank_action():
    response = client.post("/api/safety/false-positive-evaluate", json=_payload())
    assert response.status_code == 200
    body = response.json()
    assert body["evaluation_type"] == "synthetic_batch_false_positive_guard"
    assert body["bank_action_allowed"] is False
    assert body["transaction_blocking_allowed"] is False


def test_endpoint_rejects_unknown_fields_and_real_data():
    payload = _payload()
    payload["records"][0]["customer_name"] = "not-accepted"
    assert client.post("/api/safety/false-positive-evaluate", json=payload).status_code == 422
    payload = _payload()
    payload["synthetic"] = False
    assert client.post("/api/safety/false-positive-evaluate", json=payload).status_code == 400
