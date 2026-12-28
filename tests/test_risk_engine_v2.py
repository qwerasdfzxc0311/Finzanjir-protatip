from __future__ import annotations

import pytest

from finzanjir_app.risk_engine_v2 import evaluate_risk


def base(**overrides):
    payload = {
        "synthetic": True,
        "transaction_ref": "SYN-TX-0001",
        "features": {},
        "signals": [],
        "history_complete": True,
    }
    payload.update(overrides)
    return payload


def test_empty_event_is_low_and_no_case():
    result = evaluate_risk(base())
    assert result["score"] == 0
    assert result["band"] == "LOW"
    assert result["case_recommended"] is False


def test_two_independent_families_can_recommend_review():
    result = evaluate_risk(base(
        features={"new_device": True, "new_recipient": True},
    ))
    assert result["score"] == 34
    assert result["coverage"]["independent_families"] == 2
    assert result["case_recommended"] is False  # score remains below default threshold


def test_signal_and_feature_in_same_family_are_not_double_counted():
    result = evaluate_risk(base(
        features={"new_recipient": True},
        signals=[{"signal_id": "SIG-004", "status": "DETECTED_CANDIDATE"}],
    ))
    assert result["score"] == 16
    assert len(result["contributions"]) == 1


def test_high_score_needs_independent_families_and_multiple_candidates():
    result = evaluate_risk(base(
        features={"amount_deviation": True, "new_device": True, "rapid_outflow": True},
    ))
    assert result["score"] == 60
    assert result["case_recommended"] is False


def test_missing_history_marks_partial_not_negative():
    result = evaluate_risk(base(
        history_complete=False,
        signals=[{"signal_id": "SIG-001", "status": "NOT_EVALUATED_MISSING_DATA"}],
    ))
    assert result["evaluation_status"] == "PARTIAL"
    assert result["coverage"]["not_evaluated"] == 1
    assert result["case_recommended"] is False


@pytest.mark.parametrize("payload", [
    {"synthetic": False, "transaction_ref": "SYN-TX-0001"},
    {"synthetic": True, "transaction_ref": "REAL-12345"},
    {"synthetic": True, "transaction_ref": "SYN-TX-0001", "features": {"new_device": "yes"}},
    {"synthetic": True, "transaction_ref": "SYN-TX-0001", "signals": [{"signal_id": "SIG-999", "status": "DETECTED_CANDIDATE"}]},
])
def test_rejects_unsafe_or_invalid_input(payload):
    with pytest.raises(ValueError):
        evaluate_risk(payload)
