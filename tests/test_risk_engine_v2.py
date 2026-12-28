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



def test_one_thousand_deterministic_synthetic_scenarios_stay_bounded():
    feature_names = [
        "amount_deviation", "new_device", "new_recipient",
        "rapid_outflow", "location_anomaly", "authentication_failures",
    ]
    signal_ids = [f"SIG-{number:03d}" for number in range(1, 16)]
    for index in range(1000):
        features = {
            name: bool((index >> bit) & 1)
            for bit, name in enumerate(feature_names)
        }
        signals = [
            {
                "signal_id": signal_id,
                "status": "DETECTED_CANDIDATE" if (index + offset) % 3 == 0 else "NOT_DETECTED",
                "evidence_ref": f"SYN-EV-{index:04d}-{offset:02d}",
            }
            for offset, signal_id in enumerate(signal_ids)
        ]
        result = evaluate_risk(base(
            transaction_ref=f"SYN-TX-{index:04d}",
            features=features,
            signals=signals,
            history_complete=(index % 5 != 0),
        ))
        assert 0 <= result["score"] <= 100
        assert result["band"] in {"LOW", "MEDIUM", "HIGH", "VERY_HIGH"}
        assert result["data_mode"] == "synthetic"
        assert result["calibration_status"] == "NOT_CALIBRATED"
        assert result["approval_status"] == "NOT_APPROVED"
        assert result["case_recommended"] in {True, False}
        assert result["coverage"]["independent_families"] == len(result["contributions"])


@pytest.mark.parametrize("signal", [
    {"signal_id": [], "status": "DETECTED_CANDIDATE"},
    {"signal_id": "SIG-001", "status": []},
])
def test_rejects_unhashable_signal_fields(signal):
    with pytest.raises(ValueError):
        evaluate_risk(base(signals=[signal]))
