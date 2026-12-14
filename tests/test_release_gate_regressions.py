from __future__ import annotations

import pytest

from finzanjir_app.release_gate import evaluate_release_gate


def _inputs():
    return {
        "architecture": {"source_approval": "TAKLIF / TASDIQLANMAGAN"},
        "access_policy": {
            "identity_verification": "not_implemented",
            "rbac_enforcement": "not_enforced",
        },
        "bank_profile": {
            "external_connection_enabled": False,
            "data_contracts_recorded": 0,
            "data_contracts_source_authenticated": 0,
            "data_contracts_lawful_basis_approved": 0,
            "data_contracts_residency_approved": 0,
        },
        "performance": {
            "capacity_status": "not_certified",
            "slo_status": "not_defined",
        },
        "impact": {"pilot_baseline": "not_available"},
        "traceability": {
            "requirement_count": 24,
            "requirements_without_direct_test": ["REQ-001"],
        },
        "verification_runs": [],
        "storage_backend": "sqlite",
    }


def test_pilot_release_gate_fails_closed_without_verified_evidence():
    result = evaluate_release_gate("pilot", **_inputs())

    assert result["decision"] == "BLOCKED"
    assert result["release_allowed"] is False
    assert result["bank_integration_enabled"] is False
    assert result["customer_data_processing_allowed"] is False
    assert result["bank_actions_allowed"] is False
    assert result["gate_count"] == 10
    assert result["blocked_gate_count"] == 10
    assert set(result["blockers"]) == {f"G-{number:02d}" for number in range(1, 11)}


def test_production_gate_adds_platform_durability_gate():
    result = evaluate_release_gate("production", **_inputs())

    assert result["decision"] == "BLOCKED"
    assert result["gate_count"] == 11
    assert result["blocked_gate_count"] == 11
    assert result["gates"][-1]["gate_id"] == "G-11"
    assert result["gates"][-1]["status"] == "BLOCKED"


def test_operator_supplied_ci_record_is_not_authenticated_evidence():
    inputs = _inputs()
    inputs["verification_runs"] = [{
        "conclusion": "success",
        "artifact_digest": "sha256:abc123",
        "source_verification": "operator_supplied",
    }]

    result = evaluate_release_gate("pilot", **inputs)
    test_gate = next(gate for gate in result["gates"] if gate["gate_id"] == "G-06")

    assert test_gate["status"] == "BLOCKED"
    assert result["authenticated_ci_records"] == 0
    assert result["release_allowed"] is False


def test_authenticated_ci_record_does_not_override_other_blockers():
    inputs = _inputs()
    inputs["verification_runs"] = [{
        "conclusion": "success",
        "artifact_digest": "sha256:verified-artifact-digest",
        "source_verification": "github_attestation_verified",
    }]
    inputs["traceability"]["requirements_without_direct_test"] = []

    result = evaluate_release_gate("pilot", **inputs())
    test_gate = next(gate for gate in result["gates"] if gate["gate_id"] == "G-06")

    assert test_gate["status"] == "PENDING_REVIEW"
    assert result["authenticated_ci_records"] == 1
    assert result["decision"] == "BLOCKED"
    assert result["release_allowed"] is False


@pytest.mark.parametrize("target", ["demo", "staging", "bank", "", None])
def test_release_gate_rejects_unknown_target(target):
    with pytest.raises(ValueError, match="target must be pilot or production"):
        evaluate_release_gate(target, **_inputs())
