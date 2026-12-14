"""Cross-layer acceptance tests for the synthetic FINZANJIR workflow.

These tests prove integration boundaries only; fixtures are not bank evidence.
"""
from fastapi.testclient import TestClient

from finzanjir_app.main import app


HEADERS = {"X-Tenant-ID": "cross-layer-test-bank"}


def test_case_signal_appeal_outcome_and_audit_form_one_traceable_flow():
    with TestClient(app) as client:
        created_response = client.post(
            "/api/demo/run",
            headers=HEADERS,
            json={
                "transaction_ref": "SYN-E2E-TXN-001",
                "synthetic": True,
                "features": {
                    "amount_deviation": True,
                    "new_device": True,
                    "new_recipient": True,
                    "rapid_outflow": True,
                },
            },
        )
        assert created_response.status_code == 200
        case = created_response.json()["case"]
        assert case["status"] == "OPEN"
        case_id = case["case_id"]

        event_response = client.post(
            "/api/signal-events",
            json={
                "synthetic": True,
                "event": {
                    "transaction_ref": "SYN-E2E-EVENT-001",
                    "occurred_at": "2026-12-14T10:00:00Z",
                },
                "history": {},
            },
        )
        assert event_response.status_code == 200
        assert event_response.json()["replayed"] is False

        link_response = client.post(
            f"/api/cases/{case_id}/signal-events/SYN-E2E-EVENT-001",
            headers=HEADERS,
            json={
                "synthetic": True,
                "link_reason": "Synthetic reviewer linked the event to this Case for context.",
                "reviewer_role": "demo-reviewer",
            },
        )
        assert link_response.status_code == 200
        assert link_response.json()["risk_score_effect"] is False

        linked = client.get(
            f"/api/cases/{case_id}/signal-events", headers=HEADERS
        ).json()["signal_events"]
        assert [row["event_ref"] for row in linked] == ["SYN-E2E-EVENT-001"]

        appeal_response = client.post(
            f"/api/cases/{case_id}/appeals",
            headers=HEADERS,
            json={
                "synthetic": True,
                "request_ref": "SYN-E2E-APPEAL-001",
                "issue_type": "missing_context",
                "message": "Synthetic appeal asks for an alternative explanation to be reviewed.",
                "requested_correction": "Add the alternative explanation to the review record.",
            },
        )
        assert appeal_response.status_code == 200
        appeal_id = appeal_response.json()["appeal_id"]
        assert appeal_response.json()["correction_applied"] is False

        review_response = client.post(
            f"/api/appeals/{appeal_id}/review",
            headers=HEADERS,
            json={
                "resolution": "CORRECTION_ACCEPTED_FOR_PROCESSING",
                "reviewer_role": "demo-reviewer",
                "reviewer_note": "Synthetic review only; source evidence is not modified.",
            },
        )
        assert review_response.status_code == 200
        assert review_response.json()["appeal"]["correction_applied"] is False

        outcome_response = client.post(
            f"/api/cases/{case_id}/outcomes",
            headers=HEADERS,
            json={
                "synthetic": True,
                "outcome_type": "SYNTHETIC_TEST_NOT_SUBSTANTIATED",
                "source_type": "synthetic_human_review",
                "source_ref": "SYN-E2E-OUTCOME-001",
                "note": "Synthetic fixture outcome; not authorised bank ground truth.",
                "recorded_by_role": "demo-reviewer",
            },
        )
        assert outcome_response.status_code == 200
        assert outcome_response.json()["feedback_eligible"] is False
        assert outcome_response.json()["label_quality"] == "synthetic_test_label"

        timeline = client.get(
            f"/api/cases/{case_id}/timeline", headers=HEADERS
        )
        assert timeline.status_code == 200
        assert len(timeline.json()["events"]) >= 4

        audit = client.get("/api/audit/verify", headers=HEADERS)
        assert audit.status_code == 200
        assert audit.json()["valid"] is True


def test_release_gate_stays_blocked_and_sixteen_layer_dependency_graph_is_valid():
    with TestClient(app) as client:
        layer_response = client.get("/api/layers")
        assert layer_response.status_code == 200
        layers = layer_response.json()["layers"]
        assert len(layers) == 16
        by_id = {layer["id"]: layer for layer in layers}
        assert set(by_id) == {f"L{i:02d}" for i in range(1, 17)}

        # Every dependency exists and the architecture contains no dependency cycle.
        visiting = set()
        visited = set()

        def visit(layer_id):
            if layer_id in visiting:
                raise AssertionError(f"dependency cycle detected at {layer_id}")
            if layer_id in visited:
                return
            visiting.add(layer_id)
            for dependency in by_id[layer_id]["depends_on"]:
                assert dependency in by_id
                visit(dependency)
            visiting.remove(layer_id)
            visited.add(layer_id)

        for layer_id in by_id:
            visit(layer_id)
        assert visited == set(by_id)

        pilot = client.get("/api/release/gate?target=pilot")
        production = client.get("/api/release/gate?target=production")
        assert pilot.status_code == 200
        assert production.status_code == 200
        for response in (pilot, production):
            body = response.json()
            assert body["decision"] == "BLOCKED"
            assert body["release_allowed"] is False
            assert body["bank_integration_enabled"] is False
            assert body["customer_data_processing_allowed"] is False
            assert body["bank_actions_allowed"] is False
            assert body["blocked_gate_count"] >= 1


def test_mobile_bootstrap_is_versioned_and_exposes_no_unapproved_capabilities():
    with TestClient(app) as client:
        response = client.get("/api/v1/mobile/bootstrap")
        assert response.status_code == 200
        body = response.json()
        assert body["api_version"] == "v1"
        assert body["product"] == "FINZANJIR"
        assert len(body["readiness"]["layers"]) == 16
        assert body["capabilities"]["citizen_portal"] is False
        assert body["capabilities"]["citizen_authentication"] is False
        assert body["capabilities"]["bank_integration"] is False
        assert body["capabilities"]["transaction_blocking"] is False
        assert body["capabilities"]["transaction_freezing"] is False
        assert body["capabilities"]["transaction_reversal"] is False
        assert body["capabilities"]["automated_recovery"] is False
        assert body["readiness"]["storage"]["schema"]["consistent"] is True
