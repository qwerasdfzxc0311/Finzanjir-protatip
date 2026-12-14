from __future__ import annotations

import os
import re
import json
import hmac
from pathlib import Path
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

from .authentication import Principal, AuthenticationError, AuthenticationConfigurationError, verify_access_token
from .risk import evaluate, get_rule_manifest
from .quality import assess_quality
from .research import list_research_hypotheses
from .store import storage_backend, schema_status, init_db, create_case, list_cases, review_case, verify_audit, list_case_events, add_case_evidence, list_case_evidence, add_case_graph_edge, list_case_graph, cross_match_entity, create_case_appeal, list_case_appeals, resolve_case_appeal, record_case_outcome, list_case_outcomes, record_signal_event, get_signal_event, list_signal_events, link_signal_event_to_case, list_case_signal_events
from .research_validation import create_validation, list_validations
from .signal_registry import get_registry, get_signal, match_illustrative_rules
from .requirements_registry import get_requirements, get_requirement
from .layer_governance import get_layer_architecture, get_layer
from .traceability import get_traceability
from .verification_evidence import (create_verification_run, list_verification_runs, get_verification_run, verify_verification_run, create_verification_finding, append_verification_finding_event, list_verification_findings, get_verification_finding, verify_verification_finding, record_verification_finding_review)
from .signal_detector import detect_synthetic_signals
from .false_positive_guard import evaluate_synthetic_signal_batch
from .knowledge_governance import create_knowledge_entry, list_knowledge_entries, review_knowledge_entry, answer_from_knowledge
from .performance import performance_profile, run_synthetic_benchmark, run_synthetic_concurrency_benchmark, run_storage_roundtrip_benchmark
from .impact import metric_definitions, evaluate_synthetic_impact
from .access_governance import get_access_policy, evaluate_access, visible_fields, evaluate_disclosure, filter_record_fields
from .governance_workflows import (upsert_retention_policy, list_retention_policies, create_disposition_request, list_disposition_requests, review_disposition_request, create_security_incident, list_security_incidents, get_security_incident, update_security_incident, ALLOWED_DATA_CATEGORIES, ALLOWED_DISPOSITION_ACTIONS, ALLOWED_INCIDENT_TYPES, ALLOWED_INCIDENT_SEVERITIES, ALLOWED_INCIDENT_STATUSES)
from .bank_readiness import (create_bank_readiness, list_bank_readiness, get_bank_readiness, readiness_profile, verify_bank_readiness, create_bank_data_contract, list_bank_data_contracts, get_bank_data_contract, verify_bank_data_contract, ALLOWED_CONTRACT_FIELDS, bank_data_contract_profile)
from .release_gate import evaluate_release_gate
from .automation_governance import create_action_intent, list_action_intents, review_action_intent, cancel_action_intent
from .bank_sandbox import get_demo_bank_overview, get_demo_bank_transaction

@asynccontextmanager
async def lifespan(app: FastAPI):
    startup()
    yield


app = FastAPI(
    title="FINZANJIR Bank Pilot Platform",
    version="0.1.0",
    description="Synthetic-data-only financial fraud intelligence and case governance prototype.",
    lifespan=lifespan,
)

@app.middleware("http")
async def apply_security_response_headers(request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response

def startup() -> None:
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        if not (os.getenv("DATABASE_URL") or os.getenv("FINZANJIR_DATABASE_URL")):
            raise RuntimeError("Production mode requires a configured PostgreSQL DATABASE_URL; SQLite is not an acceptable production store.")
    init_db()

def current_principal(authorization: str | None = Header(default=None, alias="Authorization")) -> Principal:
    mode = os.getenv("FINZANJIR_AUTH_MODE", "demo").lower()
    if mode == "demo":
        # Demo is a fixed synthetic service principal, never a caller-selected identity.
        return Principal(subject="demo-service", tenant_id="demo-bank", roles=(), issuer="demo", audience="demo")
    if mode != "production":
        raise HTTPException(503, "Unsupported authentication mode.")
    if not authorization:
        raise HTTPException(401, "A valid OIDC bearer token is required.",
                            headers={"WWW-Authenticate": "Bearer"})
    scheme, separator, token = authorization.partition(" ")
    if not separator or scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(401, "A valid OIDC bearer token is required.",
                            headers={"WWW-Authenticate": "Bearer"})
    try:
        return verify_access_token(token.strip())
    except AuthenticationConfigurationError as exc:
        raise HTTPException(503, str(exc)) from exc
    except AuthenticationError as exc:
        raise HTTPException(401, str(exc), headers={"WWW-Authenticate": "Bearer"}) from exc



_ROLE_PRIVILEGE_TIEBREAK = {
    "auditor": 0, "citizen": 1, "privacy_officer": 2, "security_officer": 3,
    "analyst": 4, "reviewer": 5, "bank_operator": 6, "system_admin": 7,
}


def _serialization_role(principal: Principal, resource: str, *roles: str) -> str | None:
    # A multi-role principal receives the narrowest field view among the roles
    # accepted by this endpoint. Equal-size views use a stable least-privilege order.
    matched = [role for role in roles if role in principal.roles]
    if not matched:
        return None
    def privilege_key(role: str) -> tuple[int, int]:
        fields = visible_fields(role, resource).get("visible_fields", [])
        return (len(fields) if fields else 10_000, _ROLE_PRIVILEGE_TIEBREAK.get(role, 99))
    return min(matched, key=privilege_key)


def _filter_production_records(principal: Principal, resource: str, records: list[dict[str, Any]], *roles: str) -> list[dict[str, Any]]:
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() != "production":
        return records
    role = _serialization_role(principal, resource, *roles)
    if role is None:
        return []
    return [filter_record_fields(role, resource, item) for item in records]


def tenant_id(principal: Principal = Depends(current_principal)) -> str:
    return principal.tenant_id


def require_roles(*allowed_roles: str):
    permitted = frozenset(role.strip().lower() for role in allowed_roles)
    def dependency(principal: Principal = Depends(current_principal)) -> None:
        if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "demo":
            return None
        if not permitted.intersection(principal.roles):
            raise HTTPException(403, "Authenticated principal does not have a role permitted for this resource.")
        return None
    return dependency


def write_guard(tenant: str = Depends(tenant_id)) -> None:
    # OIDC identity is not sufficient authorisation to mutate bank/case records.
    # Keep every mutating route closed until full governance and bank approvals exist.
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() != "demo":
        raise HTTPException(
            503,
            "Write operations are disabled until RBAC, source verification and bank data governance are implemented.",
        )
    return None


class IndicatorEvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_ref: str = Field(min_length=5, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    source_type: Literal[
        "synthetic_transaction", "synthetic_device", "synthetic_session",
        "synthetic_recipient", "synthetic_authentication"
    ]
    observed_at: str = Field(min_length=20, max_length=40)
    declared_reliability: int | None = Field(default=None, strict=True, ge=0, le=100)
    limitations: str = Field(min_length=5, max_length=500)

    @field_validator("observed_at")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be a valid ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value


class DemoRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    transaction_ref: str = Field(min_length=8, max_length=80, pattern=r"^(DEMO|TEST|SYN)-[A-Za-z0-9._:-]+$")
    synthetic: StrictBool
    features: dict[str, StrictBool] = Field(max_length=6)
    indicator_evidence: dict[str, IndicatorEvidenceRequest] = Field(default_factory=dict, max_length=6)
    threshold: int = Field(default=61, ge=1, le=100)


class DemoBankAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    features: dict[str, StrictBool] = Field(max_length=6)
    threshold: int = Field(default=61, ge=1, le=100)


class HumanReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["NOT_SUBSTANTIATED", "ESCALATE_TO_BANK", "NEED_MORE_INFO"]
    reason: str = Field(min_length=8, max_length=1000)
    actor: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9._:@ -]+$")

# Render runs the process from the repository root. The environment override
# allows a controlled alternative without hard-coding a deployment hostname.
static_dir = Path(os.getenv("FINZANJIR_STATIC_DIR", str(Path.cwd() / "static")))
if not static_dir.is_dir():
    static_dir = Path(__file__).resolve().parent.parent / "static"

@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(static_dir / "index.html")

@app.get("/api/health")
def health() -> dict[str, str]:
    return {
        "status": "ok", "service": "FINZANJIR", "data_mode": "synthetic",
        "auth_mode": os.getenv("FINZANJIR_AUTH_MODE", "demo"),
        "tenant_isolation": "server_pinned_demo_or_verified_oidc_tenant_claim",
        "storage_backend": storage_backend(),
        "storage_durability": (
            "postgresql_configured_backup_restore_unverified"
            if storage_backend() == "postgresql"
            else "sqlite_local_only_ephemeral_on_render_free"
        ),
    }

@app.get("/api/v1/mobile/bootstrap")
def mobile_bootstrap() -> dict[str, Any]:
    """Versioned, read-only capability snapshot for native mobile clients."""
    return {
        "api_version": "v1",
        "product": "FINZANJIR",
        "backend": health(),
        "readiness": readiness(),
        "architecture": get_layer_architecture(),
        "capabilities": {
            "signal_catalogue_read": True,
            "demo_bank_sandbox_read": True,
            "demo_bank_synthetic_assessment": True,
            "live_bank_assessment": False,
            "live_bank_connection": False,
            "layer_catalogue_read": True,
            "requirement_catalogue_read": True,
            "case_read": "analyst_or_reviewer_role_required_in_production",
            "knowledge_answer": "analyst_or_reviewer_role_required_in_production_candidate_sources_only",
            "citizen_portal": False,
            "citizen_authentication": False,
            "bank_integration": False,
            "bank_data_exchange": False,
            "production_writes": False,
            "transaction_blocking": False,
            "transaction_freezing": False,
            "transaction_reversal": False,
            "automated_recovery": False,
        },
        "client_contract": {
            "transport": "https_only",
            "unknown_response_fields": "ignore",
            "missing_required_fields": "show_unknown",
            "health_probe_sends_customer_data": False,
            "score_is_fraud_probability": False,
            "signal_is_proof": False,
        },
    }


@app.get("/api/v1/demo-bank/overview")
def demo_bank_overview() -> dict[str, Any]:
    """Read-only synthetic card and transaction view for the Android prototype."""
    return get_demo_bank_overview()


@app.post("/api/v1/demo-bank/transactions/{transaction_ref}/assess",
          dependencies=[Depends(write_guard)])
def assess_demo_bank_transaction(
    transaction_ref: str,
    request: DemoBankAssessmentRequest,
    tenant: str = Depends(tenant_id),
) -> dict[str, Any]:
    """Run the existing synthetic Risk Engine/Case flow for a known demo-bank transaction."""
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic bank transactions may be assessed.")
    if get_demo_bank_transaction(transaction_ref) is None:
        raise HTTPException(404, "Unknown synthetic demo-bank transaction.")
    demo_request = DemoRunRequest(
        transaction_ref=transaction_ref,
        synthetic=True,
        features=request.features,
        threshold=request.threshold,
    )
    return run_demo(demo_request, tenant)


@app.get("/api/readiness")
def readiness() -> dict[str, Any]:
    layers = [
        ("L01", "Evidence & Data Provenance", "synthetic_provenance_references_no_source_authentication"),
        ("L02", "Data Quality & Reliability", "synthetic_quality_checks_sensitive_fields_blocked"),
        ("L03", "Risk & Uncertainty", "synthetic_prototype_uncalibrated"),
        ("L04", "Human Oversight & Correction", "synthetic_review_appeal_oidc_identity_and_selected_read_role_gates_production_writes_disabled"),
        ("L05", "Rule & Model Governance", "read_only_rule_manifest_hash_unapproved_no_rule_activation_or_rollback"),
        ("L06", "Data Disclosure & Sharing Control", "external_sharing_disabled_selected_case_evidence_appeal_timeline_privacy_security_field_allowlists_enforced_export_serializers_not_connected"),
        ("L07", "Automation Safety & Control", "boundary_enforced_no_bank_actions"),
        ("L08", "Transaction Chain & Case Correlation", "synthetic_case_graph_exact_reference_cross_match"),
        ("L09", "Citizen Transparency & Appeal", "synthetic_appeal_review_and_citizen_field_policy_no_citizen_authentication"),
        ("L10", "Privacy & Data Lifecycle", "synthetic_retention_and_disposition_review_no_physical_deletion"),
        ("L11", "Security Incident Response", "synthetic_incident_register_and_audited_transitions_no_automatic_containment"),
        ("L12", "Knowledge Governance & AI Reliability", "versioned_synthetic_knowledge_review_and_unknown_answer_abstention_source_authentication_unverified"),
        ("L13", "Testing & Independent Evaluation", "ci_tests_sqlite_and_postgres_independent_evaluation_pending"),
        ("L14", "Bank Integration Readiness", "disabled_pending_bank_authorisation"),
        ("L15", "Performance & Capacity Management", "bounded_in_process_synthetic_benchmark_no_http_or_database_load_test"),
        ("L16", "Impact & Harm Reduction", "synthetic_confusion_matrix_and_cohort_metrics_no_real_world_impact_measurement"),
    ]
    return {
        "product": "FINZANJIR",
        "stage": "synthetic_prototype",
        "bank_integration": "disabled",
        "cross_bank_exchange": "disabled",
        "transaction_blocking": "not_supported",
        "real_customer_data": "not_accepted",
        "layers": [{"id": layer_id, "name": name, "status": status}
                   for layer_id, name, status in layers],
        "storage": {
            "backend": storage_backend(),
            "durability": "unverified_until_backup_restore_test",
            "schema": schema_status(),
            "production_requires_postgresql": True,
        },
        "production_gate": "durable PostgreSQL with tested backup/restore, RBAC, source authentication, approved signal weights/contracts, bank agreement, legal review, security audit, independent evaluation and operational acceptance required",
    }

@app.get("/api/demo/scenarios")
def demo_scenarios() -> dict[str, Any]:
    return {
        "data_mode": "synthetic",
        "scenarios": [
            {"id": "normal", "title": "Odatiy operatsiya", "features": {}},
            {"id": "review", "title": "Qo‘shimcha tekshiruv", "features": {"new_device": True, "new_recipient": True}},
            {"id": "high-risk", "title": "Yuqori xavfli sintetik holat", "features": {
                "amount_deviation": True, "new_device": True, "new_recipient": True,
                "rapid_outflow": True, "location_anomaly": True}},
        ],
    }

@app.post("/api/demo/run", dependencies=[Depends(write_guard)])
def run_demo(request: DemoRunRequest, tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic scenarios are accepted.")
    try:
        result = evaluate(
            request.features, threshold=request.threshold,
            evidence={key: value.model_dump(exclude_none=True)
                      for key, value in request.indicator_evidence.items()},
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    payload = {
        "score": result.score, "band": result.band, "score_meaning": result.score_meaning,
        "indicators": result.indicators, "evidence_count": result.evidence_count,
        "evidence_reference_count": result.evidence_reference_count,
        "independent_families": result.independent_families,
        "case_recommended": result.case_recommended, "rule_version": result.rule_version,
        "rule_manifest_sha256": result.rule_manifest_sha256, "data_mode": result.data_mode,
    }
    case = None
    if result.case_recommended:
        case = create_case(tenant, request.transaction_ref, payload)
    return {
        "transaction_ref": request.transaction_ref, "risk": payload, "case": case,
        "authority_boundary": "No blocking, freezing, reversal or legal decision is performed by FINZANJIR.",
    }


class QualityRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    record_ref: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9._:-]+$")
    entity_ref: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9._:-]+$")
    observed_at: str = Field(min_length=10, max_length=40)
    fields: dict[str, str | int | float | StrictBool | None] = Field(max_length=30)

class QualityAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    required_fields: list[str] = Field(min_length=1, max_length=20)
    stale_after_hours: int = Field(default=24, ge=1, le=8760)
    records: list[QualityRecord] = Field(min_length=1, max_length=100)

@app.post("/api/data-quality/assess", dependencies=[Depends(write_guard)])
def data_quality_assess(request: QualityAssessmentRequest, tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic records are accepted.")
    try:
        return assess_quality([x.model_dump() for x in request.records],
                              request.required_fields, request.stale_after_hours)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

@app.get("/api/research/hypotheses")
def research_hypotheses() -> dict[str, Any]:
    # Research-only observations from concept chapter 10. These records are
    # deliberately isolated from the active Risk Engine and cannot score cases.
    return {
        "status": "research_only",
        "risk_engine_enabled": False,
        "source": "FINZANJIR_KONSEPSIYA_V14.pdf, chapter 10, sections 10.2-10.7",
        "hypotheses": list_research_hypotheses(),
        "validation_gate": [
            "source_and_collection_method",
            "testable_hypothesis",
            "alternative_explanations",
            "lawful_basis_and_data_minimisation",
            "sample_and_period",
            "reproducible_method_and_data_quality",
            "false_positive_false_negative_and_impact",
            "privacy_security_and_legal_review",
            "authorised_expert_decision",
            "versioning_and_monitoring",
        ],
        "notice": "These are research prompts, not findings, partner integrations, accusations or active fraud indicators.",
    }


class CaseOutcomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    outcome_type: Literal[
        "SYNTHETIC_TEST_CONFIRMED",
        "SYNTHETIC_TEST_NOT_SUBSTANTIATED",
        "UNRESOLVED",
        "CORRECTED",
    ]
    source_type: Literal["synthetic_test_fixture", "synthetic_human_review"]
    source_ref: str = Field(min_length=5, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    note: str = Field(min_length=10, max_length=1000)
    recorded_by_role: str = Field(min_length=3, max_length=100)


@app.post("/api/cases/{case_id}/outcomes", dependencies=[Depends(write_guard)])
def create_case_outcome(
    case_id: str, request: CaseOutcomeRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic Case outcomes are accepted.")
    result = record_case_outcome(
        tenant, case_id, request.model_dump(exclude={"synthetic"}),
        actor="demo-outcome-reviewer",
    )
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    return result


@app.get("/api/cases/{case_id}/outcomes", dependencies=[Depends(require_roles("reviewer"))])
def get_case_outcomes(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_case_outcomes(tenant, case_id)
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    result = _filter_production_records(principal, "case_outcome", result, "reviewer")
    return {
        "case_id": case_id,
        "outcomes": result,
        "feedback_eligible": False,
        "note": "Synthetic labels are not eligible for production rule/model calibration.",
    }


class LinkSignalEventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    link_reason: str = Field(min_length=10, max_length=1000)
    reviewer_role: str = Field(min_length=3, max_length=100)


@app.post("/api/cases/{case_id}/signal-events/{event_ref}", dependencies=[Depends(write_guard)])
def link_case_signal_event(
    case_id: str, event_ref: str, request: LinkSignalEventRequest,
    tenant: str = Depends(tenant_id),
) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only synthetic signal events can be linked in this prototype.")
    if not event_ref.startswith("SYN-"):
        raise HTTPException(422, "event_ref must use a SYN- identifier.")
    result = link_signal_event_to_case(
        tenant, case_id, event_ref,
        link_reason=request.link_reason,
        reviewer_role=request.reviewer_role,
        actor="demo-case-reviewer",
    )
    if result is None:
        raise HTTPException(404, "Case or signal event not found in this tenant.")
    return result


@app.get("/api/cases/{case_id}/signal-events", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def get_case_signal_events(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_case_signal_events(tenant, case_id)
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    result = _filter_production_records(principal, "case_signal_event", result, "analyst", "reviewer")
    return {"case_id": case_id, "signal_events": result, "data_mode": "synthetic"}


class AppealRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    request_ref: str = Field(min_length=5, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    issue_type: Literal[
        "incorrect_identity_link", "missing_context", "incorrect_timestamp",
        "incorrect_evidence_reference", "other"
    ]
    message: str = Field(min_length=10, max_length=1200)
    requested_correction: str = Field(min_length=5, max_length=800)


class AppealResolutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    resolution: Literal[
        "CORRECTION_ACCEPTED_FOR_PROCESSING",
        "NO_CHANGE_REQUIRED",
        "MORE_INFORMATION_REQUIRED",
    ]
    reviewer_role: str = Field(min_length=3, max_length=100)
    reviewer_note: str = Field(min_length=10, max_length=1000)


@app.post("/api/cases/{case_id}/appeals", dependencies=[Depends(write_guard)])
def create_appeal(
    case_id: str, request: AppealRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic appeal records are accepted.")
    try:
        result = create_case_appeal(
            tenant, case_id, request.model_dump(exclude={"synthetic"}),
            actor="demo-citizen-appeal",
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    return result


@app.get("/api/cases/{case_id}/appeals", dependencies=[Depends(require_roles("reviewer"))])
def get_case_appeals(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_case_appeals(tenant, case_id)
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "appeal", "reviewer")
        result = [filter_record_fields(role or "", "appeal", item) for item in result]
    return {"case_id": case_id, "appeals": result, "data_mode": "synthetic"}


@app.post("/api/appeals/{appeal_id}/review", dependencies=[Depends(write_guard)])
def review_appeal(
    appeal_id: str, request: AppealResolutionRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    try:
        result = resolve_case_appeal(
            tenant, appeal_id,
            resolution=request.resolution,
            reviewer_role=request.reviewer_role,
            reviewer_note=request.reviewer_note,
            actor="demo-appeal-reviewer",
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if result is None:
        raise HTTPException(404, "Appeal not found in this tenant.")
    return {
        "appeal": result,
        "authority_boundary": (
            "This is a synthetic review record only. It does not alter source evidence, "
            "bank records, a transaction or a legal finding."
        ),
    }


class SyntheticSignalDetectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    event: dict[str, Any]
    history: dict[str, Any] = Field(default_factory=dict)


@app.post("/api/signal-events", dependencies=[Depends(write_guard)])
def ingest_synthetic_signal_event(
    request: SyntheticSignalDetectionRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic signal events are accepted.")
    payload = request.model_dump()
    try:
        detection = detect_synthetic_signals(payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        return record_signal_event(tenant, payload, detection)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/signal-events", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def get_signal_event_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    events = _filter_production_records(principal, "signal_event", list_signal_events(tenant), "analyst", "reviewer")
    return {"events": events, "data_mode": "synthetic"}


@app.get("/api/signal-events/{event_ref}", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def get_signal_event_detail(event_ref: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = get_signal_event(tenant, event_ref)
    if result is None:
        raise HTTPException(404, "Signal event not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "signal_event", "analyst", "reviewer")
        result = filter_record_fields(role or "", "signal_event", result)
    return result


@app.post("/api/signals/detect-synthetic")
def detect_signals_synthetic(request: SyntheticSignalDetectionRequest) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic signal detection is supported.")
    try:
        return detect_synthetic_signals(request.model_dump())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


class ShadowSignalScenarioRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    signal_ids: list[str] = Field(min_length=1, max_length=15)


@app.post("/api/signals/shadow-evaluate")
def shadow_evaluate_signals(request: ShadowSignalScenarioRequest) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic signal scenarios are accepted.")
    try:
        return match_illustrative_rules(request.signal_ids)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


class FalsePositiveBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    records: list[dict[str, Any]] = Field(min_length=1, max_length=100000)
    max_signal_rate: float = Field(ge=0, le=1)
    max_false_positive_rate: float = Field(ge=0, le=1)
    baseline_signal_rate: float = Field(ge=0, le=1)
    max_baseline_multiple: float = Field(default=2.0, ge=1, le=20)
    minimum_labelled_safe: int = Field(default=20, ge=1, le=100000)


@app.post("/api/safety/false-positive-evaluate")
def evaluate_false_positive_batch(request: FalsePositiveBatchRequest) -> dict[str, Any]:
    """Evaluate synthetic labelled batches for false-positive and volume anomalies."""
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic batches are accepted.")
    try:
        return evaluate_synthetic_signal_batch(request.model_dump())
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc



class VerificationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    run_id: int = Field(gt=0, strict=True)
    run_number: int = Field(gt=0, strict=True)
    workflow_name: str = Field(min_length=3, max_length=120, pattern=r"^[A-Za-z0-9 ._:/-]+$")
    event_name: Literal["push", "pull_request", "workflow_dispatch"]
    conclusion: Literal["success", "failure", "cancelled", "neutral", "timed_out", "action_required"]
    commit_sha: str = Field(pattern=r"^[a-f0-9]{40}$")
    branch_name: str = Field(min_length=1, max_length=160, pattern=r"^[A-Za-z0-9._/-]+$")
    environment_fingerprint: str = Field(min_length=5, max_length=120, pattern=r"^[A-Za-z0-9._:+/-]+$")
    test_summary: dict[str, int | bool] = Field(min_length=1, max_length=10)
    requirement_ids: list[str] = Field(default_factory=list, max_length=24)
    artifact_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    artifact_status: Literal["attached", "not_attached", "unavailable"] = "not_attached"
    actor: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9._:-]+$")

    @field_validator("requirement_ids")
    @classmethod
    def validate_requirement_ids(cls, value: list[str]) -> list[str]:
        if len(value) != len(set(value)):
            raise ValueError("Requirement IDs must be unique.")
        if any(not re.fullmatch(r"REQ-(?:00[1-9]|01[0-9]|02[0-4])", item) for item in value):
            raise ValueError("Only REQ-001 through REQ-024 identifiers are accepted.")
        return value

    @field_validator("test_summary")
    @classmethod
    def validate_test_summary(cls, value: dict[str, int | bool]) -> dict[str, int | bool]:
        if not value or any(not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", key) for key in value):
            raise ValueError("Test summary keys must be short lowercase identifiers.")
        if any(type(item) not in (int, bool) or (type(item) is int and item < 0) for item in value.values()):
            raise ValueError("Test summary values must be non-negative integers or booleans.")
        return value


@app.get("/api/verification/runs", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_run_list(limit: int = Query(default=50, ge=1, le=100), tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    records = _filter_production_records(principal, "verification_run", list_verification_runs(tenant, limit), "auditor", "system_admin")
    return {"records": records, "source_authentication": "not_verified", "data_mode": "synthetic"}

@app.get("/api/verification/runs/{evidence_id}", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_run_detail(evidence_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = get_verification_run(tenant, evidence_id)
    if result is None:
        raise HTTPException(404, "Verification evidence not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "verification_run", "auditor", "system_admin")
        result = filter_record_fields(role or "", "verification_run", result)
    return result

@app.get("/api/verification/runs/{evidence_id}/verify", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_run_verify(evidence_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = verify_verification_run(tenant, evidence_id)
    if result is None:
        raise HTTPException(404, "Verification evidence not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "verification_run_verification", "auditor", "system_admin")
        result = filter_record_fields(role or "", "verification_run_verification", result)
    return result

@app.post("/api/verification/runs", dependencies=[Depends(write_guard)])
def verification_run_create(request: VerificationRunRequest, tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic CI metadata can be recorded in this prototype.")
    try:
        return create_verification_run(tenant, request.model_dump(exclude={"synthetic", "actor"}), request.actor)
    except Exception as exc:
        # Duplicate provider/run IDs are rejected; no upsert or overwrite is allowed.
        from .store import DB_INTEGRITY_ERRORS
        if isinstance(exc, DB_INTEGRITY_ERRORS):
            raise HTTPException(409, "This workflow run is already recorded for this tenant.") from exc
        raise

class VerificationFindingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    source_evidence_id: str = Field(min_length=8,max_length=40,pattern=r"^L13-EV-[A-F0-9]{12}$")
    requirement_id: str = Field(pattern=r"^REQ-(?:00[1-9]|01[0-9]|02[0-4])$")
    test_name: str = Field(min_length=8,max_length=110,pattern=r"^test_[a-z0-9_]{3,100}$")
    severity: Literal["LOW","MEDIUM","HIGH","CRITICAL"]
    defect_ref: str | None = Field(default=None,min_length=5,max_length=80,pattern=r"^(DEF|BUG|ISSUE)-[A-Za-z0-9._:-]{1,64}$")
    note: str = Field(min_length=8,max_length=500)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


class VerificationFindingEventRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    status: Literal["FIX_IN_PROGRESS","RETEST_PASSED_PENDING_INDEPENDENT_REVIEW","REOPENED"]
    defect_ref: str | None = Field(default=None,min_length=5,max_length=80,pattern=r"^(DEF|BUG|ISSUE)-[A-Za-z0-9._:-]{1,64}$")
    change_ref: str | None = Field(default=None,min_length=5,max_length=90,pattern=r"^(CHANGE|COMMIT|PR)-[A-Za-z0-9._:-]{1,80}$")
    retest_evidence_id: str | None = Field(default=None,min_length=8,max_length=40,pattern=r"^L13-EV-[A-F0-9]{12}$")
    note: str = Field(min_length=8,max_length=500)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


@app.get("/api/verification/findings", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_finding_list(limit: int=Query(default=50,ge=1,le=100),tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    findings = _filter_production_records(principal, "verification_finding", list_verification_findings(tenant,limit), "auditor", "system_admin")
    return {"findings":findings,"source_verification":"operator_supplied_unverified"}


@app.get("/api/verification/findings/{finding_id}", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_finding_detail(finding_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=get_verification_finding(tenant,finding_id)
    if result is None: raise HTTPException(404,"Verification finding not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "verification_finding", "auditor", "system_admin")
        result = filter_record_fields(role or "", "verification_finding", result)
    return result


@app.get("/api/verification/findings/{finding_id}/verify", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def verification_finding_verify(finding_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=verify_verification_finding(tenant,finding_id)
    if result is None: raise HTTPException(404,"Verification finding not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "verification_finding_verification", "auditor", "system_admin")
        result = filter_record_fields(role or "", "verification_finding_verification", result)
    return result


@app.post("/api/verification/findings",dependencies=[Depends(write_guard)])
def verification_finding_create(request: VerificationFindingRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only explicitly synthetic verification findings can be recorded.")
    try:
        return create_verification_finding(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc


@app.post("/api/verification/findings/{finding_id}/events",dependencies=[Depends(write_guard)])
def verification_finding_event(finding_id: str,request: VerificationFindingEventRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only explicitly synthetic verification finding events can be recorded.")
    try:
        result=append_verification_finding_event(tenant,finding_id,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Verification finding not found in this tenant.")
    return result


class VerificationFindingReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    decision: Literal["ACCEPT","REJECT"]
    note: str = Field(min_length=8,max_length=500)
    reviewer_actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


@app.post("/api/verification/findings/{finding_id}/review",dependencies=[Depends(write_guard)])
def verification_finding_review(finding_id: str,request: VerificationFindingReviewRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only explicitly synthetic finding reviews can be recorded.")
    try:
        result=record_verification_finding_review(tenant,finding_id,request.decision,request.note,request.reviewer_actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Verification finding not found in this tenant.")
    return result


@app.get("/api/traceability")
def requirement_traceability() -> dict[str, Any]:
    """Map source requirements to exact repository test names and explicit gaps."""
    return get_traceability()


@app.get("/api/layers")
def layer_architecture() -> dict[str, Any]:
    """Return the governed 16-layer architecture and its explicit implementation limits."""
    return get_layer_architecture()


@app.get("/api/layers/{layer_id}")
def layer_detail(layer_id: str) -> dict[str, Any]:
    result = get_layer(layer_id.upper())
    if result is None:
        raise HTTPException(404, "Layer ID not found.")
    return result


@app.get("/api/requirements")
def requirements_registry() -> dict[str, Any]:
    return get_requirements()


@app.get("/api/requirements/{req_id}")
def requirement_detail(req_id: str) -> dict[str, Any]:
    result = get_requirement(req_id)
    if result is None:
        raise HTTPException(404, "Requirement ID not found.")
    return result


@app.get("/api/signals/registry")
def signals_registry() -> dict[str, Any]:
    return get_registry()


@app.get("/api/signals/{signal_id}")
def signal_detail(signal_id: str) -> dict[str, Any]:
    result = get_signal(signal_id)
    if result is None:
        raise HTTPException(404, "Signal ID not found in the source registry catalogue.")
    return result


@app.get("/api/cross-match", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def cross_match(
    entity_type: Literal[
        "person_reference", "card_reference", "account_reference", "phone_reference",
        "device_reference", "ip_network_reference", "transaction_reference",
        "recipient_reference", "session_reference"
    ],
    entity_ref: str = Query(min_length=7, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$"),
    tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal),
) -> dict[str, Any]:
    result = cross_match_entity(tenant, entity_type, entity_ref)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "cross_match", "analyst", "reviewer")
        result = filter_record_fields(role or "", "cross_match", result)
    return result


class GraphEdgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    source_entity_type: Literal[
        "person_reference", "card_reference", "account_reference", "phone_reference",
        "device_reference", "ip_network_reference", "transaction_reference",
        "recipient_reference", "session_reference"
    ]
    source_entity_ref: str = Field(min_length=7, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    relationship_type: Literal[
        "uses", "transfers_to", "shares_device_with", "associated_with",
        "observed_in_session", "authenticated_by"
    ]
    target_entity_type: Literal[
        "person_reference", "card_reference", "account_reference", "phone_reference",
        "device_reference", "ip_network_reference", "transaction_reference",
        "recipient_reference", "session_reference"
    ]
    target_entity_ref: str = Field(min_length=7, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    evidence_ref: str = Field(min_length=3, max_length=100, pattern=r"^[A-Za-z0-9._:-]+$")
    observed_at: str = Field(min_length=20, max_length=40)
    declared_confidence: int | None = Field(default=None, strict=True, ge=0, le=100)
    limitations: str = Field(min_length=5, max_length=500)

    @field_validator("observed_at")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be a valid ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value


@app.post("/api/cases/{case_id}/graph/edges", dependencies=[Depends(write_guard)])
def create_graph_edge(
    case_id: str, request: GraphEdgeRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400, "Only explicitly synthetic graph edges are accepted.")
    try:
        result = add_case_graph_edge(
            tenant, case_id, request.model_dump(exclude={"synthetic"}),
            actor="demo-graph-reviewer",
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    return result


@app.get("/api/cases/{case_id}/graph", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def get_case_graph(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_case_graph(tenant, case_id)
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "case_graph", "analyst", "reviewer")
        result = filter_record_fields(role or "", "case_graph", result)
    return result


def _validate_synthetic_metadata_text(value: str) -> str:
    # Free-text metadata must not become a side channel for customer records.
    if re.search(r"(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", value):
        raise ValueError("Personal email addresses are not accepted in synthetic metadata.")
    digits = re.sub(r"\D", "", value)
    if len(digits) >= 10:
        raise ValueError("Long numeric identifiers or phone/card/account numbers are not accepted.")
    if re.search(r"(?i)\b(?:card_number|pan|cvv|cvc|otp_value|pin_code|password_value|account_number|phone_number|passport_number|national_id)\b", value):
        raise ValueError("Sensitive identifier field names are not accepted; use synthetic references only.")
    return value


class ResearchValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    hypothesis_id: Literal["HYP-ATMOS-001", "HYP-SINBAD-001"]
    source_ref: str = Field(min_length=8, max_length=100, pattern=r"^SYN-SOURCE-[A-Za-z0-9._:-]+$")
    source_description: str = Field(min_length=10, max_length=1000)
    collection_method: str = Field(min_length=10, max_length=1000)
    sample_definition: str = Field(min_length=10, max_length=1000)
    period_start: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    period_end: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    alternative_explanations: list[str] = Field(min_length=1, max_length=20)
    lawful_basis_assessment: str = Field(min_length=10, max_length=1500)
    minimised_fields: list[str] = Field(min_length=1, max_length=30)
    repeatability_result: str = Field(min_length=10, max_length=1000)
    data_quality_result: str = Field(min_length=10, max_length=1000)
    false_positive_analysis: str = Field(min_length=10, max_length=1500)
    false_negative_analysis: str = Field(min_length=10, max_length=1500)
    privacy_security_review: str = Field(min_length=10, max_length=1500)
    reviewer_role: str = Field(min_length=3, max_length=100)
    decision: Literal[
        "MORE_EVIDENCE_REQUIRED", "LIMITED_PURPOSE_ONLY", "REJECTED",
        "OBSOLETE", "ACCEPTED_PENDING_RULE_RELEASE"
    ]
    version: str = Field(min_length=1, max_length=40)
    actor: str = Field(min_length=2, max_length=80, pattern=r"^[A-Za-z0-9._:@ -]+$")

    @field_validator(
        "source_description", "collection_method", "sample_definition",
        "alternative_explanations", "lawful_basis_assessment", "minimised_fields",
        "repeatability_result", "data_quality_result", "false_positive_analysis",
        "false_negative_analysis", "privacy_security_review",
    )
    @classmethod
    def reject_personal_data_in_metadata(cls, value: Any) -> Any:
        if isinstance(value, list):
            for item in value:
                _validate_synthetic_metadata_text(item)
            return value
        return _validate_synthetic_metadata_text(value)


@app.get("/api/research/validations", dependencies=[Depends(require_roles("reviewer", "auditor"))])
def research_validation_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    records = _filter_production_records(principal, "research_validation", list_validations(tenant), "reviewer", "auditor")
    return {
        "records": records,
        "risk_engine_enabled": False,
        "data_mode": "synthetic",
    }


@app.post("/api/research/validations", dependencies=[Depends(write_guard)])
def research_validation_create(
    request: ResearchValidationRequest, tenant: str = Depends(tenant_id)
) -> dict[str, Any]:
    # The current service has no RBAC, verified source authentication or approved
    # bank data contract. Do not allow this demo workflow to accept production writes.
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() != "demo":
        raise HTTPException(503, "Research validation writes are disabled until RBAC and source governance are implemented.")
    if request.synthetic is not True:
        raise HTTPException(400, "Only synthetic validation metadata is accepted.")
    try:
        result = create_validation(
            tenant, request.model_dump(exclude={"synthetic", "actor"}), request.actor
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return result


@app.get("/api/rules")
def rules() -> dict[str, Any]:
    manifest = get_rule_manifest()
    return {
        "rule_version": manifest["rule_version"],
        "manifest_sha256": manifest["manifest_sha256"],
        "approval_status": manifest["approval_status"],
        "activation_status": manifest["activation_status"],
        "calibration": "not_calibrated",
        "source_authentication": manifest["source_authentication"],
        "signed_release": manifest["signed_release"],
        "rollback_available": manifest["rollback_available"],
        "decision_authority": "human_and_bank_only",
        "indicators": [
            {"id": key, **value, "status": "synthetic_prototype"}
            for key, value in manifest["indicator_definitions"].items()
        ],
    }

@app.get("/api/cases/{case_id}/timeline", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def case_timeline(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    events = list_case_events(tenant, case_id)
    if events is None:
        raise HTTPException(404, "Case not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "audit_event", "reviewer", "analyst")
        events = [filter_record_fields(role or "", "audit_event", item) for item in events]
    return {"case_id": case_id, "events": events}

class EvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    evidence_ref: str = Field(min_length=5, max_length=100, pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    source_type: Literal["synthetic_transaction", "synthetic_device", "synthetic_session", "synthetic_recipient"]
    observed_at: str = Field(min_length=10, max_length=40)
    reliability: int = Field(ge=0, le=100)
    description: str = Field(min_length=5, max_length=500)
    limitations: str = Field(min_length=5, max_length=500)

    @field_validator("observed_at")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("observed_at must be a valid ISO-8601 timestamp") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value

@app.post("/api/cases/{case_id}/evidence", dependencies=[Depends(write_guard)])
def record_evidence(case_id: str, request: EvidenceRequest, tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    result = add_case_evidence(tenant, case_id, request.model_dump(), actor="demo-evidence-reviewer")
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    return result

@app.get("/api/cases/{case_id}/evidence", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def case_evidence(case_id: str, tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_case_evidence(tenant, case_id)
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "evidence", "reviewer", "analyst")
        result = [filter_record_fields(role or "", "evidence", item) for item in result]
    return {"case_id": case_id, "evidence": result}

@app.get("/api/cases", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def cases(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result = list_cases(tenant)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "case", "reviewer", "analyst")
        result = [filter_record_fields(role or "", "case", item) for item in result]
    return {"cases": result, "data_mode": "synthetic"}

@app.post("/api/cases/{case_id}/review", dependencies=[Depends(write_guard)])
def human_review(case_id: str, request: HumanReviewRequest, tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    try:
        result = review_case(tenant, case_id, decision=request.decision,
                             reason=request.reason, actor=request.actor)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    if result is None:
        raise HTTPException(404, "Case not found in this tenant.")
    return {"case": result, "decision_recorded_by": request.actor,
            "note": "Human review recorded; this is not a legal finding and no bank action was executed."}

@app.get("/api/audit/verify", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def audit_verify(tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    return verify_audit(tenant)

app.mount("/static", StaticFiles(directory=static_dir), name="static")


# L10 — Privacy & Data Lifecycle. These are synthetic governance records only.
class RetentionPolicyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    category: Literal["synthetic_case_metadata","synthetic_evidence_metadata","synthetic_signal_event_metadata","synthetic_appeal_metadata","synthetic_research_metadata"]
    purpose: str = Field(min_length=10,max_length=500)
    lawful_basis_status: Literal["NOT_ASSESSED","LEGAL_REVIEW_REQUIRED","ASSESSED_FOR_DEMO_ONLY"]
    retention_days: int = Field(ge=1,le=36500)
    trigger_event: Literal["record_created","case_closed","purpose_ended","incident_closed"]
    policy_version: str = Field(min_length=1,max_length=40)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("purpose")
    @classmethod
    def retention_purpose_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)

class PrivacyDispositionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    category: Literal["synthetic_case_metadata","synthetic_evidence_metadata","synthetic_signal_event_metadata","synthetic_appeal_metadata","synthetic_research_metadata"]
    subject_ref: str = Field(min_length=7,max_length=100,pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    action: Literal["REVIEW_RETENTION","ARCHIVE_REQUEST","DELETE_REQUEST"]
    reason: str = Field(min_length=10,max_length=1000)
    policy_ref: str | None = Field(default=None,min_length=8,max_length=80,pattern=r"^POL-[A-F0-9]+$")
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("reason")
    @classmethod
    def disposition_reason_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)

class PrivacyDispositionReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["APPROVED_FOR_MANUAL_EXECUTION_REVIEW","REJECTED","MORE_INFORMATION_REQUIRED"]
    reviewer_role: str = Field(min_length=3,max_length=100)
    review_note: str = Field(min_length=10,max_length=1000)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("review_note")
    @classmethod
    def privacy_review_note_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)

@app.get("/api/privacy/retention-policies", dependencies=[Depends(require_roles("privacy_officer", "auditor"))])
def privacy_retention_policy_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    policies = list_retention_policies(tenant)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "privacy_policy", "privacy_officer", "auditor")
        policies = [filter_record_fields(role or "", "privacy_policy", item) for item in policies]
    return {"policies":policies,"enforcement_enabled":False,"data_mode":"synthetic"}

@app.post("/api/privacy/retention-policies",dependencies=[Depends(write_guard)])
def privacy_retention_policy_create(request: RetentionPolicyRequest,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic privacy policies are accepted.")
    try: return upsert_retention_policy(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc

@app.get("/api/privacy/disposition-requests", dependencies=[Depends(require_roles("privacy_officer", "auditor"))])
def privacy_disposition_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    requests = list_disposition_requests(tenant)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "privacy_request", "privacy_officer", "auditor")
        requests = [filter_record_fields(role or "", "privacy_request", item) for item in requests]
    return {"requests":requests,"physical_deletion_enabled":False,"archive_execution_enabled":False}

@app.post("/api/privacy/disposition-requests",dependencies=[Depends(write_guard)])
def privacy_disposition_create(request: PrivacyDispositionRequest,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic disposition requests are accepted.")
    try: return create_disposition_request(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc

@app.post("/api/privacy/disposition-requests/{request_id}/review",dependencies=[Depends(write_guard)])
def privacy_disposition_review(request_id: str,request: PrivacyDispositionReview,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    try:
        result=review_disposition_request(tenant,request_id,decision=request.decision,
          reviewer_role=request.reviewer_role,review_note=request.review_note,actor=request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Privacy disposition request not found in this tenant.")
    return result

# L11 — Security Incident Response. Workflow records recommendations; it never
# isolates infrastructure, revokes credentials, notifies authorities or acts on bank systems.
class SecurityIncidentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    incident_type: Literal["SUSPECTED_UNAUTHORISED_ACCESS","DATA_EXPOSURE_SUSPECTED","CREDENTIAL_COMPROMISE_SUSPECTED","INTEGRITY_ANOMALY","SERVICE_AVAILABILITY","OTHER"]
    severity: Literal["LOW","MEDIUM","HIGH","CRITICAL"]
    summary: str = Field(min_length=10,max_length=1200)
    affected_service: str = Field(min_length=2,max_length=120)
    detected_at: str = Field(min_length=20,max_length=40)
    reported_by: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("summary")
    @classmethod
    def incident_summary_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)
    @field_validator("detected_at")
    @classmethod
    def incident_time_is_timezone_aware(cls,value: str) -> str:
        try: parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
        except ValueError as exc: raise ValueError("detected_at must be ISO-8601") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None: raise ValueError("detected_at must include timezone")
        return value

class SecurityIncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["TRIAGED","CONTAINMENT_RECOMMENDED","MONITORING","CLOSED"]
    owner_role: str = Field(min_length=3,max_length=100)
    update_note: str = Field(min_length=10,max_length=1200)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("update_note")
    @classmethod
    def incident_update_note_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)

@app.get("/api/security/incidents", dependencies=[Depends(require_roles("security_officer", "auditor"))])
def security_incident_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    incidents = list_security_incidents(tenant)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "security_incident", "security_officer", "auditor")
        incidents = [filter_record_fields(role or "", "security_incident", item) for item in incidents]
    return {"incidents":incidents,"automatic_containment":False,
            "credential_revocation":False,"bank_action":False,"data_mode":"synthetic"}

@app.post("/api/security/incidents",dependencies=[Depends(write_guard)])
def security_incident_create(request: SecurityIncidentRequest,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic incident records are accepted.")
    return create_security_incident(tenant,request.model_dump(exclude={"synthetic"}),actor="demo-incident-reporter")

@app.get("/api/security/incidents/{incident_id}", dependencies=[Depends(require_roles("security_officer", "auditor"))])
def security_incident_detail(incident_id: str,tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    result=get_security_incident(tenant,incident_id)
    if result is None: raise HTTPException(404,"Security incident not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "security_incident", "security_officer", "auditor")
        result = filter_record_fields(role or "", "security_incident", result)
    return result

@app.post("/api/security/incidents/{incident_id}/updates",dependencies=[Depends(write_guard)])
def security_incident_update(incident_id: str,request: SecurityIncidentUpdate,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    try:
        result=update_security_incident(tenant,incident_id,status=request.status,
          owner_role=request.owner_role,update_note=request.update_note,actor=request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Security incident not found in this tenant.")
    return result


# L12 — Knowledge Governance & AI Reliability.
class KnowledgeEntryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    topic_key: str = Field(min_length=3,max_length=80,pattern=r"^[a-z0-9._-]+$")
    question: str = Field(min_length=10,max_length=500)
    answer: str = Field(min_length=10,max_length=2000)
    source_ref: str = Field(min_length=8,max_length=100,pattern=r"^SYN-SOURCE-[A-Za-z0-9._:-]+$")
    source_title: str = Field(min_length=3,max_length=300)
    source_locator: str = Field(min_length=3,max_length=300)
    evidence_summary: str = Field(min_length=10,max_length=1200)
    uncertainty: str = Field(min_length=5,max_length=800)
    conflicts: list[str] = Field(default_factory=list,max_length=10)
    version: str = Field(min_length=1,max_length=40)
    supersedes_entry_id: str | None = Field(default=None,min_length=8,max_length=80,pattern=r"^KNW-[A-F0-9]+$")
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("question","answer","source_title","source_locator","evidence_summary","uncertainty","conflicts")
    @classmethod
    def knowledge_text_is_minimised(cls,value: Any) -> Any:
        if isinstance(value,list):
            for item in value: _validate_synthetic_metadata_text(item)
            return value
        return _validate_synthetic_metadata_text(value)

class KnowledgeReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["APPROVE_FOR_DEMO","REJECT","MORE_EVIDENCE_REQUIRED"]
    reviewer_role: str = Field(min_length=3,max_length=100)
    review_note: str = Field(min_length=10,max_length=1000)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:@ -]+$")
    @field_validator("review_note")
    @classmethod
    def knowledge_review_note_is_minimised(cls,value: str) -> str:
        return _validate_synthetic_metadata_text(value)

@app.get("/api/knowledge/entries", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def knowledge_entry_list(tenant: str = Depends(tenant_id), principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    entries = _filter_production_records(principal, "knowledge_entry", list_knowledge_entries(tenant), "analyst", "reviewer")
    return {"entries":entries,"source_authentication":"not_verified",
            "authoritative":False,"data_mode":"synthetic"}

@app.post("/api/knowledge/entries",dependencies=[Depends(write_guard)])
def knowledge_entry_create(request: KnowledgeEntryRequest,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic knowledge metadata is accepted.")
    try: return create_knowledge_entry(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc

@app.post("/api/knowledge/entries/{entry_id}/review",dependencies=[Depends(write_guard)])
def knowledge_entry_review(entry_id: str,request: KnowledgeReviewRequest,tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    try:
        result=review_knowledge_entry(tenant,entry_id,decision=request.decision,
          reviewer_role=request.reviewer_role,review_note=request.review_note,actor=request.actor)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Knowledge entry not found in this tenant.")
    return result

@app.get("/api/knowledge/answer/{topic_key}", dependencies=[Depends(require_roles("analyst", "reviewer"))])
def knowledge_answer(topic_key: str,tenant: str = Depends(tenant_id),principal: Principal = Depends(current_principal)) -> dict[str, Any]:
    if not re.fullmatch(r"[a-z0-9._-]{3,80}",topic_key):
        raise HTTPException(422,"topic_key format is invalid.")
    result = answer_from_knowledge(tenant,topic_key)
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "knowledge_answer", "analyst", "reviewer")
        result = filter_record_fields(role or "", "knowledge_answer", result)
    return result


# L14 — bank integration readiness checklist; never opens a live connection.
class BankReadinessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    partner_ref: str = Field(min_length=3,max_length=64,pattern=r"^[A-Za-z0-9._:-]+$")
    integration_scope: str = Field(min_length=3,max_length=100,pattern=r"^[A-Za-z0-9._:/ -]+$")
    gates: dict[str,str] = Field(min_length=6,max_length=6)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")

    @field_validator("gates")
    @classmethod
    def validate_gates(cls,value: dict[str,str]) -> dict[str,str]:
        required={"agreement","data_contract","security_review","sandbox","test_evidence","operational_owner"}
        if set(value)!=required:
            raise ValueError("Exactly the six L14 readiness gates are required.")
        allowed={"missing","documented_unverified","reviewed_pending_authorisation"}
        if any(v not in allowed for v in value.values()):
            raise ValueError("Unsupported L14 readiness gate state.")
        return value

class BankDataContractRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    partner_ref: str = Field(min_length=3,max_length=64,pattern=r"^[A-Za-z0-9._:-]+$")
    contract_ref: str = Field(min_length=3,max_length=64,pattern=r"^[A-Za-z0-9._:-]+$")
    version: str = Field(min_length=1,max_length=32,pattern=r"^[A-Za-z0-9._+-]+$")
    purpose: Literal["fraud_signal_exchange","case_routing","citizen_alert","security_incident","other"]
    purpose_detail: str = Field(min_length=8,max_length=200)
    authorised_role: Literal["bank_fraud_analyst","bank_security_officer","bank_privacy_officer","finzanjir_case_reviewer","not_assigned"]
    allowed_fields: list[str] = Field(min_length=1,max_length=12)
    retention_days: int = Field(gt=0,le=36500,strict=True)
    retention_trigger: Literal["record_created","case_closed","purpose_ended","incident_closed"]
    transmission_channel: Literal["not_selected","mTLS_API","SFTP"]
    lawful_basis_status: Literal["not_assessed","legal_review_required","demo_only"]
    data_residency_status: Literal["not_assessed","legal_review_required","region_to_be_agreed"]
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")

    @field_validator("allowed_fields")
    @classmethod
    def validate_minimised_allowlist(cls,value: list[str]) -> list[str]:
        if len(value)!=len(set(value)):
            raise ValueError("allowed_fields must be unique.")
        if any(field not in ALLOWED_CONTRACT_FIELDS for field in value):
            raise ValueError("Only minimised allowlisted fields are accepted; CVV, OTP, PIN, passwords and full PAN are prohibited.")
        return value

    @field_validator("purpose_detail")
    @classmethod
    def validate_purpose_detail(cls,value: str) -> str:
        if "@" in value or re.search(r"\d{7,}",value) or re.search(r"(?i)cvv|otp|pin|password|secret|token",value):
            raise ValueError("purpose_detail must not contain personal contact details or credential/sensitive-data terms.")
        return value


@app.get("/api/integration/data-contracts", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_data_contract_list(limit: int=Query(default=50,ge=1,le=100),tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    contracts = _filter_production_records(principal, "bank_data_contract", list_bank_data_contracts(tenant,limit), "bank_operator", "system_admin", "auditor")
    return {"contracts":contracts,"external_connection_enabled":False,"source_verification":"operator_supplied_unverified"}


@app.get("/api/integration/data-contracts/{contract_id}", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_data_contract_detail(contract_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=get_bank_data_contract(tenant,contract_id)
    if result is None: raise HTTPException(404,"Bank data contract not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "bank_data_contract", "bank_operator", "system_admin", "auditor")
        result = filter_record_fields(role or "", "bank_data_contract", result)
    return result


@app.get("/api/integration/data-contracts/{contract_id}/verify", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_data_contract_verify(contract_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=verify_bank_data_contract(tenant,contract_id)
    if result is None: raise HTTPException(404,"Bank data contract not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "bank_data_contract_verification", "bank_operator", "system_admin", "auditor")
        result = filter_record_fields(role or "", "bank_data_contract_verification", result)
    return result


@app.post("/api/integration/data-contracts",dependencies=[Depends(write_guard)])
def bank_data_contract_create(request: BankDataContractRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic bank data-contract metadata can be recorded.")
    try:
        return create_bank_data_contract(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
    except Exception as exc:
        from .store import DB_INTEGRITY_ERRORS
        if isinstance(exc,DB_INTEGRITY_ERRORS):
            raise HTTPException(409,"This partner/contract/version already exists for this tenant.") from exc
        raise


@app.get("/api/integration/readiness/profile")
def bank_integration_readiness_profile() -> dict[str,Any]:
    return readiness_profile()

@app.get("/api/integration/readiness", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_integration_readiness_list(limit: int=Query(default=50,ge=1,le=100),tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    records = _filter_production_records(principal, "bank_readiness", list_bank_readiness(tenant,limit), "bank_operator", "system_admin", "auditor")
    return {"records":records,"external_connection_enabled":False,"data_mode":"synthetic"}

@app.get("/api/integration/readiness/{readiness_id}", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_integration_readiness_detail(readiness_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=get_bank_readiness(tenant,readiness_id)
    if result is None: raise HTTPException(404,"Bank readiness record not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "bank_readiness", "bank_operator", "system_admin", "auditor")
        result = filter_record_fields(role or "", "bank_readiness", result)
    return result

@app.get("/api/integration/readiness/{readiness_id}/verify", dependencies=[Depends(require_roles("bank_operator", "system_admin", "auditor"))])
def bank_integration_readiness_verify(readiness_id: str,tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    result=verify_bank_readiness(tenant,readiness_id)
    if result is None: raise HTTPException(404,"Bank readiness record not found in this tenant.")
    if os.getenv("FINZANJIR_AUTH_MODE", "demo").lower() == "production":
        role = _serialization_role(principal, "bank_readiness_verification", "bank_operator", "system_admin", "auditor")
        result = filter_record_fields(role or "", "bank_readiness_verification", result)
    return result

@app.post("/api/integration/readiness",dependencies=[Depends(write_guard)])
def bank_integration_readiness_create(request: BankReadinessRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic integration-readiness metadata is accepted.")
    try:
        return create_bank_readiness(tenant,request.model_dump(exclude={"synthetic","actor"}),request.actor)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc


# L15 — bounded performance/capacity measurements; no production SLO claims.
@app.get("/api/performance/profile")
def performance_readiness() -> dict[str, Any]:
    return performance_profile()

@app.get("/api/performance/concurrency-benchmark")
def performance_concurrency_benchmark(workers: int=Query(default=4,ge=1,le=8),iterations: int=Query(default=100,ge=1,le=500)) -> dict[str,Any]:
    try: return run_synthetic_concurrency_benchmark(workers,iterations)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc

class PerformanceStorageBenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    iterations: int = Field(default=25,ge=1,le=100,strict=True)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


@app.post("/api/performance/storage-benchmark",dependencies=[Depends(write_guard)])
def performance_storage_benchmark(request: PerformanceStorageBenchmarkRequest) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic storage benchmark rows are permitted.")
    try:
        result=run_storage_roundtrip_benchmark(request.iterations)
        result["actor"]=request.actor
        result["measurement_persisted"]=False
        return result
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc


@app.get("/api/performance/benchmark")
def performance_benchmark(iterations: int = Query(default=50,ge=1,le=500)) -> dict[str, Any]:
    try: return run_synthetic_benchmark(iterations)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc

# L16 — synthetic confusion-matrix and cohort measurement only.
class SyntheticImpactSample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sample_ref: str = Field(min_length=7,max_length=100,pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    cohort: str = Field(min_length=2,max_length=40,pattern=r"^[a-z0-9._-]+$")
    synthetic_truth: StrictBool
    predicted_alert: StrictBool
    appeal_submitted: StrictBool = False
    appeal_upheld: StrictBool = False
    correction_latency_hours: float | None = Field(default=None,ge=0,le=8760)
    repeat_error: StrictBool = False
    privacy_incident: StrictBool = False
    bank_outcome: Literal["unknown","not_applicable","synthetic_recovered","synthetic_not_recovered"] = "unknown"

    @field_validator("appeal_upheld")
    @classmethod
    def upheld_requires_submission(cls,value: bool,info):
        if value and not info.data.get("appeal_submitted",False):
            raise ValueError("An upheld appeal must also be marked as submitted.")
        return value

class SyntheticImpactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    samples: list[SyntheticImpactSample] = Field(min_length=1,max_length=500)

    @field_validator("samples")
    @classmethod
    def validate_unique_sample_refs(cls,value: list[SyntheticImpactSample]) -> list[SyntheticImpactSample]:
        refs=[item.sample_ref for item in value]
        if len(refs)!=len(set(refs)):
            raise ValueError("Synthetic sample_ref values must be unique.")
        return value

@app.get("/api/impact/metric-definitions")
def impact_metric_definitions() -> dict[str, Any]:
    return metric_definitions()

@app.post("/api/impact/evaluate-synthetic",dependencies=[Depends(write_guard)])
def impact_evaluate_synthetic(request: SyntheticImpactRequest) -> dict[str, Any]:
    if request.synthetic is not True:
        raise HTTPException(400,"Only synthetic impact fixtures are accepted.")
    rows=[x.model_dump() for x in request.samples]
    return evaluate_synthetic_impact(rows)


# L04/L06/L09 — declarative role and field-disclosure contract.
class DisclosureEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    role: Literal["citizen","analyst","reviewer","privacy_officer","security_officer","auditor","bank_operator","system_admin"]
    resource: Literal["case","evidence","appeal"]
    requested_fields: list[str] = Field(min_length=1,max_length=30)
    purpose: Literal["fraud_case_review","citizen_appeal","audit_review","privacy_review"]
    recipient_ref: str = Field(min_length=8,max_length=80,pattern=r"^SYN-[A-Za-z0-9._:-]+$")
    lawful_basis_status: Literal["missing","documented_unverified","approved"]
    consent_status: Literal["missing","granted","not_required"]


class AccessEvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str = Field(min_length=2,max_length=40)
    action: str = Field(min_length=3,max_length=80)
    resource: str = Field(min_length=2,max_length=40)

@app.get("/api/access/policy")
def access_policy() -> dict[str, Any]:
    return get_access_policy()

@app.post("/api/access/evaluate")
def access_evaluate(request: AccessEvaluationRequest) -> dict[str, Any]:
    return evaluate_access(request.role,request.action,request.resource)

@app.get("/api/access/fields/{role}/{resource}")
def access_field_policy(role: str,resource: str) -> dict[str, Any]:
    return visible_fields(role,resource)


# Cross-layer release assessment. Read-only: it never authorises deployment or bank actions.
class AutomationIntentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    idempotency_key: str = Field(min_length=16,max_length=64,pattern=r"^[A-Za-z0-9._:-]+$")
    action_type: Literal["case_escalation_request","citizen_notification_preview","security_incident_escalation_request"]
    target_ref: str = Field(min_length=8,max_length=80,pattern=r"^(SYN|CASE)-[A-Za-z0-9._:-]+$")
    purpose: Literal["fraud_case_review","citizen_appeal","security_escalation"]
    reason: str = Field(min_length=8,max_length=500)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


class AutomationIntentReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    decision: Literal["APPROVE","REJECT"]
    note: str = Field(min_length=8,max_length=500)
    reviewer: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")

class AutomationIntentCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    synthetic: StrictBool
    note: str = Field(min_length=8,max_length=500)
    actor: str = Field(min_length=2,max_length=80,pattern=r"^[A-Za-z0-9._:-]+$")


@app.post("/api/disclosure/evaluate", dependencies=[Depends(require_roles("privacy_officer"))])
def disclosure_evaluate(request: DisclosureEvaluationRequest) -> dict[str, Any]:
    payload=request.model_dump()
    return evaluate_disclosure(
        role=payload["role"],resource=payload["resource"],
        requested_fields=payload["requested_fields"],purpose=payload["purpose"],
        recipient_ref=payload["recipient_ref"],
        lawful_basis_status=payload["lawful_basis_status"],
        consent_status=payload["consent_status"],synthetic=payload["synthetic"],
    )


@app.get("/api/automation/intents", dependencies=[Depends(require_roles("reviewer", "security_officer"))])
def automation_intent_list(limit: int=Query(default=50,ge=1,le=100),tenant: str=Depends(tenant_id),principal: Principal=Depends(current_principal)) -> dict[str,Any]:
    intents = _filter_production_records(principal, "automation_intent", list_action_intents(tenant,limit), "reviewer", "security_officer")
    return {"intents":intents,"execution":"disabled"}


@app.post("/api/automation/intents",dependencies=[Depends(write_guard)])
def automation_intent_create(request: AutomationIntentRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic automation intents can be recorded.")
    try:
        return create_action_intent(tenant,request.model_dump(exclude={"actor"}),request.actor)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc


@app.post("/api/automation/intents/{intent_id}/review",dependencies=[Depends(write_guard)])
def automation_intent_review(intent_id: str,request: AutomationIntentReviewRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic automation reviews can be recorded.")
    try:
        result=review_action_intent(tenant,intent_id,request.decision,request.note,request.reviewer)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Automation intent not found in this tenant.")
    return result

@app.post("/api/automation/intents/{intent_id}/cancel",dependencies=[Depends(write_guard)])
def automation_intent_cancel(intent_id: str,request: AutomationIntentCancelRequest,tenant: str=Depends(tenant_id)) -> dict[str,Any]:
    if request.synthetic is not True: raise HTTPException(400,"Only synthetic automation cancellations can be recorded.")
    try:
        result=cancel_action_intent(tenant,intent_id,request.actor,request.note)
    except ValueError as exc: raise HTTPException(409,str(exc)) from exc
    if result is None: raise HTTPException(404,"Automation intent not found in this tenant.")
    return result


@app.get("/api/release/gate", dependencies=[Depends(require_roles("auditor", "system_admin"))])
def release_gate(target: Literal["pilot", "production"] = "pilot", tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    return evaluate_release_gate(
        target,
        architecture=get_layer_architecture(),
        access_policy=get_access_policy(),
        bank_profile={**readiness_profile(), **bank_data_contract_profile(tenant)},
        performance=performance_profile(),
        impact=metric_definitions(),
        traceability=get_traceability(),
        verification_runs=list_verification_runs(tenant),
        storage_backend=storage_backend(),
    )
