from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from .risk import evaluate
from .store import init_db, create_case, list_cases, review_case, verify_audit

app = FastAPI(
    title="FINZANJIR Bank Pilot Platform",
    version="0.1.0",
    description="Synthetic-data-only financial fraud intelligence and case governance prototype.",
)

@app.on_event("startup")
def startup() -> None:
    init_db()

def tenant_id(x_tenant_id: str = Header(default="demo-bank", alias="X-Tenant-ID")) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", x_tenant_id):
        raise HTTPException(400, "X-Tenant-ID must be an opaque identifier.")
    return x_tenant_id

def write_guard(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    expected = os.getenv("FINZANJIR_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(401, "Valid X-API-Key is required.")

class DemoRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    transaction_ref: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9._:-]+$")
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
    return {"status": "ok", "service": "FINZANJIR", "data_mode": "synthetic"}

@app.get("/api/readiness")
def readiness() -> dict[str, Any]:
    layers = [
        ("L01", "Evidence & Data Provenance", "partial"),
        ("L02", "Data Quality & Reliability", "planned"),
        ("L03", "Risk & Uncertainty", "synthetic_prototype"),
        ("L04", "Human Oversight & Correction", "partial"),
        ("L05", "Rule & Model Governance", "partial"),
        ("L06", "Data Disclosure & Sharing Control", "boundary_enforced_no_external_sharing"),
        ("L07", "Automation Safety & Control", "boundary_enforced_no_bank_actions"),
        ("L08", "Transaction Chain & Case Correlation", "partial"),
        ("L09", "Citizen Transparency & Appeal", "planned"),
        ("L10", "Privacy & Data Lifecycle", "planned"),
        ("L11", "Security Incident Response", "planned"),
        ("L12", "Knowledge Governance & AI Reliability", "planned"),
        ("L13", "Testing & Independent Evaluation", "ci_tests_only_independent_evaluation_pending"),
        ("L14", "Bank Integration Readiness", "disabled_pending_bank_authorisation"),
        ("L15", "Performance & Capacity Management", "planned"),
        ("L16", "Impact & Harm Reduction", "planned"),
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
        "production_gate": "bank agreement, legal review, security audit, independent evaluation and operational acceptance required",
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
        result = evaluate(request.features, threshold=request.threshold)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    payload = {
        "score": result.score, "band": result.band, "score_meaning": result.score_meaning,
        "indicators": result.indicators, "evidence_count": result.evidence_count,
        "independent_families": result.independent_families,
        "case_recommended": result.case_recommended, "rule_version": result.rule_version,
        "data_mode": result.data_mode,
    }
    case = None
    if result.case_recommended:
        case = create_case(tenant, request.transaction_ref, payload)
    return {
        "transaction_ref": request.transaction_ref, "risk": payload, "case": case,
        "authority_boundary": "No blocking, freezing, reversal or legal decision is performed by FINZANJIR.",
    }

@app.get("/api/cases")
def cases(tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    return {"cases": list_cases(tenant), "data_mode": "synthetic"}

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

@app.get("/api/audit/verify")
def audit_verify(tenant: str = Depends(tenant_id)) -> dict[str, Any]:
    return verify_audit(tenant)

app.mount("/static", StaticFiles(directory=static_dir), name="static")
