"""Cross-layer pilot/production release gate assessment.

This is a read-only, conservative assessment of current evidence. It does not
deploy, merge, enable bank connectivity, or substitute for external approvals.
"""
from __future__ import annotations

from typing import Any

def evaluate_release_gate(
    target: str,
    *,
    architecture: dict[str, Any],
    access_policy: dict[str, Any],
    bank_profile: dict[str, Any],
    performance: dict[str, Any],
    impact: dict[str, Any],
    traceability: dict[str, Any],
    verification_runs: list[dict[str, Any]],
    storage_backend: str,
) -> dict[str, Any]:
    if target not in {"pilot", "production"}:
        raise ValueError("target must be pilot or production")

    gates: list[dict[str, Any]] = []

    def add(gate_id: str, name: str, layers: list[str], status: str,
            reason: str, evidence_needed: list[str]) -> None:
        gates.append({
            "gate_id": gate_id, "name": name, "layers": layers,
            "status": status, "reason": reason,
            "evidence_needed": evidence_needed,
        })

    add("G-01", "Source provenance and data quality", ["L01", "L02"],
        "BLOCKED", "External source authenticity, approved source schemas and freshness contracts are not verified.",
        ["Authorised source identity", "Approved schema and freshness contract", "Reproducible source-to-result replay"])
    add("G-02", "Risk, rule and model governance", ["L03", "L05", "L12"],
        "BLOCKED", "Risk weights are uncalibrated; rule activation/rollback and authoritative knowledge-source authentication are not approved.",
        ["Approved rule/model versions and owners", "Independent FP/FN calibration", "Signed release and rollback evidence", "Authenticated knowledge sources"])
    add("G-03", "Verified identity, RBAC and disclosure", ["L04", "L06", "L09"],
        "BLOCKED" if access_policy.get("identity_verification") != "implemented"
        or access_policy.get("rbac_enforcement") != "enforced" else "PENDING_REVIEW",
        "Verified principal identity, production RBAC and serializer/export-level field enforcement are not implemented.",
        ["Bank-approved identity provider and MFA", "Server-enforced RBAC/ABAC and tenant isolation", "Field-level response/export tests"])
    add("G-04", "Privacy lifecycle and lawful processing", ["L06", "L10"],
        "BLOCKED", "Lawful basis and retention schedule are not approved; physical archive/deletion and backup expiry are disabled.",
        ["Legal basis and purpose approval", "Data inventory and retention schedule", "Verified archive/deletion and backup expiry tests"])
    add("G-05", "Security incident response and recovery", ["L11", "L15"],
        "BLOCKED", "Operational alerting, containment execution, credential revocation and recovery drills are not verified.",
        ["Approved incident playbooks and on-call owner", "Containment/revocation controls", "Tested backup restore and recovery exercise"])
    verified_records = [
        row for row in verification_runs
        if row.get("source_verification") == "github_attestation_verified"
        and row.get("artifact_digest")
        and row.get("conclusion") == "success"
    ]
    add("G-06", "Independent test and evidence verification", ["L13"],
        "BLOCKED" if not verified_records or traceability.get("requirements_without_direct_test")
        else "PENDING_REVIEW",
        "CI run records are operator-supplied or unsigned; GitHub source/artifact authentication and independent reviewer rerun are not established.",
        ["Authenticated GitHub run and artifact provenance", "Versioned test data and JUnit reports", "Independent reviewer rerun", "Defect/change/retest linkage"])
    add("G-07", "Bank integration and legal authorisation", ["L06", "L14"],
        "BLOCKED" if not bank_profile.get("external_connection_enabled") else "PENDING_REVIEW",
        "Live bank integration is disabled; synthetic data-contract metadata may exist but no bank signature, lawful basis, data residency, approved field-level contract, security review, sandbox or bank-side acceptance is authenticated.",
        ["Written bank agreement and legal approval", "Field-level data contract", "Security-approved sandbox", "Bank acceptance and operational owner"])
    add("G-08", "Performance, capacity and resilience", ["L07", "L11", "L13", "L15"],
        "BLOCKED" if performance.get("capacity_status") != "certified"
        or performance.get("slo_status") != "approved" else "PENDING_REVIEW",
        "Current benchmark measures only bounded in-process rule evaluation; HTTP/database load, resources, saturation and recovery are unmeasured.",
        ["Approved workload model and SLO", "HTTP/database concurrency and saturation tests", "CPU/RAM/queue metrics", "Timeout, retry and recovery tests"])
    add("G-09", "Impact and harm evaluation", ["L03", "L04", "L09", "L13", "L16"],
        "BLOCKED" if impact.get("pilot_baseline") != "approved"
        else "PENDING_REVIEW",
        "Current confusion-matrix and harm metrics use synthetic fixtures; authorised labels, pilot baseline and independent cohort/harm review are absent.",
        ["Lawfully obtained outcome labels", "Approved metric dictionary and baseline", "Adequate cohort sample review", "Independent harm and fairness assessment"])
    add("G-10", "Release governance and merge protection", ["L05", "L13"],
        "BLOCKED", "Repository branch protection and mandatory reviewer approval are not configured; this API does not enforce GitHub merge/deployment policy.",
        ["Required status checks and branch protection", "Independent reviewer approval", "Signed release checklist and rollback owner"])

    if target == "production":
        add("G-11", "Production platform durability", ["L10", "L11", "L15"],
            "BLOCKED",
            "PostgreSQL configuration alone does not prove managed durability, database-enforced tenant isolation, tested backup/restore or operational monitoring.",
            ["Managed PostgreSQL and enforced tenant isolation", "Verified backup/restore with approved RPO/RTO", "Monitoring, alerting and operational acceptance"])

    blockers = [gate for gate in gates if gate["status"] == "BLOCKED"]
    return {
        "product": "FINZANJIR",
        "target": target,
        "assessment_type": "read_only_evidence_gate",
        "decision": "BLOCKED" if blockers else "PENDING_INDEPENDENT_APPROVAL",
        "release_allowed": False,
        "bank_integration_enabled": False,
        "customer_data_processing_allowed": False,
        "bank_actions_allowed": False,
        "gate_count": len(gates),
        "blocked_gate_count": len(blockers),
        "gates": gates,
        "blockers": [gate["gate_id"] for gate in blockers],
        "source_status": architecture.get("source_approval", "unknown"),
        "traceability_requirement_count": traceability.get("requirement_count", 0),
        "bank_data_contracts_seen": bank_profile.get("data_contracts_recorded", 0),
        "authenticated_bank_data_contracts": bank_profile.get("data_contracts_source_authenticated", 0),
        "lawful_basis_approved_data_contracts": bank_profile.get("data_contracts_lawful_basis_approved", 0),
        "data_residency_approved_contracts": bank_profile.get("data_contracts_residency_approved", 0),
        "ci_records_seen": len(verification_runs),
        "authenticated_ci_records": len(verified_records),
        "storage_backend": storage_backend,
        "limitations": [
            "This endpoint reports current repository capability and supplied evidence; it does not itself enforce merge, deployment or bank operations.",
            "A successful CI run is not bank approval, legal approval, security certification or independent evaluation.",
            "Signal is not proof; risk score is not guilt; Case is not a final decision; AI is not the decision-maker.",
            "Only the bank or legally authorised party may decide bank-side transaction actions.",
        ],
    }
