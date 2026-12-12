"""Persisted validation workflow for concept research hypotheses.

Research observations are not active indicators. An accepted validation record
still requires a separate, versioned rule-release approval before scoring.
"""
from __future__ import annotations

import json
from datetime import date, datetime, timezone
from typing import Any
from uuid import uuid4

from .store import append_audit, connect, storage_backend

ALLOWED_HYPOTHESES = {"HYP-ATMOS-001", "HYP-SINBAD-001"}
ALLOWED_DECISIONS = {
    "MORE_EVIDENCE_REQUIRED",
    "LIMITED_PURPOSE_ONLY",
    "REJECTED",
    "OBSOLETE",
    "ACCEPTED_PENDING_RULE_RELEASE",
}


def init_validation_store() -> None:
    with connect() as db:
        db.execute("""
        CREATE TABLE IF NOT EXISTS research_validations (
          validation_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          hypothesis_id TEXT NOT NULL,
          source_ref TEXT NOT NULL,
          source_description TEXT NOT NULL,
          collection_method TEXT NOT NULL,
          sample_definition TEXT NOT NULL,
          period_start TEXT NOT NULL,
          period_end TEXT NOT NULL,
          alternative_explanations_json TEXT NOT NULL,
          lawful_basis_assessment TEXT NOT NULL,
          minimised_fields_json TEXT NOT NULL,
          repeatability_result TEXT NOT NULL,
          data_quality_result TEXT NOT NULL,
          false_positive_analysis TEXT NOT NULL,
          false_negative_analysis TEXT NOT NULL,
          privacy_security_review TEXT NOT NULL,
          reviewer_role TEXT NOT NULL,
          decision TEXT NOT NULL,
          version TEXT NOT NULL,
          created_at TEXT NOT NULL
        )
        """)
        # Backward-compatible migration for records created before source_ref existed.
        if storage_backend() == "postgresql":
            columns = {
                row["column_name"] for row in db.execute(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_name='research_validations'"
                ).fetchall()
            }
        else:
            columns = {row["name"] for row in db.execute(
                "PRAGMA table_info(research_validations)"
            ).fetchall()}
        if "source_ref" not in columns:
            db.execute(
                "ALTER TABLE research_validations ADD COLUMN "
                "source_ref TEXT NOT NULL DEFAULT 'SYN-SOURCE-UNSPECIFIED'"
            )
        db.execute("""
        CREATE INDEX IF NOT EXISTS idx_research_validations_tenant
        ON research_validations(tenant_id, created_at DESC)
        """)


def _record_dict(row: Any) -> dict[str, Any]:
    return {
        "validation_id": row["validation_id"],
        "hypothesis_id": row["hypothesis_id"],
        "source_ref": row["source_ref"],
        "source_description": row["source_description"],
        "collection_method": row["collection_method"],
        "sample_definition": row["sample_definition"],
        "period_start": row["period_start"],
        "period_end": row["period_end"],
        "alternative_explanations": json.loads(row["alternative_explanations_json"]),
        "lawful_basis_assessment": row["lawful_basis_assessment"],
        "minimised_fields": json.loads(row["minimised_fields_json"]),
        "repeatability_result": row["repeatability_result"],
        "data_quality_result": row["data_quality_result"],
        "false_positive_analysis": row["false_positive_analysis"],
        "false_negative_analysis": row["false_negative_analysis"],
        "privacy_security_review": row["privacy_security_review"],
        "reviewer_role": row["reviewer_role"],
        "decision": row["decision"],
        "version": row["version"],
        "created_at": row["created_at"],
        "risk_engine_enabled": False,
        "status_meaning": (
            "Accepted for consideration only; a separate rule governance approval, "
            "validation dataset, release and monitoring are still required."
            if row["decision"] == "ACCEPTED_PENDING_RULE_RELEASE"
            else "Research validation outcome only; this record does not activate a Risk Engine rule."
        ),
    }


def create_validation(tenant_id: str, payload: dict[str, Any], actor: str) -> dict[str, Any]:
    if payload["hypothesis_id"] not in ALLOWED_HYPOTHESES:
        raise ValueError("unsupported research hypothesis")
    if payload["decision"] not in ALLOWED_DECISIONS:
        raise ValueError("unsupported validation decision")
    try:
        start_date = date.fromisoformat(payload["period_start"])
        end_date = date.fromisoformat(payload["period_end"])
    except ValueError as exc:
        raise ValueError("period_start and period_end must be valid ISO dates") from exc
    if end_date < start_date:
        raise ValueError("period_end must not be earlier than period_start")
    validation_id = "VAL-" + uuid4().hex[:12].upper()
    created_at = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        db.execute(
            """INSERT INTO research_validations (
            validation_id,tenant_id,hypothesis_id,source_ref,source_description,collection_method,
            sample_definition,period_start,period_end,alternative_explanations_json,
            lawful_basis_assessment,minimised_fields_json,repeatability_result,
            data_quality_result,false_positive_analysis,false_negative_analysis,
            privacy_security_review,reviewer_role,decision,version,created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                validation_id, tenant_id, payload["hypothesis_id"], payload["source_ref"],
                payload["source_description"], payload["collection_method"],
                payload["sample_definition"], payload["period_start"], payload["period_end"],
                json.dumps(payload["alternative_explanations"], ensure_ascii=False),
                payload["lawful_basis_assessment"],
                json.dumps(payload["minimised_fields"], ensure_ascii=False),
                payload["repeatability_result"], payload["data_quality_result"],
                payload["false_positive_analysis"], payload["false_negative_analysis"],
                payload["privacy_security_review"], payload["reviewer_role"],
                payload["decision"], payload["version"], created_at,
            ),
        )
        audit_payload = {
            "validation_id": validation_id,
            "hypothesis_id": payload["hypothesis_id"],
            "source_ref": payload["source_ref"],
            "decision": payload["decision"],
            "version": payload["version"],
            "risk_engine_enabled": False,
            "data_mode": "synthetic",
        }
        append_audit(
            db, tenant_id=tenant_id, event_type="ResearchValidationRecorded",
            actor=actor, payload=audit_payload,
        )
        row = db.execute(
            "SELECT * FROM research_validations WHERE validation_id=?",
            (validation_id,),
        ).fetchone()
        return _record_dict(row)


def list_validations(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT * FROM research_validations
            WHERE tenant_id=? ORDER BY created_at DESC LIMIT 200""",
            (tenant_id,),
        ).fetchall()
        return [_record_dict(row) for row in rows]
