"""Persisted, auditable L13 verification-run evidence.

Records are operator-supplied metadata about external CI runs. They are deliberately
not treated as authenticated GitHub attestations or independent evaluation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from .store import connect, append_audit


def _canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def init_verification_store() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS verification_runs (
          evidence_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          provider TEXT NOT NULL,
          run_id TEXT NOT NULL,
          run_number INTEGER NOT NULL,
          workflow_name TEXT NOT NULL,
          event_name TEXT NOT NULL,
          conclusion TEXT NOT NULL,
          commit_sha TEXT NOT NULL,
          branch_name TEXT NOT NULL,
          environment_fingerprint TEXT NOT NULL,
          test_summary_json TEXT NOT NULL,
          requirement_ids_json TEXT NOT NULL,
          artifact_digest TEXT,
          artifact_status TEXT NOT NULL,
          source_verification TEXT NOT NULL,
          recorded_by TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          UNIQUE(tenant_id, provider, run_id)
        );
        CREATE INDEX IF NOT EXISTS idx_verification_runs_tenant_time
        ON verification_runs(tenant_id, recorded_at DESC);
        CREATE INDEX IF NOT EXISTS idx_verification_runs_commit
        ON verification_runs(tenant_id, commit_sha);
        """)


def _row_dict(row) -> dict[str, Any]:
    return {
        "evidence_id": row["evidence_id"],
        "tenant_id": row["tenant_id"],
        "provider": row["provider"],
        "run_id": row["run_id"],
        "run_number": row["run_number"],
        "workflow_name": row["workflow_name"],
        "event_name": row["event_name"],
        "conclusion": row["conclusion"],
        "commit_sha": row["commit_sha"],
        "branch_name": row["branch_name"],
        "environment_fingerprint": row["environment_fingerprint"],
        "test_summary": json.loads(row["test_summary_json"]),
        "requirement_ids": json.loads(row["requirement_ids_json"]),
        "artifact_digest": row["artifact_digest"],
        "artifact_status": row["artifact_status"],
        "source_verification": row["source_verification"],
        "recorded_by": row["recorded_by"],
        "recorded_at": row["recorded_at"],
        "record_hash": row["record_hash"],
    }


def create_verification_run(tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    evidence_id = "L13-EV-" + uuid4().hex[:12].upper()
    recorded_at = datetime.now(timezone.utc).isoformat()
    body = {
        "evidence_id": evidence_id,
        "tenant_id": tenant_id,
        "provider": "github_actions",
        **data,
        "source_verification": "operator_supplied_unverified",
        "recorded_by": actor,
        "recorded_at": recorded_at,
    }
    body["record_hash"] = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    with connect() as db:
        db.execute(
            """INSERT INTO verification_runs
            (evidence_id,tenant_id,provider,run_id,run_number,workflow_name,event_name,
             conclusion,commit_sha,branch_name,environment_fingerprint,test_summary_json,
             requirement_ids_json,artifact_digest,artifact_status,source_verification,
             recorded_by,recorded_at,record_hash)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (evidence_id, tenant_id, "github_actions", str(data["run_id"]),
             data["run_number"], data["workflow_name"], data["event_name"],
             data["conclusion"], data["commit_sha"], data["branch_name"],
             data["environment_fingerprint"], _canonical(data["test_summary"]),
             _canonical(data["requirement_ids"]), data.get("artifact_digest"),
             data["artifact_status"], "operator_supplied_unverified", actor,
             recorded_at, body["record_hash"]),
        )
        append_audit(db, tenant_id=tenant_id, event_type="L13VerificationEvidenceRecorded",
                     actor=actor, payload={
                         "evidence_id": evidence_id, "run_id": str(data["run_id"]),
                         "run_number": data["run_number"], "commit_sha": data["commit_sha"],
                         "conclusion": data["conclusion"], "record_hash": body["record_hash"],
                         "source_verification": "operator_supplied_unverified",
                     })
    return body


def list_verification_runs(tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM verification_runs WHERE tenant_id=? ORDER BY recorded_at DESC LIMIT ?",
            (tenant_id, limit),
        ).fetchall()
    return [_row_dict(row) for row in rows]


def get_verification_run(tenant_id: str, evidence_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute(
            "SELECT * FROM verification_runs WHERE tenant_id=? AND evidence_id=?",
            (tenant_id, evidence_id),
        ).fetchone()
    return _row_dict(row) if row else None



def verify_verification_run(tenant_id: str, evidence_id: str) -> dict[str, Any] | None:
    record = get_verification_run(tenant_id, evidence_id)
    if record is None:
        return None
    body = {
        key: record[key] for key in (
            "evidence_id", "tenant_id", "provider", "run_number", "workflow_name",
            "event_name", "conclusion", "commit_sha", "branch_name",
            "environment_fingerprint", "test_summary", "requirement_ids",
            "artifact_digest", "artifact_status", "source_verification",
            "recorded_by", "recorded_at",
        )
    }
    body["run_id"] = int(record["run_id"])
    calculated = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    return {
        "evidence_id": evidence_id,
        "record_hash_valid": hmac.compare_digest(calculated, record["record_hash"]),
        "source_authenticity": "not_verified",
        "note": "This verifies the stored record hash only. It does not authenticate the external GitHub Actions run or artifact.",
    }
