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
        CREATE TABLE IF NOT EXISTS verification_finding_events (
          event_id TEXT PRIMARY KEY,
          finding_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          source_evidence_id TEXT NOT NULL,
          requirement_id TEXT NOT NULL,
          test_name TEXT NOT NULL,
          severity TEXT NOT NULL,
          status TEXT NOT NULL,
          defect_ref TEXT,
          change_ref TEXT,
          retest_evidence_id TEXT,
          note TEXT NOT NULL,
          actor TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          previous_event_hash TEXT,
          record_hash TEXT NOT NULL,
          UNIQUE(tenant_id, finding_id, event_id)
        );
        CREATE INDEX IF NOT EXISTS idx_verification_findings_tenant_time
        ON verification_finding_events(tenant_id, recorded_at DESC);
        CREATE INDEX IF NOT EXISTS idx_verification_findings_finding
        ON verification_finding_events(tenant_id, finding_id, recorded_at ASC);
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


_FINDING_TRANSITIONS = {
    "OPEN": {"FIX_IN_PROGRESS", "REOPENED"},
    "FIX_IN_PROGRESS": {"RETEST_PASSED_PENDING_INDEPENDENT_REVIEW", "REOPENED"},
    "RETEST_PASSED_PENDING_INDEPENDENT_REVIEW": {"REOPENED", "REVIEW_ACCEPTED_UNVERIFIED", "REVIEW_REJECTED_UNVERIFIED"},
    "REVIEW_REJECTED_UNVERIFIED": {"FIX_IN_PROGRESS"},
    "REOPENED": {"FIX_IN_PROGRESS"},
}


def _finding_event_dict(row) -> dict[str, Any]:
    return {key: row[key] for key in (
        "event_id", "finding_id", "tenant_id", "source_evidence_id", "requirement_id",
        "test_name", "severity", "status", "defect_ref", "change_ref",
        "retest_evidence_id", "note", "actor", "recorded_at",
        "previous_event_hash", "record_hash",
    )}


def _append_finding_event(db, *, tenant_id: str, finding_id: str,
                          source_evidence_id: str, requirement_id: str,
                          test_name: str, severity: str, status: str,
                          defect_ref: str | None, change_ref: str | None,
                          retest_evidence_id: str | None, note: str,
                          actor: str) -> dict[str, Any]:
    previous = db.execute(
        "SELECT record_hash FROM verification_finding_events "
        "WHERE tenant_id=? AND finding_id=? ORDER BY recorded_at DESC,event_id DESC LIMIT 1",
        (tenant_id, finding_id),
    ).fetchone()
    previous_hash = previous["record_hash"] if previous else None
    body = {
        "event_id": "L13-FE-" + uuid4().hex[:12].upper(),
        "finding_id": finding_id, "tenant_id": tenant_id,
        "source_evidence_id": source_evidence_id, "requirement_id": requirement_id,
        "test_name": test_name, "severity": severity, "status": status,
        "defect_ref": defect_ref, "change_ref": change_ref,
        "retest_evidence_id": retest_evidence_id, "note": note,
        "actor": actor, "recorded_at": datetime.now(timezone.utc).isoformat(),
        "previous_event_hash": previous_hash,
    }
    body["record_hash"] = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    db.execute(
        """INSERT INTO verification_finding_events
        (event_id,finding_id,tenant_id,source_evidence_id,requirement_id,test_name,severity,
         status,defect_ref,change_ref,retest_evidence_id,note,actor,recorded_at,
         previous_event_hash,record_hash)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        tuple(body[k] for k in (
            "event_id", "finding_id", "tenant_id", "source_evidence_id", "requirement_id",
            "test_name", "severity", "status", "defect_ref", "change_ref",
            "retest_evidence_id", "note", "actor", "recorded_at",
            "previous_event_hash", "record_hash",
        )),
    )
    append_audit(db, tenant_id=tenant_id, event_type="L13VerificationFindingEvent",
                 actor=actor, payload={
                     "finding_id": finding_id, "event_id": body["event_id"],
                     "status": status, "requirement_id": requirement_id,
                     "record_hash": body["record_hash"],
                 })
    return body


def _require_mapped_test(requirement_id: str, test_name: str) -> None:
    from .traceability import get_traceability
    requirements = get_traceability()["requirements"]
    match = next((item for item in requirements if item["req_id"] == requirement_id), None)
    if match is None or test_name not in match["test_names"]:
        raise ValueError("test_name must be mapped to requirement_id in the repository traceability register.")


def create_verification_finding(tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    source = get_verification_run(tenant_id, data["source_evidence_id"])
    if source is None:
        raise ValueError("Source verification evidence is not available in this tenant.")
    if data["requirement_id"] not in source["requirement_ids"]:
        raise ValueError("The source CI evidence must include the selected requirement_id.")
    _require_mapped_test(data["requirement_id"], data["test_name"])
    finding_id = "L13-FD-" + uuid4().hex[:12].upper()
    with connect() as db:
        event = _append_finding_event(
            db, tenant_id=tenant_id, finding_id=finding_id,
            source_evidence_id=data["source_evidence_id"],
            requirement_id=data["requirement_id"], test_name=data["test_name"],
            severity=data["severity"], status="OPEN",
            defect_ref=data.get("defect_ref"), change_ref=None,
            retest_evidence_id=None, note=data["note"], actor=actor,
        )
    return {"finding_id": finding_id, "current_status": "OPEN", "events": [event],
            "independent_review": "not_performed", "source_verification": "operator_supplied_unverified"}


def append_verification_finding_event(tenant_id: str, finding_id: str,
                                      data: dict[str, Any], actor: str) -> dict[str, Any] | None:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? AND finding_id=? "
            "ORDER BY recorded_at ASC,event_id ASC", (tenant_id, finding_id),
        ).fetchall()
        if not rows:
            return None
        latest = _finding_event_dict(rows[-1])
        next_status = data["status"]
        if next_status not in _FINDING_TRANSITIONS.get(latest["status"], set()):
            raise ValueError("Invalid verification finding status transition.")
        defect_ref = data.get("defect_ref") or latest["defect_ref"]
        change_ref = data.get("change_ref") or latest["change_ref"]
        retest_id = data.get("retest_evidence_id")
        if next_status == "FIX_IN_PROGRESS" and (not defect_ref or not change_ref):
            raise ValueError("FIX_IN_PROGRESS requires defect_ref and change_ref.")
        if next_status == "RETEST_PASSED_PENDING_INDEPENDENT_REVIEW":
            if not change_ref or not retest_id:
                raise ValueError("A passed retest requires change_ref and retest_evidence_id.")
            retest = get_verification_run(tenant_id, retest_id)
            if retest is None:
                raise ValueError("Retest evidence is not available in this tenant.")
            source = get_verification_run(tenant_id, latest["source_evidence_id"])
            if retest["conclusion"] != "success":
                raise ValueError("Retest CI evidence must have a success conclusion.")
            if retest["commit_sha"] == source["commit_sha"]:
                raise ValueError("Retest must reference a different commit from the source finding run.")
            if latest["requirement_id"] not in retest["requirement_ids"]:
                raise ValueError("Retest CI evidence must include the finding requirement_id.")
        event = _append_finding_event(
            db, tenant_id=tenant_id, finding_id=finding_id,
            source_evidence_id=latest["source_evidence_id"],
            requirement_id=latest["requirement_id"], test_name=latest["test_name"],
            severity=latest["severity"], status=next_status,
            defect_ref=defect_ref, change_ref=change_ref,
            retest_evidence_id=retest_id, note=data["note"], actor=actor,
        )
        all_rows = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? AND finding_id=? "
            "ORDER BY recorded_at ASC,event_id ASC", (tenant_id, finding_id),
        ).fetchall()
    return {"finding_id": finding_id, "current_status": next_status,
            "events": [_finding_event_dict(row) for row in all_rows],
            "independent_review": "required_not_performed",
            "source_verification": "operator_supplied_unverified"}



def record_verification_finding_review(tenant_id: str, finding_id: str,
                                      decision: str, note: str, reviewer_actor: str) -> dict[str, Any] | None:
    if decision not in {"ACCEPT", "REJECT"}:
        raise ValueError("Review decision must be ACCEPT or REJECT.")
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? AND finding_id=? "
            "ORDER BY recorded_at ASC,event_id ASC", (tenant_id, finding_id),
        ).fetchall()
        if not rows:
            return None
        events = [_finding_event_dict(row) for row in rows]
        latest = events[-1]
        if latest["status"] != "RETEST_PASSED_PENDING_INDEPENDENT_REVIEW":
            raise ValueError("Review is allowed only after a successful retest is recorded.")
        if reviewer_actor in {event["actor"] for event in events}:
            raise ValueError("Second-person review requires a different actor identifier from all prior finding events.")
        status = "REVIEW_ACCEPTED_UNVERIFIED" if decision == "ACCEPT" else "REVIEW_REJECTED_UNVERIFIED"
        _append_finding_event(
            db, tenant_id=tenant_id, finding_id=finding_id,
            source_evidence_id=latest["source_evidence_id"],
            requirement_id=latest["requirement_id"], test_name=latest["test_name"],
            severity=latest["severity"], status=status,
            defect_ref=latest["defect_ref"], change_ref=latest["change_ref"],
            retest_evidence_id=latest["retest_evidence_id"], note=note,
            actor=reviewer_actor,
        )
        reviewed = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? AND finding_id=? "
            "ORDER BY recorded_at ASC,event_id ASC", (tenant_id, finding_id),
        ).fetchall()
    return {"finding_id": finding_id, "current_status": status,
            "events": [_finding_event_dict(row) for row in reviewed],
            "review_decision": decision, "reviewer_actor": reviewer_actor,
            "reviewer_identity_authentication": "not_available_operator_supplied_identifier",
            "independent_review": "second_person_attestation_unverified",
            "source_verification": "operator_supplied_unverified"}

def list_verification_findings(tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? "
            "ORDER BY recorded_at DESC,event_id DESC LIMIT ?", (tenant_id, limit * 10),
        ).fetchall()
    latest_by_finding: dict[str, dict[str, Any]] = {}
    for row in rows:
        event = _finding_event_dict(row)
        latest_by_finding.setdefault(event["finding_id"], event)
    return list(latest_by_finding.values())[:limit]


def get_verification_finding(tenant_id: str, finding_id: str) -> dict[str, Any] | None:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM verification_finding_events WHERE tenant_id=? AND finding_id=? "
            "ORDER BY recorded_at ASC,event_id ASC", (tenant_id, finding_id),
        ).fetchall()
    if not rows:
        return None
    events = [_finding_event_dict(row) for row in rows]
    return {"finding_id": finding_id, "current_status": events[-1]["status"],
            "events": events, "independent_review": ("second_person_attestation_unverified" if events[-1]["status"] in {"REVIEW_ACCEPTED_UNVERIFIED","REVIEW_REJECTED_UNVERIFIED"} else "required_not_performed"),
            "source_verification": "operator_supplied_unverified"}


def verify_verification_finding(tenant_id: str, finding_id: str) -> dict[str, Any] | None:
    finding = get_verification_finding(tenant_id, finding_id)
    if finding is None:
        return None
    previous_hash = None
    valid = True
    for event in finding["events"]:
        body = {key: event[key] for key in (
            "event_id", "finding_id", "tenant_id", "source_evidence_id", "requirement_id",
            "test_name", "severity", "status", "defect_ref", "change_ref",
            "retest_evidence_id", "note", "actor", "recorded_at", "previous_event_hash",
        )}
        expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        valid = valid and hmac.compare_digest(expected, event["record_hash"])
        valid = valid and event["previous_event_hash"] == previous_hash
        previous_hash = event["record_hash"]
    return {"finding_id": finding_id, "event_count": len(finding["events"]),
            "hash_chain_valid": valid, "independent_review": finding["independent_review"],
            "source_authentication": "not_verified"}
