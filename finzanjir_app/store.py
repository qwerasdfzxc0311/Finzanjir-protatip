from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

DB_PATH = Path(os.getenv("FINZANJIR_DB_PATH", "finzanjir-demo.sqlite3"))

def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db

def init_db() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
          case_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          transaction_ref TEXT NOT NULL,
          status TEXT NOT NULL,
          risk_score INTEGER NOT NULL,
          risk_band TEXT NOT NULL,
          summary_json TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cases_tenant_created ON cases(tenant_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS audit_events (
          sequence INTEGER PRIMARY KEY AUTOINCREMENT,
          event_id TEXT UNIQUE NOT NULL,
          tenant_id TEXT NOT NULL,
          case_id TEXT,
          event_type TEXT NOT NULL,
          actor TEXT NOT NULL,
          occurred_at TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          previous_hash TEXT,
          record_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_tenant_sequence ON audit_events(tenant_id, sequence);
        """)

def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def append_audit(db: sqlite3.Connection, *, tenant_id: str, event_type: str,
                 actor: str, payload: dict[str, Any], case_id: str | None = None) -> dict[str, Any]:
    previous = db.execute(
        "SELECT record_hash FROM audit_events WHERE tenant_id=? ORDER BY sequence DESC LIMIT 1",
        (tenant_id,),
    ).fetchone()
    occurred = datetime.now(timezone.utc).isoformat()
    event_id = "aud-" + uuid4().hex
    body = {
        "event_id": event_id, "tenant_id": tenant_id, "case_id": case_id,
        "event_type": event_type, "actor": actor, "occurred_at": occurred,
        "payload": payload, "previous_hash": previous["record_hash"] if previous else None,
    }
    digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    db.execute(
        """INSERT INTO audit_events
        (event_id,tenant_id,case_id,event_type,actor,occurred_at,payload_json,previous_hash,record_hash)
        VALUES(?,?,?,?,?,?,?,?,?)""",
        (event_id, tenant_id, case_id, event_type, actor, occurred,
         _canonical(payload), body["previous_hash"], digest),
    )
    return {**body, "record_hash": digest}

def create_case(tenant_id: str, transaction_ref: str, result: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    case_id = "CASE-" + uuid4().hex[:12].upper()
    with connect() as db:
        db.execute(
            """INSERT INTO cases
            (case_id,tenant_id,transaction_ref,status,risk_score,risk_band,summary_json,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (case_id, tenant_id, transaction_ref, "OPEN", result["score"],
             result["band"], _canonical(result), now, now),
        )
        append_audit(db, tenant_id=tenant_id, case_id=case_id,
                     event_type="CaseOpened", actor="FINZANJIR_RULE_ENGINE",
                     payload={"risk_score": result["score"], "risk_band": result["band"],
                              "rule_version": result["rule_version"], "data_mode": "synthetic"})
        row = db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return _case_dict(row)

def _case_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "case_id": row["case_id"], "tenant_id": row["tenant_id"],
        "transaction_ref": row["transaction_ref"], "status": row["status"],
        "risk_score": row["risk_score"], "risk_band": row["risk_band"],
        "summary": json.loads(row["summary_json"]),
        "created_at": row["created_at"], "updated_at": row["updated_at"],
    }

def list_cases(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM cases WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100",
            (tenant_id,),
        ).fetchall()
        return [_case_dict(row) for row in rows]

def review_case(tenant_id: str, case_id: str, *, decision: str, reason: str, actor: str) -> dict[str, Any] | None:
    if decision not in {"BENIGN", "CONFIRMED_FRAUD", "NEED_MORE_INFO"}:
        raise ValueError("unsupported human decision")
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        row = db.execute(
            "SELECT * FROM cases WHERE case_id=? AND tenant_id=?", (case_id, tenant_id)
        ).fetchone()
        if not row:
            return None
        if row["status"] not in {"OPEN", "UNDER_REVIEW"}:
            raise ValueError("case is already closed")
        new_status = "UNDER_REVIEW" if decision == "NEED_MORE_INFO" else "RESOLVED"
        db.execute(
            "UPDATE cases SET status=?,updated_at=? WHERE case_id=? AND tenant_id=?",
            (new_status, now, case_id, tenant_id),
        )
        append_audit(db, tenant_id=tenant_id, case_id=case_id,
                     event_type="HumanReviewRecorded", actor=actor,
                     payload={"decision": decision, "reason": reason, "authoritative": True})
        updated = db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return _case_dict(updated)

def verify_audit(tenant_id: str) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    previous: str | None = None
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM audit_events WHERE tenant_id=? ORDER BY sequence ASC", (tenant_id,)
        ).fetchall()
    for i, row in enumerate(rows, start=1):
        payload = json.loads(row["payload_json"])
        body = {
            "event_id": row["event_id"], "tenant_id": row["tenant_id"],
            "case_id": row["case_id"], "event_type": row["event_type"],
            "actor": row["actor"], "occurred_at": row["occurred_at"],
            "payload": payload, "previous_hash": row["previous_hash"],
        }
        digest = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
        if row["previous_hash"] != previous:
            errors.append({"sequence": i, "reason": "previous_hash_mismatch"})
        if row["record_hash"] != digest:
            errors.append({"sequence": i, "reason": "record_hash_mismatch"})
        previous = row["record_hash"]
    return {"valid": not errors, "records_checked": len(rows), "errors": errors,
            "tamper_evident_hash_chain": True, "digital_signature": False,
            "source_authentication": False, "durability_certified": False}
