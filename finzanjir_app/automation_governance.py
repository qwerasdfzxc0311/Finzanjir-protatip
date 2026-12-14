"""L07 synthetic action-intent governance. No external or bank action is executed."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from uuid import uuid4
from typing import Any

from .store import connect, append_audit

SAFE_ACTIONS = {
    "case_escalation_request": {"requires_human_review": True, "execution": "disabled"},
    "citizen_notification_preview": {"requires_human_review": True, "execution": "disabled"},
    "security_incident_escalation_request": {"requires_human_review": True, "execution": "disabled"},
}
PROHIBITED_ACTIONS = {
    "transaction.block", "transaction.freeze", "transaction.reverse",
    "bank_action.execute", "credential.revoke", "account.lock",
}


def init_automation_store() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS automation_action_intents (
          intent_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          idempotency_key TEXT NOT NULL,
          action_type TEXT NOT NULL,
          target_ref TEXT NOT NULL,
          purpose TEXT NOT NULL,
          reason TEXT NOT NULL,
          status TEXT NOT NULL,
          requested_by TEXT NOT NULL,
          reviewed_by TEXT,
          review_note TEXT,
          cancelled_by TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE(tenant_id, idempotency_key)
        );
        CREATE INDEX IF NOT EXISTS idx_automation_intents_tenant_time
        ON automation_action_intents(tenant_id, created_at DESC);
        """)
        columns = {row[1] for row in db.execute("PRAGMA table_info(automation_action_intents)").fetchall()}
        if "cancelled_by" not in columns:
            db.execute("ALTER TABLE automation_action_intents ADD COLUMN cancelled_by TEXT")


def _intent_dict(row: Any) -> dict[str, Any]:
    keys = (
        "intent_id", "tenant_id", "idempotency_key", "action_type", "target_ref",
        "purpose", "reason", "status", "requested_by", "reviewed_by",
        "review_note", "created_at", "updated_at",
    )
    result = {key: row[key] for key in keys}
    result["cancelled_by"] = row["cancelled_by"] if "cancelled_by" in row.keys() else None
    return result


def create_action_intent(tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    action_type = data["action_type"]
    if action_type in PROHIBITED_ACTIONS or action_type not in SAFE_ACTIONS:
        raise ValueError("Action type is not in the explicit safe-intent allowlist.")
    if data.get("synthetic") is not True:
        raise ValueError("Only synthetic action intents can be recorded.")
    with connect() as db:
        existing = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND idempotency_key=?",
            (tenant_id, data["idempotency_key"]),
        ).fetchone()
        if existing:
            prior = _intent_dict(existing)
            for key in ("action_type", "target_ref", "purpose", "reason"):
                if prior[key] != data[key]:
                    raise ValueError("Idempotency key was already used with a different action intent payload.")
            return {**prior, "idempotent_replay": True,
                    "execution": "disabled", "external_action_performed": False}
        now = datetime.now(timezone.utc).isoformat()
        intent_id = "L07-AI-" + uuid4().hex[:12].upper()
        db.execute(
            """INSERT INTO automation_action_intents
            (intent_id,tenant_id,idempotency_key,action_type,target_ref,purpose,reason,status,
             requested_by,reviewed_by,review_note,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (intent_id, tenant_id, data["idempotency_key"], action_type,
             data["target_ref"], data["purpose"], data["reason"],
             "PENDING_HUMAN_REVIEW", actor, None, None, now, now),
        )
        append_audit(db, tenant_id=tenant_id, event_type="L07ActionIntentCreated",
                     actor=actor, payload={"intent_id": intent_id, "action_type": action_type,
                     "target_ref": data["target_ref"], "status": "PENDING_HUMAN_REVIEW"})
        row = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND intent_id=?",
            (tenant_id, intent_id),
        ).fetchone()
    return {**_intent_dict(row), "idempotent_replay": False,
            "execution": "disabled", "external_action_performed": False}


def list_action_intents(tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
            (tenant_id, limit),
        ).fetchall()
    return [{**_intent_dict(row), "execution": "disabled",
             "external_action_performed": False} for row in rows]



def cancel_action_intent(tenant_id: str, intent_id: str, actor: str,
                         note: str) -> dict[str, Any] | None:
    """Cancel a pending synthetic intent by its declared requester; never execute it."""
    with connect() as db:
        row = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND intent_id=?",
            (tenant_id, intent_id),
        ).fetchone()
        if row is None:
            return None
        intent = _intent_dict(row)
        if intent["status"] != "PENDING_HUMAN_REVIEW":
            raise ValueError("Only a pending action intent can be cancelled.")
        if actor != intent["requested_by"]:
            raise ValueError("Only the declared requester may cancel this pending intent.")
        now = datetime.now(timezone.utc).isoformat()
        db.execute(
            """UPDATE automation_action_intents
            SET status=?,cancelled_by=?,review_note=?,updated_at=?
            WHERE tenant_id=? AND intent_id=? AND status=?""",
            ("CANCELLED_BY_REQUESTER", actor, note, now, tenant_id, intent_id,
             "PENDING_HUMAN_REVIEW"),
        )
        append_audit(db, tenant_id=tenant_id, event_type="L07ActionIntentCancelled",
                     actor=actor, payload={"intent_id": intent_id,
                     "status": "CANCELLED_BY_REQUESTER", "execution": "disabled"})
        updated = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND intent_id=?",
            (tenant_id, intent_id),
        ).fetchone()
    return {**_intent_dict(updated), "execution": "disabled",
            "external_action_performed": False,
            "cancellation_actor_authentication": "not_available_operator_supplied_identifier"}

def review_action_intent(tenant_id: str, intent_id: str, decision: str,
                         note: str, reviewer: str) -> dict[str, Any] | None:
    if decision not in {"APPROVE", "REJECT"}:
        raise ValueError("Review decision must be APPROVE or REJECT.")
    with connect() as db:
        row = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND intent_id=?",
            (tenant_id, intent_id),
        ).fetchone()
        if row is None:
            return None
        intent = _intent_dict(row)
        if intent["status"] != "PENDING_HUMAN_REVIEW":
            raise ValueError("Action intent is not awaiting human review.")
        if reviewer == intent["requested_by"]:
            raise ValueError("Requester cannot review their own action intent.")
        status = "APPROVED_UNVERIFIED" if decision == "APPROVE" else "REJECTED"
        now = datetime.now(timezone.utc).isoformat()
        db.execute(
            """UPDATE automation_action_intents
            SET status=?,reviewed_by=?,review_note=?,updated_at=?
            WHERE tenant_id=? AND intent_id=?""",
            (status, reviewer, note, now, tenant_id, intent_id),
        )
        append_audit(db, tenant_id=tenant_id, event_type="L07ActionIntentReviewed",
                     actor=reviewer, payload={"intent_id": intent_id, "decision": decision,
                     "status": status, "execution": "disabled"})
        updated = db.execute(
            "SELECT * FROM automation_action_intents WHERE tenant_id=? AND intent_id=?",
            (tenant_id, intent_id),
        ).fetchone()
    return {**_intent_dict(updated), "execution": "disabled",
            "external_action_performed": False,
            "reviewer_identity_authentication": "not_available_operator_supplied_identifier"}
