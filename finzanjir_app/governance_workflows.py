"""Synthetic, audit-trailed privacy lifecycle and security incident workflows.

No physical deletion, external notification, credential revocation, bank action,
or production data processing is performed by this prototype module.
"""
from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4
from typing import Any

from .store import connect, append_audit

ALLOWED_DATA_CATEGORIES = {
    "synthetic_case_metadata", "synthetic_evidence_metadata",
    "synthetic_signal_event_metadata", "synthetic_appeal_metadata",
    "synthetic_research_metadata",
}
ALLOWED_DISPOSITION_ACTIONS = {"REVIEW_RETENTION", "ARCHIVE_REQUEST", "DELETE_REQUEST"}
ALLOWED_INCIDENT_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
ALLOWED_INCIDENT_STATUSES = {"OPEN", "TRIAGED", "CONTAINMENT_RECOMMENDED", "MONITORING", "CLOSED"}
ALLOWED_INCIDENT_TYPES = {
    "SUSPECTED_UNAUTHORISED_ACCESS", "DATA_EXPOSURE_SUSPECTED",
    "CREDENTIAL_COMPROMISE_SUSPECTED", "INTEGRITY_ANOMALY",
    "SERVICE_AVAILABILITY", "OTHER",
}

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def init_governance_store() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS privacy_retention_policies (
          policy_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, category TEXT NOT NULL,
          purpose TEXT NOT NULL, lawful_basis_status TEXT NOT NULL,
          retention_days INTEGER NOT NULL, trigger_event TEXT NOT NULL,
          policy_version TEXT NOT NULL, active INTEGER NOT NULL,
          created_at TEXT NOT NULL, UNIQUE(tenant_id,category,policy_version)
        );
        CREATE TABLE IF NOT EXISTS privacy_disposition_requests (
          request_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, category TEXT NOT NULL,
          subject_ref TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL,
          policy_ref TEXT, status TEXT NOT NULL, requested_by TEXT NOT NULL,
          reviewed_by TEXT, review_note TEXT, created_at TEXT NOT NULL,
          reviewed_at TEXT, executed INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_privacy_requests_tenant
          ON privacy_disposition_requests(tenant_id,created_at);
        CREATE TABLE IF NOT EXISTS security_incidents (
          incident_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_type TEXT NOT NULL,
          severity TEXT NOT NULL, summary TEXT NOT NULL, affected_service TEXT NOT NULL,
          status TEXT NOT NULL, detected_at TEXT NOT NULL, reported_by TEXT NOT NULL,
          owner_role TEXT, containment_note TEXT, resolution_note TEXT,
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_security_incidents_tenant
          ON security_incidents(tenant_id,created_at);
        CREATE TABLE IF NOT EXISTS security_incident_events (
          event_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, incident_id TEXT NOT NULL,
          event_type TEXT NOT NULL, actor TEXT NOT NULL, note TEXT NOT NULL,
          occurred_at TEXT NOT NULL,
          FOREIGN KEY(incident_id) REFERENCES security_incidents(incident_id)
        );
        CREATE INDEX IF NOT EXISTS idx_security_incident_events
          ON security_incident_events(tenant_id,incident_id,occurred_at);
        """)

def _policy_dict(row: Any) -> dict[str, Any]:
    return {k: row[k] for k in (
        "policy_id","category","purpose","lawful_basis_status","retention_days",
        "trigger_event","policy_version","active","created_at"
    )} | {"active": bool(row["active"]), "data_mode":"synthetic"}

def upsert_retention_policy(tenant_id: str, policy: dict[str, Any], actor: str) -> dict[str, Any]:
    now = _now()
    policy_id = "POL-" + uuid4().hex[:12].upper()
    with connect() as db:
        existing = db.execute(
            "SELECT * FROM privacy_retention_policies WHERE tenant_id=? AND category=? AND policy_version=?",
            (tenant_id, policy["category"], policy["policy_version"]),
        ).fetchone()
        if existing:
            raise ValueError("policy category and version already exist; create a new version")
        db.execute("""INSERT INTO privacy_retention_policies
          (policy_id,tenant_id,category,purpose,lawful_basis_status,retention_days,
           trigger_event,policy_version,active,created_at)
          VALUES(?,?,?,?,?,?,?,?,?,?)""",
          (policy_id,tenant_id,policy["category"],policy["purpose"],
           policy["lawful_basis_status"],policy["retention_days"],
           policy["trigger_event"],policy["policy_version"],1,now))
        payload = {"policy_id":policy_id,**policy,"status":"DRAFT_SYNTHETIC_POLICY",
                   "enforcement_enabled":False,"data_mode":"synthetic"}
        append_audit(db,tenant_id=tenant_id,event_type="PrivacyRetentionPolicyRecorded",
                     actor=actor,payload=payload)
        row=db.execute("SELECT * FROM privacy_retention_policies WHERE policy_id=?",(policy_id,)).fetchone()
        return _policy_dict(row) | {"enforcement_enabled":False}

def list_retention_policies(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows=db.execute("SELECT * FROM privacy_retention_policies WHERE tenant_id=? ORDER BY created_at DESC",(tenant_id,)).fetchall()
    return [_policy_dict(x) | {"enforcement_enabled":False} for x in rows]

def create_disposition_request(tenant_id: str, request: dict[str, Any], actor: str) -> dict[str, Any]:
    now=_now(); request_id="DPR-"+uuid4().hex[:12].upper()
    with connect() as db:
        policy=None
        if request.get("policy_ref"):
            policy=db.execute("SELECT policy_id FROM privacy_retention_policies WHERE tenant_id=? AND policy_id=?",
                              (tenant_id,request["policy_ref"])).fetchone()
            if not policy: raise ValueError("retention policy not found in this tenant")
            policy_row=db.execute("SELECT category FROM privacy_retention_policies WHERE tenant_id=? AND policy_id=?",
                                  (tenant_id,request["policy_ref"])).fetchone()
            if policy_row["category"] != request["category"]:
                raise ValueError("retention policy category does not match the disposition request")
        db.execute("""INSERT INTO privacy_disposition_requests
          (request_id,tenant_id,category,subject_ref,action,reason,policy_ref,status,
           requested_by,created_at,executed)
          VALUES(?,?,?,?,?,?,?,?,?,?,0)""",
          (request_id,tenant_id,request["category"],request["subject_ref"],
           request["action"],request["reason"],request.get("policy_ref"),
           "PENDING_REVIEW",actor,now))
        payload={"request_id":request_id,**request,"status":"PENDING_REVIEW",
                 "physical_action_executed":False,"data_mode":"synthetic"}
        append_audit(db,tenant_id=tenant_id,event_type="PrivacyDispositionRequested",
                     actor=actor,payload=payload)
        return payload | {"created_at":now}

def list_disposition_requests(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows=db.execute("""SELECT * FROM privacy_disposition_requests
          WHERE tenant_id=? ORDER BY created_at DESC""",(tenant_id,)).fetchall()
    return [{k:r[k] for k in ("request_id","category","subject_ref","action","reason",
      "policy_ref","status","requested_by","reviewed_by","review_note","created_at",
      "reviewed_at")} | {"physical_action_executed":False,"data_mode":"synthetic"} for r in rows]

def review_disposition_request(tenant_id: str, request_id: str, *, decision: str,
                               reviewer_role: str, review_note: str, actor: str) -> dict[str, Any] | None:
    if decision not in {"APPROVED_FOR_MANUAL_EXECUTION_REVIEW","REJECTED","MORE_INFORMATION_REQUIRED"}:
        raise ValueError("unsupported privacy disposition decision")
    now=_now()
    status={"APPROVED_FOR_MANUAL_EXECUTION_REVIEW":"APPROVED_PENDING_MANUAL_EXECUTION",
            "REJECTED":"REJECTED","MORE_INFORMATION_REQUIRED":"UNDER_REVIEW"}[decision]
    with connect() as db:
        row=db.execute("SELECT * FROM privacy_disposition_requests WHERE tenant_id=? AND request_id=?",
                       (tenant_id,request_id)).fetchone()
        if not row:return None
        if row["status"] not in {"PENDING_REVIEW","UNDER_REVIEW"}:
            raise ValueError("privacy disposition request is already decided")
        if actor == row["requested_by"]:
            raise ValueError("requester cannot review their own privacy disposition request")
        db.execute("""UPDATE privacy_disposition_requests
          SET status=?,reviewed_by=?,review_note=?,reviewed_at=?
          WHERE tenant_id=? AND request_id=?""",
          (status,reviewer_role,review_note,now,tenant_id,request_id))
        append_audit(db,tenant_id=tenant_id,event_type="PrivacyDispositionReviewed",
          actor=actor,payload={"request_id":request_id,"decision":decision,"status":status,
            "physical_action_executed":False,"reviewer_role":reviewer_role})
        return {"request_id":request_id,"status":status,"reviewer_role":reviewer_role,
                "reviewed_at":now,"physical_action_executed":False,
                "note":"Approval is not execution. Records, backups and audit history were not deleted or archived."}

def _incident_dict(row: Any) -> dict[str, Any]:
    return {k:row[k] for k in ("incident_id","incident_type","severity","summary",
      "affected_service","status","detected_at","reported_by","owner_role",
      "containment_note","resolution_note","created_at","updated_at")} | {
        "bank_action_executed":False,"credential_revocation_executed":False,"data_mode":"synthetic"}

def create_security_incident(tenant_id: str, incident: dict[str, Any], actor: str) -> dict[str, Any]:
    now=_now(); incident_id="INC-"+uuid4().hex[:12].upper()
    with connect() as db:
        db.execute("""INSERT INTO security_incidents
          (incident_id,tenant_id,incident_type,severity,summary,affected_service,status,
           detected_at,reported_by,created_at,updated_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
          (incident_id,tenant_id,incident["incident_type"],incident["severity"],
           incident["summary"],incident["affected_service"],"OPEN",
           incident["detected_at"],incident["reported_by"],now,now))
        db.execute("""INSERT INTO security_incident_events
          (event_id,tenant_id,incident_id,event_type,actor,note,occurred_at)
          VALUES(?,?,?,?,?,?,?)""",
          ("IEV-"+uuid4().hex[:12].upper(),tenant_id,incident_id,"INCIDENT_REPORTED",actor,
           incident["summary"],now))
        append_audit(db,tenant_id=tenant_id,event_type="SecurityIncidentReported",actor=actor,
          payload={"incident_id":incident_id,**incident,"status":"OPEN",
                   "automatic_containment":False,"bank_action":False})
        row=db.execute("SELECT * FROM security_incidents WHERE incident_id=?",(incident_id,)).fetchone()
        return _incident_dict(row)

def list_security_incidents(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows=db.execute("SELECT * FROM security_incidents WHERE tenant_id=? ORDER BY created_at DESC",(tenant_id,)).fetchall()
    return [_incident_dict(r) for r in rows]

def get_security_incident(tenant_id: str, incident_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row=db.execute("SELECT * FROM security_incidents WHERE tenant_id=? AND incident_id=?",
                       (tenant_id,incident_id)).fetchone()
        if not row:return None
        events=db.execute("""SELECT event_type,actor,note,occurred_at FROM security_incident_events
          WHERE tenant_id=? AND incident_id=? ORDER BY occurred_at""",(tenant_id,incident_id)).fetchall()
    return _incident_dict(row) | {"events":[{k:e[k] for k in ("event_type","actor","note","occurred_at")} for e in events]}

def update_security_incident(tenant_id: str, incident_id: str, *, status: str,
    owner_role: str, update_note: str, actor: str) -> dict[str, Any] | None:
    now=_now()
    with connect() as db:
        row=db.execute("SELECT * FROM security_incidents WHERE tenant_id=? AND incident_id=?",
                       (tenant_id,incident_id)).fetchone()
        if not row:return None
        transitions={"OPEN":{"TRIAGED"},"TRIAGED":{"CONTAINMENT_RECOMMENDED","MONITORING"},
          "CONTAINMENT_RECOMMENDED":{"MONITORING"},"MONITORING":{"TRIAGED","CLOSED"},"CLOSED":set()}
        if status not in transitions.get(row["status"],set()):
            raise ValueError("invalid incident status transition")
        db.execute("""UPDATE security_incidents SET status=?,owner_role=?,
          containment_note=?,resolution_note=?,updated_at=? WHERE tenant_id=? AND incident_id=?""",
          (status,owner_role,update_note if status=="CONTAINMENT_RECOMMENDED" else row["containment_note"],
           update_note if status=="CLOSED" else row["resolution_note"],now,tenant_id,incident_id))
        event_type="INCIDENT_"+status
        db.execute("""INSERT INTO security_incident_events
          (event_id,tenant_id,incident_id,event_type,actor,note,occurred_at)
          VALUES(?,?,?,?,?,?,?)""",
          ("IEV-"+uuid4().hex[:12].upper(),tenant_id,incident_id,event_type,actor,update_note,now))
        append_audit(db,tenant_id=tenant_id,event_type="SecurityIncidentStatusChanged",actor=actor,
          payload={"incident_id":incident_id,"from_status":row["status"],"to_status":status,
            "owner_role":owner_role,"update_note":update_note,
            "containment_executed":False,"credential_revocation_executed":False,
            "bank_action_executed":False})
        updated=db.execute("SELECT * FROM security_incidents WHERE tenant_id=? AND incident_id=?",
                           (tenant_id,incident_id)).fetchone()
        return _incident_dict(updated) | {"latest_event":event_type}
