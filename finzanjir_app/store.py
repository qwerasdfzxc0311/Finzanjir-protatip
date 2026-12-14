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

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # SQLite remains the zero-configuration development/test backend.
    psycopg = None
    dict_row = None

DB_INTEGRITY_ERRORS = (sqlite3.IntegrityError,) + (
    (psycopg.IntegrityError,) if psycopg is not None else ()
)


def _database_url() -> str | None:
    return os.getenv("DATABASE_URL") or os.getenv("FINZANJIR_DATABASE_URL")


class PostgresConnection:
    def __init__(self, url: str):
        if psycopg is None:
            raise RuntimeError("DATABASE_URL is configured but psycopg is not installed")
        normalized_url = url.replace("postgres://", "postgresql://", 1)
        self.raw = psycopg.connect(normalized_url, row_factory=dict_row, connect_timeout=10)

    def execute(self, sql: str, params: tuple[Any, ...] = ()):
        return self.raw.execute(sql.replace("?", "%s"), params)

    def executescript(self, script: str) -> None:
        import re
        script = re.sub(
            r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
            "BIGSERIAL PRIMARY KEY", script, flags=re.IGNORECASE,
        )
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is None:
                self.raw.commit()
            else:
                self.raw.rollback()
        finally:
            self.raw.close()


def connect():
    url = _database_url()
    if url:
        if not url.startswith(("postgres://", "postgresql://")):
            raise RuntimeError("DATABASE_URL must use PostgreSQL")
        return PostgresConnection(url)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def storage_backend() -> str:
    return "postgresql" if _database_url() else "sqlite"

BASELINE_SCHEMA_SQL = """
        CREATE TABLE IF NOT EXISTS cases (
          case_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, transaction_ref TEXT NOT NULL,
          status TEXT NOT NULL, risk_score INTEGER NOT NULL, risk_band TEXT NOT NULL,
          summary_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_cases_tenant_created ON cases(tenant_id, created_at DESC);
        CREATE TABLE IF NOT EXISTS audit_events (
          sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL,
          tenant_id TEXT NOT NULL, case_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL,
          occurred_at TEXT NOT NULL, payload_json TEXT NOT NULL, previous_hash TEXT, record_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_tenant_sequence ON audit_events(tenant_id, sequence);
        CREATE TABLE IF NOT EXISTS case_evidence (
          evidence_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
          evidence_ref TEXT NOT NULL, source_type TEXT NOT NULL, observed_at TEXT NOT NULL,
          reliability INTEGER NOT NULL, description TEXT NOT NULL, limitations TEXT NOT NULL,
          created_at TEXT NOT NULL, UNIQUE(tenant_id, case_id, evidence_ref),
          FOREIGN KEY(case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_case ON case_evidence(tenant_id, case_id, created_at);
        CREATE TABLE IF NOT EXISTS case_graph_edges (
          edge_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
          source_entity_type TEXT NOT NULL, source_entity_ref TEXT NOT NULL,
          relationship_type TEXT NOT NULL, target_entity_type TEXT NOT NULL,
          target_entity_ref TEXT NOT NULL, evidence_ref TEXT NOT NULL,
          observed_at TEXT NOT NULL, declared_confidence INTEGER,
          limitations TEXT NOT NULL, source_authentication TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE(tenant_id, case_id, source_entity_type, source_entity_ref,
                 relationship_type, target_entity_type, target_entity_ref, evidence_ref),
          FOREIGN KEY(case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_graph_edges_case
        ON case_graph_edges(tenant_id, case_id, created_at);
        CREATE TABLE IF NOT EXISTS case_appeals (
          appeal_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
          request_ref TEXT NOT NULL, issue_type TEXT NOT NULL, message TEXT NOT NULL,
          requested_correction TEXT NOT NULL, status TEXT NOT NULL,
          resolution TEXT, reviewer_role TEXT, reviewer_note TEXT,
          created_at TEXT NOT NULL, resolved_at TEXT,
          UNIQUE(tenant_id, request_ref),
          FOREIGN KEY(case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_case_appeals_case
        ON case_appeals(tenant_id, case_id, created_at);
        CREATE TABLE IF NOT EXISTS signal_events (
          event_ref TEXT NOT NULL, tenant_id TEXT NOT NULL,
          payload_hash TEXT NOT NULL, payload_json TEXT NOT NULL,
          detection_json TEXT NOT NULL, detector_version TEXT NOT NULL,
          created_at TEXT NOT NULL,
          PRIMARY KEY(tenant_id, event_ref)
        );
        CREATE INDEX IF NOT EXISTS idx_signal_events_tenant_created
        ON signal_events(tenant_id, created_at);
        CREATE TABLE IF NOT EXISTS case_signal_events (
          tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, event_ref TEXT NOT NULL,
          link_reason TEXT NOT NULL, reviewer_role TEXT NOT NULL, created_at TEXT NOT NULL,
          PRIMARY KEY(tenant_id, case_id, event_ref),
          FOREIGN KEY(case_id) REFERENCES cases(case_id),
          FOREIGN KEY(tenant_id, event_ref) REFERENCES signal_events(tenant_id, event_ref)
        );
        CREATE INDEX IF NOT EXISTS idx_case_signal_events_case
        ON case_signal_events(tenant_id, case_id, created_at);
        CREATE TABLE IF NOT EXISTS case_outcomes (
          outcome_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
          outcome_type TEXT NOT NULL, source_type TEXT NOT NULL, source_ref TEXT NOT NULL,
          label_quality TEXT NOT NULL, note TEXT NOT NULL, recorded_by_role TEXT NOT NULL,
          feedback_eligible INTEGER NOT NULL, created_at TEXT NOT NULL,
          FOREIGN KEY(case_id) REFERENCES cases(case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_case_outcomes_case
        ON case_outcomes(tenant_id, case_id, created_at);



        """

# Applied migration definitions are immutable. Never edit an applied migration;
# append a new version with its own SQL when the schema changes.
MODULE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS research_validations (
  validation_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, hypothesis_id TEXT NOT NULL,
  source_ref TEXT NOT NULL DEFAULT 'SYN-SOURCE-UNSPECIFIED',
  source_description TEXT NOT NULL, collection_method TEXT NOT NULL,
  sample_definition TEXT NOT NULL, period_start TEXT NOT NULL, period_end TEXT NOT NULL,
  alternative_explanations_json TEXT NOT NULL, lawful_basis_assessment TEXT NOT NULL,
  minimised_fields_json TEXT NOT NULL, repeatability_result TEXT NOT NULL,
  data_quality_result TEXT NOT NULL, false_positive_analysis TEXT NOT NULL,
  false_negative_analysis TEXT NOT NULL, privacy_security_review TEXT NOT NULL,
  reviewer_role TEXT NOT NULL, decision TEXT NOT NULL, version TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_research_validations_tenant
ON research_validations(tenant_id, created_at DESC);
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
CREATE TABLE IF NOT EXISTS knowledge_entries (
  entry_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, topic_key TEXT NOT NULL,
  question TEXT NOT NULL, answer TEXT NOT NULL, source_ref TEXT NOT NULL,
  source_title TEXT NOT NULL, source_locator TEXT NOT NULL,
  evidence_summary TEXT NOT NULL, uncertainty TEXT NOT NULL,
  conflicts_json TEXT NOT NULL, version TEXT NOT NULL,
  status TEXT NOT NULL, source_authentication TEXT NOT NULL,
  created_by TEXT NOT NULL, reviewer_actor TEXT, reviewer_role TEXT,
  review_note TEXT, supersedes_entry_id TEXT,
  created_at TEXT NOT NULL, reviewed_at TEXT,
  UNIQUE(tenant_id,topic_key,version)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_topic_status
ON knowledge_entries(tenant_id,topic_key,status,created_at);
CREATE TABLE IF NOT EXISTS verification_runs (
  evidence_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, provider TEXT NOT NULL,
  run_id TEXT NOT NULL, run_number INTEGER NOT NULL, workflow_name TEXT NOT NULL,
  event_name TEXT NOT NULL, conclusion TEXT NOT NULL, commit_sha TEXT NOT NULL,
  branch_name TEXT NOT NULL, environment_fingerprint TEXT NOT NULL,
  test_summary_json TEXT NOT NULL, requirement_ids_json TEXT NOT NULL,
  artifact_digest TEXT, artifact_status TEXT NOT NULL, source_verification TEXT NOT NULL,
  recorded_by TEXT NOT NULL, recorded_at TEXT NOT NULL, record_hash TEXT NOT NULL,
  UNIQUE(tenant_id, provider, run_id)
);
CREATE INDEX IF NOT EXISTS idx_verification_runs_tenant_time
ON verification_runs(tenant_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_runs_commit
ON verification_runs(tenant_id, commit_sha);
CREATE TABLE IF NOT EXISTS verification_finding_events (
  event_id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  source_evidence_id TEXT NOT NULL, requirement_id TEXT NOT NULL, test_name TEXT NOT NULL,
  severity TEXT NOT NULL, status TEXT NOT NULL, defect_ref TEXT, change_ref TEXT,
  retest_evidence_id TEXT, note TEXT NOT NULL, actor TEXT NOT NULL,
  recorded_at TEXT NOT NULL, previous_event_hash TEXT, record_hash TEXT NOT NULL,
  UNIQUE(tenant_id, finding_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_verification_findings_tenant_time
ON verification_finding_events(tenant_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_verification_findings_finding
ON verification_finding_events(tenant_id, finding_id, recorded_at ASC);
CREATE TABLE IF NOT EXISTS bank_readiness (
  readiness_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, partner_ref TEXT NOT NULL,
  integration_scope TEXT NOT NULL, gates_json TEXT NOT NULL, open_items_json TEXT NOT NULL,
  readiness_status TEXT NOT NULL, external_connection_enabled INTEGER NOT NULL DEFAULT 0,
  source_verification TEXT NOT NULL, recorded_by TEXT NOT NULL, recorded_at TEXT NOT NULL,
  record_hash TEXT NOT NULL, UNIQUE(tenant_id, partner_ref, integration_scope)
);
CREATE INDEX IF NOT EXISTS idx_bank_readiness_tenant_time
ON bank_readiness(tenant_id, recorded_at DESC);
CREATE TABLE IF NOT EXISTS bank_data_contracts (
  contract_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, partner_ref TEXT NOT NULL,
  contract_ref TEXT NOT NULL, version TEXT NOT NULL, purpose TEXT NOT NULL,
  purpose_detail TEXT NOT NULL, authorised_role TEXT NOT NULL, allowed_fields_json TEXT NOT NULL,
  retention_days INTEGER NOT NULL, retention_trigger TEXT NOT NULL,
  transmission_channel TEXT NOT NULL, lawful_basis_status TEXT NOT NULL,
  data_residency_status TEXT NOT NULL, external_connection_enabled INTEGER NOT NULL DEFAULT 0,
  source_verification TEXT NOT NULL, recorded_by TEXT NOT NULL, recorded_at TEXT NOT NULL,
  record_hash TEXT NOT NULL, UNIQUE(tenant_id, partner_ref, contract_ref, version)
);
CREATE INDEX IF NOT EXISTS idx_bank_data_contracts_tenant_time
ON bank_data_contracts(tenant_id, recorded_at DESC);
CREATE TABLE IF NOT EXISTS automation_action_intents (
  intent_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, idempotency_key TEXT NOT NULL,
  action_type TEXT NOT NULL, target_ref TEXT NOT NULL, purpose TEXT NOT NULL,
  reason TEXT NOT NULL, status TEXT NOT NULL, requested_by TEXT NOT NULL,
  reviewed_by TEXT, review_note TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE(tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_automation_intents_tenant_time
ON automation_action_intents(tenant_id, created_at DESC);
CREATE TABLE IF NOT EXISTS finzanjir_l15_probe_rows (
  probe_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, payload TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fin_l15_probe_run
ON finzanjir_l15_probe_rows(run_id);
"""

SCHEMA_MIGRATIONS: tuple[tuple[int, str, str], ...] = (
    (1, "baseline_schema", BASELINE_SCHEMA_SQL),
    (2, "module_store_schema", MODULE_SCHEMA_SQL),
)


def _migration_checksum(sql: str) -> str:
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def _apply_migration_sql(db: Any, sql: str) -> None:
    if isinstance(db, PostgresConnection):
        db.executescript(sql)
        return
    for statement in sql.split(";"):
        if statement.strip():
            db.execute(statement)


def _ensure_research_validation_source_ref(db: Any) -> None:
    """Upgrade pre-ledger research validation tables without losing existing rows."""
    if isinstance(db, PostgresConnection):
        columns = {
            row["column_name"] for row in db.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name='research_validations'"
            ).fetchall()
        }
    else:
        columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(research_validations)"
            ).fetchall()
        }
    if "source_ref" not in columns:
        db.execute(
            "ALTER TABLE research_validations ADD COLUMN "
            "source_ref TEXT NOT NULL DEFAULT 'SYN-SOURCE-UNSPECIFIED'"
        )


def init_db() -> None:
    with connect() as db:
        if isinstance(db, PostgresConnection):
            # Serialise schema upgrades across API workers; released at transaction end.
            db.execute("SELECT pg_advisory_xact_lock(?)", (2026121401,))
        else:
            # Hold a write reservation so two local workers cannot race the baseline migration.
            db.execute("BEGIN IMMEDIATE")

        db.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                migration_name TEXT NOT NULL,
                checksum TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )"""
        )
        applied_rows = db.execute(
            "SELECT version, migration_name, checksum FROM schema_migrations ORDER BY version"
        ).fetchall()
        applied = {int(row["version"]): row for row in applied_rows}
        supported_versions = [version for version, _, _ in SCHEMA_MIGRATIONS]
        latest_supported = max(supported_versions, default=0)
        latest_applied = max(applied, default=0)

        if latest_applied > latest_supported:
            raise RuntimeError(
                f"Database schema version {latest_applied} is newer than this application supports ({latest_supported})."
            )

        expected_versions = list(range(1, latest_supported + 1))
        if supported_versions != expected_versions:
            raise RuntimeError("Schema migration versions must be contiguous and start at 1.")

        for version, name, sql in SCHEMA_MIGRATIONS:
            checksum = _migration_checksum(sql)
            existing = applied.get(version)
            if existing is not None:
                if existing["migration_name"] != name or existing["checksum"] != checksum:
                    raise RuntimeError(
                        f"Applied schema migration {version} does not match the checked-in migration definition."
                    )
                continue

            if version != latest_applied + 1:
                raise RuntimeError(
                    f"Cannot apply schema migration {version}; expected {latest_applied + 1}."
                )

            _apply_migration_sql(db, sql)
            if version == 2:
                _ensure_research_validation_source_ref(db)
            db.execute(
                """INSERT INTO schema_migrations
                   (version, migration_name, checksum, applied_at)
                   VALUES(?,?,?,?) ON CONFLICT(version) DO NOTHING""",
                (version, name, checksum, datetime.now(timezone.utc).isoformat()),
            )
            latest_applied = version


def schema_status() -> dict[str, Any]:
    with connect() as db:
        rows = db.execute(
            "SELECT version, migration_name, checksum, applied_at FROM schema_migrations ORDER BY version"
        ).fetchall()
    migrations = [
        {
            "version": int(row["version"]),
            "name": row["migration_name"],
            "checksum": row["checksum"],
            "applied_at": row["applied_at"],
        }
        for row in rows
    ]
    latest_supported = max((version for version, _, _ in SCHEMA_MIGRATIONS), default=0)
    current = migrations[-1]["version"] if migrations else 0
    return {
        "backend": storage_backend(),
        "scope": "all_application_owned_tables",
        "complete_database_migrations": True,
        "current_version": current,
        "latest_supported_version": latest_supported,
        "migration_count": len(migrations),
        "consistent": current == latest_supported and len(migrations) == latest_supported,
        "migrations": migrations,
        "limitations": [
            "All application-owned module tables are versioned by this central migration ledger.",
            "This ledger does not prove backup, restore, replication or storage durability.",
        ],
    }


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
    summary = json.loads(row["summary_json"])
    indicators = summary.get("indicators", []) if isinstance(summary, dict) else []
    return {
        "case_id": row["case_id"], "tenant_id": row["tenant_id"],
        "transaction_ref": row["transaction_ref"], "status": row["status"],
        "risk_score": row["risk_score"], "risk_band": row["risk_band"],
        "rule_version": summary.get("rule_version") if isinstance(summary, dict) else None,
        "rule_manifest_sha256": summary.get("rule_manifest_sha256") if isinstance(summary, dict) else None,
        "reason_codes": [
            item.get("indicator_id") for item in indicators
            if isinstance(item, dict) and isinstance(item.get("indicator_id"), str)
        ],
        "summary": summary,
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
    if decision not in {"NOT_SUBSTANTIATED", "ESCALATE_TO_BANK", "NEED_MORE_INFO"}:
        raise ValueError("unsupported human review outcome")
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
                     payload={"review_outcome": decision, "reason": reason,
                              "legal_finding": False, "bank_action_executed": False})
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


def list_case_events(tenant_id: str, case_id: str) -> list[dict[str, Any]] | None:
    with connect() as db:
        exists = db.execute("SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)).fetchone()
        if not exists:
            return None
        rows = db.execute(
            """SELECT event_id,event_type,actor,occurred_at,payload_json,previous_hash,record_hash
               FROM audit_events WHERE tenant_id=? AND case_id=? ORDER BY sequence""",
            (tenant_id, case_id),
        ).fetchall()
        return [{"event_id": r["event_id"], "event_type": r["event_type"], "actor": r["actor"],
                 "occurred_at": r["occurred_at"], "payload": json.loads(r["payload_json"]),
                 "previous_hash": r["previous_hash"], "record_hash": r["record_hash"]} for r in rows]

def add_case_evidence(tenant_id: str, case_id: str, evidence: dict[str, Any], actor: str) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc).isoformat()
    evidence_id = "EVD-" + uuid4().hex[:12].upper()
    with connect() as db:
        case = db.execute("SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)).fetchone()
        if not case:
            return None
        try:
            db.execute(
                """INSERT INTO case_evidence
                (evidence_id,tenant_id,case_id,evidence_ref,source_type,observed_at,reliability,description,limitations,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (evidence_id, tenant_id, case_id, evidence["evidence_ref"], evidence["source_type"],
                 evidence["observed_at"], evidence["reliability"], evidence["description"],
                 evidence["limitations"], now),
            )
        except DB_INTEGRITY_ERRORS as exc:
            raise ValueError("evidence_ref already exists for this case") from exc
        payload = {"evidence_id": evidence_id, **evidence,
                   "source_authentication": "not_verified", "data_mode": "synthetic"}
        append_audit(db, tenant_id=tenant_id, case_id=case_id,
                     event_type="EvidenceAdded", actor=actor, payload=payload)
        return payload

def list_case_evidence(tenant_id: str, case_id: str) -> list[dict[str, Any]] | None:
    with connect() as db:
        exists = db.execute("SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)).fetchone()
        if not exists:
            return None
        rows = db.execute(
            """SELECT * FROM case_evidence WHERE tenant_id=? AND case_id=? ORDER BY created_at""",
            (tenant_id, case_id),
        ).fetchall()
        return [{"evidence_id": r["evidence_id"], "evidence_ref": r["evidence_ref"],
                 "source_type": r["source_type"], "observed_at": r["observed_at"],
                 "reliability": r["reliability"], "description": r["description"],
                 "limitations": r["limitations"], "created_at": r["created_at"],
                 "source_authentication": "not_verified"} for r in rows]


def add_case_graph_edge(tenant_id: str, case_id: str, edge: dict[str, Any], actor: str) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc).isoformat()
    edge_id = "EDGE-" + uuid4().hex[:12].upper()
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        evidence = db.execute(
            """SELECT 1 FROM case_evidence
               WHERE tenant_id=? AND case_id=? AND evidence_ref=?""",
            (tenant_id, case_id, edge["evidence_ref"]),
        ).fetchone()
        if not evidence:
            raise ValueError("graph edge must reference evidence already attached to this Case")
        try:
            db.execute(
                """INSERT INTO case_graph_edges (
                edge_id,tenant_id,case_id,source_entity_type,source_entity_ref,
                relationship_type,target_entity_type,target_entity_ref,evidence_ref,
                observed_at,declared_confidence,limitations,source_authentication,created_at
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    edge_id, tenant_id, case_id, edge["source_entity_type"],
                    edge["source_entity_ref"], edge["relationship_type"],
                    edge["target_entity_type"], edge["target_entity_ref"],
                    edge["evidence_ref"], edge["observed_at"],
                    edge.get("declared_confidence"), edge["limitations"],
                    "not_verified", now,
                ),
            )
        except DB_INTEGRITY_ERRORS as exc:
            raise ValueError("duplicate graph edge for this Case and evidence reference") from exc
        payload = {
            "edge_id": edge_id, **edge,
            "source_authentication": "not_verified",
            "data_mode": "synthetic",
            "risk_score_effect": False,
        }
        append_audit(
            db, tenant_id=tenant_id, case_id=case_id,
            event_type="GraphEdgeAdded", actor=actor, payload=payload,
        )
        return payload


def list_case_graph(tenant_id: str, case_id: str) -> dict[str, Any] | None:
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        rows = db.execute(
            """SELECT * FROM case_graph_edges
               WHERE tenant_id=? AND case_id=? ORDER BY created_at, edge_id""",
            (tenant_id, case_id),
        ).fetchall()
    nodes: dict[tuple[str, str], dict[str, str]] = {}
    edges: list[dict[str, Any]] = []
    for row in rows:
        source_key = (row["source_entity_type"], row["source_entity_ref"])
        target_key = (row["target_entity_type"], row["target_entity_ref"])
        nodes.setdefault(source_key, {"entity_type": source_key[0], "entity_ref": source_key[1]})
        nodes.setdefault(target_key, {"entity_type": target_key[0], "entity_ref": target_key[1]})
        edges.append({
            "edge_id": row["edge_id"],
            "source": {"entity_type": source_key[0], "entity_ref": source_key[1]},
            "relationship_type": row["relationship_type"],
            "target": {"entity_type": target_key[0], "entity_ref": target_key[1]},
            "evidence_ref": row["evidence_ref"],
            "observed_at": row["observed_at"],
            "declared_confidence": row["declared_confidence"],
            "limitations": row["limitations"],
            "source_authentication": row["source_authentication"],
            "risk_score_effect": False,
        })
    return {
        "case_id": case_id,
        "nodes": list(nodes.values()),
        "edges": edges,
        "inference_performed": False,
        "cross_case_matching": False,
        "data_mode": "synthetic",
    }


def cross_match_entity(tenant_id: str, entity_type: str, entity_ref: str) -> dict[str, Any]:
    with connect() as db:
        rows = db.execute(
            """SELECT edge_id,case_id,source_entity_type,source_entity_ref,
                      relationship_type,target_entity_type,target_entity_ref,
                      evidence_ref,observed_at,declared_confidence,limitations,
                      source_authentication
               FROM case_graph_edges
               WHERE tenant_id=? AND (
                 (source_entity_type=? AND source_entity_ref=?) OR
                 (target_entity_type=? AND target_entity_ref=?)
               )
               ORDER BY created_at DESC LIMIT 200""",
            (tenant_id, entity_type, entity_ref, entity_type, entity_ref),
        ).fetchall()
    matches = [{
        "edge_id": row["edge_id"],
        "case_id": row["case_id"],
        "source": {"entity_type": row["source_entity_type"], "entity_ref": row["source_entity_ref"]},
        "relationship_type": row["relationship_type"],
        "target": {"entity_type": row["target_entity_type"], "entity_ref": row["target_entity_ref"]},
        "evidence_ref": row["evidence_ref"],
        "observed_at": row["observed_at"],
        "declared_confidence": row["declared_confidence"],
        "limitations": row["limitations"],
        "source_authentication": row["source_authentication"],
    } for row in rows]
    return {
        "query": {"entity_type": entity_type, "entity_ref": entity_ref},
        "match_basis": "exact_reference_match",
        "matches": matches,
        "match_count": len(matches),
        "finding": False,
        "risk_score_effect": False,
        "cross_tenant_search": False,
        "data_mode": "synthetic",
        "limitations": [
            "Exact reference equality only; no fuzzy identity resolution is performed.",
            "A shared identifier does not establish common control, wrongdoing or fraud.",
            "Only explicit graph edges with attached Case evidence are searched.",
            "Source authentication remains not_verified.",
        ],
    }


def create_case_appeal(
    tenant_id: str, case_id: str, appeal: dict[str, Any], actor: str
) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc).isoformat()
    appeal_id = "APL-" + uuid4().hex[:12].upper()
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        try:
            db.execute(
                """INSERT INTO case_appeals (
                appeal_id,tenant_id,case_id,request_ref,issue_type,message,
                requested_correction,status,created_at
                ) VALUES (?,?,?,?,?,?,?,?,?)""",
                (appeal_id, tenant_id, case_id, appeal["request_ref"],
                 appeal["issue_type"], appeal["message"],
                 appeal["requested_correction"], "RECEIVED", now),
            )
        except DB_INTEGRITY_ERRORS as exc:
            raise ValueError("request_ref already exists for this tenant") from exc
        payload = {
            "appeal_id": appeal_id, "request_ref": appeal["request_ref"],
            "issue_type": appeal["issue_type"], "status": "RECEIVED",
            "correction_applied": False, "data_mode": "synthetic",
        }
        append_audit(
            db, tenant_id=tenant_id, case_id=case_id,
            event_type="CitizenAppealReceived", actor=actor, payload=payload,
        )
        row = db.execute(
            "SELECT * FROM case_appeals WHERE appeal_id=?", (appeal_id,)
        ).fetchone()
        return _appeal_dict(row)


def _appeal_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "appeal_id": row["appeal_id"],
        "case_id": row["case_id"],
        "request_ref": row["request_ref"],
        "issue_type": row["issue_type"],
        "message": row["message"],
        "requested_correction": row["requested_correction"],
        "status": row["status"],
        "resolution": row["resolution"],
        "reviewer_role": row["reviewer_role"],
        "reviewer_note": row["reviewer_note"],
        "created_at": row["created_at"],
        "resolved_at": row["resolved_at"],
        "correction_applied": False,
        "data_mode": "synthetic",
    }


def list_case_appeals(tenant_id: str, case_id: str) -> list[dict[str, Any]] | None:
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        rows = db.execute(
            """SELECT * FROM case_appeals
               WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC""",
            (tenant_id, case_id),
        ).fetchall()
        return [_appeal_dict(row) for row in rows]


def resolve_case_appeal(
    tenant_id: str, appeal_id: str, *, resolution: str,
    reviewer_role: str, reviewer_note: str, actor: str
) -> dict[str, Any] | None:
    allowed = {
        "CORRECTION_ACCEPTED_FOR_PROCESSING",
        "NO_CHANGE_REQUIRED",
        "MORE_INFORMATION_REQUIRED",
    }
    if resolution not in allowed:
        raise ValueError("unsupported appeal resolution")
    now = datetime.now(timezone.utc).isoformat()
    status = "UNDER_REVIEW" if resolution == "MORE_INFORMATION_REQUIRED" else "RESOLVED"
    with connect() as db:
        row = db.execute(
            "SELECT * FROM case_appeals WHERE tenant_id=? AND appeal_id=?",
            (tenant_id, appeal_id),
        ).fetchone()
        if not row:
            return None
        if row["status"] == "RESOLVED":
            raise ValueError("appeal is already resolved")
        db.execute(
            """UPDATE case_appeals
               SET status=?,resolution=?,reviewer_role=?,reviewer_note=?,resolved_at=?
               WHERE tenant_id=? AND appeal_id=?""",
            (status, resolution, reviewer_role, reviewer_note, now, tenant_id, appeal_id),
        )
        append_audit(
            db, tenant_id=tenant_id, case_id=row["case_id"],
            event_type="CitizenAppealReviewed", actor=actor,
            payload={
                "appeal_id": appeal_id, "resolution": resolution, "status": status,
                "correction_applied": False,
                "note": "This records a review outcome only; it does not modify source evidence or bank records.",
            },
        )
        updated = db.execute(
            "SELECT * FROM case_appeals WHERE tenant_id=? AND appeal_id=?",
            (tenant_id, appeal_id),
        ).fetchone()
        return _appeal_dict(updated)


def record_case_outcome(
    tenant_id: str, case_id: str, outcome: dict[str, Any], actor: str
) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc).isoformat()
    outcome_id = "OUT-" + uuid4().hex[:12].upper()
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        feedback_eligible = False  # Synthetic labels must never train or calibrate production rules.
        db.execute(
            """INSERT INTO case_outcomes (
            outcome_id,tenant_id,case_id,outcome_type,source_type,source_ref,
            label_quality,note,recorded_by_role,feedback_eligible,created_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                outcome_id, tenant_id, case_id, outcome["outcome_type"],
                outcome["source_type"], outcome["source_ref"],
                "synthetic_test_label", outcome["note"], outcome["recorded_by_role"],
                1 if feedback_eligible else 0, now,
            ),
        )
        payload = {
            "outcome_id": outcome_id, "outcome_type": outcome["outcome_type"],
            "source_type": outcome["source_type"], "source_ref": outcome["source_ref"],
            "label_quality": "synthetic_test_label",
            "feedback_eligible": False, "data_mode": "synthetic",
        }
        append_audit(
            db, tenant_id=tenant_id, case_id=case_id,
            event_type="CaseOutcomeRecorded", actor=actor, payload=payload,
        )
        row = db.execute(
            "SELECT * FROM case_outcomes WHERE outcome_id=?", (outcome_id,)
        ).fetchone()
        return _outcome_dict(row)


def _outcome_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "outcome_id": row["outcome_id"],
        "case_id": row["case_id"],
        "outcome_type": row["outcome_type"],
        "source_type": row["source_type"],
        "source_ref": row["source_ref"],
        "label_quality": row["label_quality"],
        "note": row["note"],
        "recorded_by_role": row["recorded_by_role"],
        "feedback_eligible": bool(row["feedback_eligible"]),
        "created_at": row["created_at"],
        "data_mode": "synthetic",
    }


def list_case_outcomes(tenant_id: str, case_id: str) -> list[dict[str, Any]] | None:
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        rows = db.execute(
            """SELECT * FROM case_outcomes
               WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC""",
            (tenant_id, case_id),
        ).fetchall()
        return [_outcome_dict(row) for row in rows]


def record_signal_event(
    tenant_id: str, payload: dict[str, Any], detection: dict[str, Any]
) -> dict[str, Any]:
    event_ref = payload["event"]["transaction_ref"]
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    created_at = datetime.now(timezone.utc).isoformat()
    detector_version = "sig-shadow-v1.0.0"
    with connect() as db:
        existing = db.execute(
            "SELECT * FROM signal_events WHERE tenant_id=? AND event_ref=?",
            (tenant_id, event_ref),
        ).fetchone()
        if existing:
            if existing["payload_hash"] != payload_hash:
                raise ValueError("event reference already exists with a different payload")
            return {
                "event_ref": event_ref,
                "detection": json.loads(existing["detection_json"]),
                "detector_version": existing["detector_version"],
                "created_at": existing["created_at"],
                "replayed": True,
                "data_mode": "synthetic",
            }
        db.execute(
            """INSERT INTO signal_events (
            event_ref,tenant_id,payload_hash,payload_json,detection_json,
            detector_version,created_at
            ) VALUES (?,?,?,?,?,?,?)""",
            (
                event_ref, tenant_id, payload_hash, canonical,
                json.dumps(detection, ensure_ascii=False, sort_keys=True),
                detector_version, created_at,
            ),
        )
        append_audit(
            db, tenant_id=tenant_id, event_type="SyntheticSignalEventReceived",
            actor="demo-signal-ingestion", payload={
                "event_ref": event_ref, "payload_hash": payload_hash,
                "detector_version": detector_version,
                "detected_candidate_count": detection["detected_candidate_count"],
                "risk_score_effect": False, "case_creation": False,
            },
        )
        return {
            "event_ref": event_ref,
            "detection": detection,
            "detector_version": detector_version,
            "created_at": created_at,
            "replayed": False,
            "data_mode": "synthetic",
        }


def get_signal_event(tenant_id: str, event_ref: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute(
            "SELECT * FROM signal_events WHERE tenant_id=? AND event_ref=?",
            (tenant_id, event_ref),
        ).fetchone()
    if not row:
        return None
    return {
        "event_ref": row["event_ref"],
        "payload": json.loads(row["payload_json"]),
        "detection": json.loads(row["detection_json"]),
        "detector_version": row["detector_version"],
        "created_at": row["created_at"],
        "data_mode": "synthetic",
    }


def list_signal_events(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT event_ref,detector_version,created_at,detection_json
               FROM signal_events WHERE tenant_id=? ORDER BY created_at DESC LIMIT 200""",
            (tenant_id,),
        ).fetchall()
    return [{
        "event_ref": row["event_ref"],
        "detector_version": row["detector_version"],
        "created_at": row["created_at"],
        "detected_candidate_count": json.loads(row["detection_json"])["detected_candidate_count"],
        "data_mode": "synthetic",
    } for row in rows]


def link_signal_event_to_case(
    tenant_id: str, case_id: str, event_ref: str, *,
    link_reason: str, reviewer_role: str, actor: str
) -> dict[str, Any] | None:
    now = datetime.now(timezone.utc).isoformat()
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        event = db.execute(
            "SELECT detector_version,detection_json FROM signal_events WHERE tenant_id=? AND event_ref=?",
            (tenant_id, event_ref),
        ).fetchone()
        if not case or not event:
            return None
        existing = db.execute(
            """SELECT * FROM case_signal_events
               WHERE tenant_id=? AND case_id=? AND event_ref=?""",
            (tenant_id, case_id, event_ref),
        ).fetchone()
        if existing:
            return {
                "case_id": case_id, "event_ref": event_ref,
                "link_reason": existing["link_reason"],
                "reviewer_role": existing["reviewer_role"],
                "created_at": existing["created_at"],
                "replayed": True,
                "risk_score_effect": False,
                "case_creation": False,
                "bank_action": False,
            }
        db.execute(
            """INSERT INTO case_signal_events
               (tenant_id,case_id,event_ref,link_reason,reviewer_role,created_at)
               VALUES (?,?,?,?,?,?)""",
            (tenant_id, case_id, event_ref, link_reason, reviewer_role, now),
        )
        append_audit(
            db, tenant_id=tenant_id, case_id=case_id,
            event_type="SignalEventLinkedToCase", actor=actor,
            payload={
                "event_ref": event_ref, "link_reason": link_reason,
                "reviewer_role": reviewer_role,
                "detector_version": event["detector_version"],
                "risk_score_effect": False, "bank_action": False,
            },
        )
        return {
            "case_id": case_id, "event_ref": event_ref,
            "link_reason": link_reason, "reviewer_role": reviewer_role,
            "created_at": now, "replayed": False,
            "risk_score_effect": False, "case_creation": False, "bank_action": False,
        }


def list_case_signal_events(tenant_id: str, case_id: str) -> list[dict[str, Any]] | None:
    with connect() as db:
        case = db.execute(
            "SELECT 1 FROM cases WHERE tenant_id=? AND case_id=?", (tenant_id, case_id)
        ).fetchone()
        if not case:
            return None
        rows = db.execute(
            """SELECT cse.event_ref,cse.link_reason,cse.reviewer_role,cse.created_at,
                      se.detector_version,se.detection_json
               FROM case_signal_events cse
               JOIN signal_events se
                 ON se.tenant_id=cse.tenant_id AND se.event_ref=cse.event_ref
               WHERE cse.tenant_id=? AND cse.case_id=?
               ORDER BY cse.created_at DESC""",
            (tenant_id, case_id),
        ).fetchall()
    return [{
        "event_ref": row["event_ref"],
        "link_reason": row["link_reason"],
        "reviewer_role": row["reviewer_role"],
        "created_at": row["created_at"],
        "detector_version": row["detector_version"],
        "detected_candidate_count": json.loads(row["detection_json"])["detected_candidate_count"],
        "risk_score_effect": False,
        "bank_action": False,
    } for row in rows]
