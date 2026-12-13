"""L14 bank-integration readiness register.

This records operator-supplied readiness metadata only. It never creates a bank
connection, accepts credentials, transmits customer data or enables bank actions.
"""
from __future__ import annotations
import hashlib, json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4
from .store import connect, append_audit

ALLOWED_STATES = {"missing", "documented_unverified", "reviewed_pending_authorisation"}
REQUIRED_GATES = ("agreement", "data_contract", "security_review", "sandbox", "test_evidence", "operational_owner")

def _canonical(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def init_bank_readiness_store() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS bank_readiness (
          readiness_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          partner_ref TEXT NOT NULL,
          integration_scope TEXT NOT NULL,
          gates_json TEXT NOT NULL,
          open_items_json TEXT NOT NULL,
          readiness_status TEXT NOT NULL,
          external_connection_enabled INTEGER NOT NULL DEFAULT 0,
          source_verification TEXT NOT NULL,
          recorded_by TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          UNIQUE(tenant_id, partner_ref, integration_scope)
        );
        CREATE INDEX IF NOT EXISTS idx_bank_readiness_tenant_time
        ON bank_readiness(tenant_id, recorded_at DESC);
        CREATE TABLE IF NOT EXISTS bank_data_contracts (
          contract_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          partner_ref TEXT NOT NULL,
          contract_ref TEXT NOT NULL,
          version TEXT NOT NULL,
          purpose TEXT NOT NULL,
          purpose_detail TEXT NOT NULL,
          authorised_role TEXT NOT NULL,
          allowed_fields_json TEXT NOT NULL,
          retention_days INTEGER NOT NULL,
          retention_trigger TEXT NOT NULL,
          transmission_channel TEXT NOT NULL,
          lawful_basis_status TEXT NOT NULL,
          data_residency_status TEXT NOT NULL,
          external_connection_enabled INTEGER NOT NULL DEFAULT 0,
          source_verification TEXT NOT NULL,
          recorded_by TEXT NOT NULL,
          recorded_at TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          UNIQUE(tenant_id, partner_ref, contract_ref, version)
        );
        CREATE INDEX IF NOT EXISTS idx_bank_data_contracts_tenant_time
        ON bank_data_contracts(tenant_id, recorded_at DESC);
        """)

def _normalise_gates(gates: dict[str, str]) -> dict[str, str]:
    if set(gates) != set(REQUIRED_GATES):
        raise ValueError("Exactly the six required integration readiness gates must be supplied.")
    if any(v not in ALLOWED_STATES for v in gates.values()):
        raise ValueError("Gate values must be missing, documented_unverified or reviewed_pending_authorisation.")
    return {k: gates[k] for k in REQUIRED_GATES}

def create_bank_readiness(tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    gates = _normalise_gates(data["gates"])
    open_items = [k for k,v in gates.items() if v != "reviewed_pending_authorisation"]
    # Even a fully documented checklist cannot enable a live integration.
    status = "BLOCKED" if open_items else "READY_FOR_INDEPENDENT_AND_BANK_APPROVAL"
    record = {
        "readiness_id": "L14-RD-" + uuid4().hex[:12].upper(),
        "tenant_id": tenant_id,
        "partner_ref": data["partner_ref"],
        "integration_scope": data["integration_scope"],
        "gates": gates,
        "open_items": open_items,
        "readiness_status": status,
        "external_connection_enabled": False,
        "source_verification": "operator_supplied_unverified",
        "recorded_by": actor,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    record["record_hash"] = hashlib.sha256(_canonical(record).encode()).hexdigest()
    with connect() as db:
        db.execute("""INSERT INTO bank_readiness
        (readiness_id,tenant_id,partner_ref,integration_scope,gates_json,open_items_json,
         readiness_status,external_connection_enabled,source_verification,recorded_by,recorded_at,record_hash)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
        (record["readiness_id"],tenant_id,record["partner_ref"],record["integration_scope"],
         _canonical(gates),_canonical(open_items),status,0,record["source_verification"],
         actor,record["recorded_at"],record["record_hash"]))
        append_audit(db,tenant_id=tenant_id,event_type="L14BankReadinessRecorded",actor=actor,
          payload={"readiness_id":record["readiness_id"],"partner_ref":record["partner_ref"],
                   "readiness_status":status,"external_connection_enabled":False,
                   "record_hash":record["record_hash"]})
    return record

def _row_dict(row) -> dict[str, Any]:
    return {"readiness_id":row["readiness_id"],"tenant_id":row["tenant_id"],
      "partner_ref":row["partner_ref"],"integration_scope":row["integration_scope"],
      "gates":json.loads(row["gates_json"]),"open_items":json.loads(row["open_items_json"]),
      "readiness_status":row["readiness_status"],
      "external_connection_enabled":bool(row["external_connection_enabled"]),
      "source_verification":row["source_verification"],"recorded_by":row["recorded_by"],
      "recorded_at":row["recorded_at"],"record_hash":row["record_hash"]}

def list_bank_readiness(tenant_id: str, limit: int=50) -> list[dict[str,Any]]:
    with connect() as db:
        rows=db.execute("SELECT * FROM bank_readiness WHERE tenant_id=? ORDER BY recorded_at DESC LIMIT ?",(tenant_id,limit)).fetchall()
    return [_row_dict(r) for r in rows]

def get_bank_readiness(tenant_id: str, readiness_id: str) -> dict[str,Any] | None:
    with connect() as db:
        row=db.execute("SELECT * FROM bank_readiness WHERE tenant_id=? AND readiness_id=?",(tenant_id,readiness_id)).fetchone()
    return _row_dict(row) if row else None

def readiness_profile() -> dict[str,Any]:
    return {"layer":"L14","status":"blocked_pending_written_authorisation",
      "required_gates":list(REQUIRED_GATES),"allowed_gate_states":sorted(ALLOWED_STATES),
      "external_connection_enabled":False,"credentials_accepted":False,
      "customer_data_transmission_enabled":False,"bank_actions_enabled":False,
      "note":"Checklist entries are operator-supplied and unverified. Completing the checklist does not authorise or establish a bank integration."}


def verify_bank_readiness(tenant_id: str, readiness_id: str) -> dict[str, Any] | None:
    """Verify the stored readiness record hash; this does not verify source documents."""
    record = get_bank_readiness(tenant_id, readiness_id)
    if record is None:
        return None
    supplied_hash = record.pop("record_hash")
    expected_hash = hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()
    valid = __import__("hmac").compare_digest(supplied_hash, expected_hash)
    return {
        "readiness_id": readiness_id,
        "record_integrity": "valid" if valid else "tampered_or_corrupt",
        "record_hash": supplied_hash,
        "source_verification": "operator_supplied_unverified",
        "source_documents_authenticated": False,
        "external_connection_enabled": False,
        "note": "Hash verification checks only the stored record contents. It does not authenticate agreements, bank documents or approvals.",
    }


ALLOWED_CONTRACT_FIELDS = {
    "bank_name", "card_last4", "event_timestamp", "transaction_ref", "amount_minor",
    "currency", "device_ref", "ip_ref", "recipient_ref", "signal_ids", "risk_band", "case_ref",
}


def _contract_dict(row) -> dict[str, Any]:
    return {
        "contract_id": row["contract_id"], "tenant_id": row["tenant_id"],
        "partner_ref": row["partner_ref"], "contract_ref": row["contract_ref"],
        "version": row["version"], "purpose": row["purpose"],
        "purpose_detail": row["purpose_detail"], "authorised_role": row["authorised_role"],
        "allowed_fields": json.loads(row["allowed_fields_json"]),
        "retention_days": row["retention_days"], "retention_trigger": row["retention_trigger"],
        "transmission_channel": row["transmission_channel"],
        "lawful_basis_status": row["lawful_basis_status"],
        "data_residency_status": row["data_residency_status"],
        "external_connection_enabled": bool(row["external_connection_enabled"]),
        "source_verification": row["source_verification"],
        "recorded_by": row["recorded_by"], "recorded_at": row["recorded_at"],
        "record_hash": row["record_hash"],
    }


def create_bank_data_contract(tenant_id: str, data: dict[str, Any], actor: str) -> dict[str, Any]:
    fields = data["allowed_fields"]
    if not fields or len(fields) != len(set(fields)):
        raise ValueError("allowed_fields must contain unique, non-empty fields.")
    if any(field not in ALLOWED_CONTRACT_FIELDS for field in fields):
        raise ValueError("The data contract contains a field outside the FINZANJIR minimised allowlist.")
    contract = {
        "contract_id": "L14-DC-" + uuid4().hex[:12].upper(),
        "tenant_id": tenant_id, **data,
        "allowed_fields": sorted(fields),
        "external_connection_enabled": False,
        "source_verification": "operator_supplied_unverified",
        "recorded_by": actor,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    contract["record_hash"] = hashlib.sha256(_canonical(contract).encode("utf-8")).hexdigest()
    with connect() as db:
        db.execute(
            """INSERT INTO bank_data_contracts
            (contract_id,tenant_id,partner_ref,contract_ref,version,purpose,purpose_detail,
             authorised_role,allowed_fields_json,retention_days,retention_trigger,
             transmission_channel,lawful_basis_status,data_residency_status,
             external_connection_enabled,source_verification,recorded_by,recorded_at,record_hash)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (contract["contract_id"],tenant_id,contract["partner_ref"],contract["contract_ref"],
             contract["version"],contract["purpose"],contract["purpose_detail"],
             contract["authorised_role"],_canonical(contract["allowed_fields"]),
             contract["retention_days"],contract["retention_trigger"],contract["transmission_channel"],
             contract["lawful_basis_status"],contract["data_residency_status"],0,
             contract["source_verification"],actor,contract["recorded_at"],contract["record_hash"]),
        )
        append_audit(db,tenant_id=tenant_id,event_type="L14DataContractRecorded",actor=actor,
                     payload={"contract_id":contract["contract_id"],"partner_ref":contract["partner_ref"],
                              "contract_ref":contract["contract_ref"],"version":contract["version"],
                              "allowed_field_count":len(fields),"external_connection_enabled":False,
                              "record_hash":contract["record_hash"]})
    return contract


def list_bank_data_contracts(tenant_id: str, limit: int=50) -> list[dict[str,Any]]:
    with connect() as db:
        rows=db.execute("SELECT * FROM bank_data_contracts WHERE tenant_id=? ORDER BY recorded_at DESC LIMIT ?",(tenant_id,limit)).fetchall()
    return [_contract_dict(row) for row in rows]


def get_bank_data_contract(tenant_id: str, contract_id: str) -> dict[str,Any] | None:
    with connect() as db:
        row=db.execute("SELECT * FROM bank_data_contracts WHERE tenant_id=? AND contract_id=?",(tenant_id,contract_id)).fetchone()
    return _contract_dict(row) if row else None


def verify_bank_data_contract(tenant_id: str, contract_id: str) -> dict[str,Any] | None:
    contract=get_bank_data_contract(tenant_id,contract_id)
    if contract is None: return None
    supplied=contract.pop("record_hash")
    calculated=hashlib.sha256(_canonical(contract).encode("utf-8")).hexdigest()
    import hmac
    return {"contract_id":contract_id,
            "record_integrity":"valid" if hmac.compare_digest(supplied,calculated) else "tampered_or_corrupt",
            "source_documents_authenticated":False,
            "lawful_basis_approved":False,
            "data_residency_approved":False,
            "external_connection_enabled":False,
            "source_verification":"operator_supplied_unverified",
            "note":"Hash verification checks the stored metadata only. It does not authenticate bank signatures, legal approval, data-sharing authority or transmission security."}


def bank_data_contract_profile(tenant_id: str) -> dict[str,Any]:
    records=list_bank_data_contracts(tenant_id,limit=100)
    return {
      "data_contracts_recorded":len(records),
      "data_contracts_source_authenticated":0,
      "data_contracts_lawful_basis_approved":0,
      "data_contracts_residency_approved":0,
      "data_contract_external_connection_enabled":False,
      "data_contract_allowlist":sorted(ALLOWED_CONTRACT_FIELDS),
      "note":"Contracts are operator-supplied synthetic metadata. No bank signature, lawful basis, residency approval or live data path is verified.",
    }
