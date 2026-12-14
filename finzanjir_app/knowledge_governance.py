"""Versioned, provenance-aware synthetic knowledge governance.

This is a controlled knowledge register, not an LLM and not an authoritative source.
Source references are recorded as not_verified unless a separate verification system exists.
"""
from __future__ import annotations
import json
from datetime import datetime, timezone
from uuid import uuid4
from typing import Any
from .store import connect, append_audit

STATUSES={"DRAFT","REVIEW_REQUIRED","APPROVED_FOR_DEMO","REJECTED","SUPERSEDED"}

def _now()->str:
    return datetime.now(timezone.utc).isoformat()

def init_knowledge_store()->None:
    with connect() as db:
        db.executescript("""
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
        """)

def _entry(row:Any)->dict[str,Any]:
    return {
      "entry_id":row["entry_id"],"topic_key":row["topic_key"],
      "question":row["question"],"answer":row["answer"],
      "source_ref":row["source_ref"],"source_title":row["source_title"],
      "source_locator":row["source_locator"],"evidence_summary":row["evidence_summary"],
      "uncertainty":row["uncertainty"],"conflicts":json.loads(row["conflicts_json"]),
      "version":row["version"],"status":row["status"],
      "source_authentication":row["source_authentication"],
      "created_by":row["created_by"],"reviewer_actor":row["reviewer_actor"],
      "reviewer_role":row["reviewer_role"],"review_note":row["review_note"],
      "supersedes_entry_id":row["supersedes_entry_id"],
      "created_at":row["created_at"],"reviewed_at":row["reviewed_at"],
      "authority":"demo_review_only_not_authoritative","data_mode":"synthetic"
    }

def create_knowledge_entry(tenant_id:str,item:dict[str,Any],actor:str)->dict[str,Any]:
    now=_now(); entry_id="KNW-"+uuid4().hex[:12].upper()
    with connect() as db:
        supersedes=item.get("supersedes_entry_id")
        if supersedes:
            prior=db.execute("SELECT topic_key,status FROM knowledge_entries WHERE tenant_id=? AND entry_id=?",
                             (tenant_id,supersedes)).fetchone()
            if not prior: raise ValueError("superseded entry not found in this tenant")
            if prior["topic_key"]!=item["topic_key"]: raise ValueError("superseded entry must use the same topic")
        db.execute("""INSERT INTO knowledge_entries
          (entry_id,tenant_id,topic_key,question,answer,source_ref,source_title,
           source_locator,evidence_summary,uncertainty,conflicts_json,version,status,
           source_authentication,created_by,supersedes_entry_id,created_at)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
          (entry_id,tenant_id,item["topic_key"],item["question"],item["answer"],
           item["source_ref"],item["source_title"],item["source_locator"],
           item["evidence_summary"],item["uncertainty"],
           json.dumps(item["conflicts"],ensure_ascii=False),item["version"],
           "REVIEW_REQUIRED","not_verified",actor,supersedes,now))
        payload={"entry_id":entry_id,"topic_key":item["topic_key"],
          "source_ref":item["source_ref"],"source_authentication":"not_verified",
          "version":item["version"],"status":"REVIEW_REQUIRED",
          "answer_published":False,"data_mode":"synthetic"}
        append_audit(db,tenant_id=tenant_id,event_type="KnowledgeEntrySubmitted",
                     actor=actor,payload=payload)
        row=db.execute("SELECT * FROM knowledge_entries WHERE entry_id=?",(entry_id,)).fetchone()
        return _entry(row)

def list_knowledge_entries(tenant_id:str)->list[dict[str,Any]]:
    with connect() as db:
        rows=db.execute("SELECT * FROM knowledge_entries WHERE tenant_id=? ORDER BY created_at DESC",
                        (tenant_id,)).fetchall()
    return [_entry(r) for r in rows]

def review_knowledge_entry(tenant_id:str,entry_id:str,*,decision:str,
    reviewer_role:str,review_note:str,actor:str)->dict[str,Any]|None:
    allowed={"APPROVE_FOR_DEMO","REJECT","MORE_EVIDENCE_REQUIRED"}
    if decision not in allowed: raise ValueError("unsupported knowledge review decision")
    now=_now()
    status={"APPROVE_FOR_DEMO":"APPROVED_FOR_DEMO","REJECT":"REJECTED",
            "MORE_EVIDENCE_REQUIRED":"REVIEW_REQUIRED"}[decision]
    with connect() as db:
        row=db.execute("SELECT * FROM knowledge_entries WHERE tenant_id=? AND entry_id=?",
                       (tenant_id,entry_id)).fetchone()
        if not row:return None
        if row["status"] not in {"REVIEW_REQUIRED","DRAFT"}:
            raise ValueError("knowledge entry is not in a reviewable state")
        if actor==row["created_by"]:
            raise ValueError("knowledge entry author cannot approve their own entry")
        if decision=="APPROVE_FOR_DEMO" and row["conflicts_json"] not in ("[]",""):
            raise ValueError("conflicting claims must be resolved before demo approval")
        if decision=="APPROVE_FOR_DEMO":
            # Keep only one currently approved demo answer per topic.
            db.execute("""UPDATE knowledge_entries SET status='SUPERSEDED'
              WHERE tenant_id=? AND topic_key=? AND status='APPROVED_FOR_DEMO'""",
              (tenant_id,row["topic_key"]))
        db.execute("""UPDATE knowledge_entries SET status=?,reviewer_actor=?,
          reviewer_role=?,review_note=?,reviewed_at=? WHERE tenant_id=? AND entry_id=?""",
          (status,actor,reviewer_role,review_note,now,tenant_id,entry_id))
        append_audit(db,tenant_id=tenant_id,event_type="KnowledgeEntryReviewed",actor=actor,
          payload={"entry_id":entry_id,"decision":decision,"status":status,
            "source_authentication":"not_verified","authoritative":False,
            "published_for_demo":decision=="APPROVE_FOR_DEMO"})
        updated=db.execute("SELECT * FROM knowledge_entries WHERE tenant_id=? AND entry_id=?",
                           (tenant_id,entry_id)).fetchone()
        return _entry(updated)

def answer_from_knowledge(tenant_id:str,topic_key:str)->dict[str,Any]:
    with connect() as db:
        rows=db.execute("""SELECT * FROM knowledge_entries
          WHERE tenant_id=? AND topic_key=? AND status='APPROVED_FOR_DEMO'
          ORDER BY reviewed_at DESC""",(tenant_id,topic_key)).fetchall()
        pending=db.execute("""SELECT COUNT(*) AS n FROM knowledge_entries
          WHERE tenant_id=? AND topic_key=? AND status='REVIEW_REQUIRED'""",
          (tenant_id,topic_key)).fetchone()["n"]
    if not rows:
        return {"status":"INSUFFICIENT_EVIDENCE","answer":None,"source":None,
          "reason":"No reviewed demo knowledge entry exists for this topic.",
          "pending_review_count":pending,"authority":"not_authoritative"}
    if len(rows)!=1:
        return {"status":"AMBIGUOUS_KNOWLEDGE","answer":None,"source":None,
          "reason":"Multiple active entries exist; human reconciliation is required.",
          "authority":"not_authoritative"}
    entry=_entry(rows[0])
    if entry["conflicts"]:
        return {"status":"CONFLICT_REVIEW_REQUIRED","answer":None,
          "conflicts":entry["conflicts"],"source":None,"authority":"not_authoritative"}
    return {"status":"ANSWER_AVAILABLE_FOR_DEMO","answer":entry["answer"],
      "source":{"source_ref":entry["source_ref"],"title":entry["source_title"],
        "locator":entry["source_locator"],"authentication":entry["source_authentication"],
        "version":entry["version"]},
      "uncertainty":entry["uncertainty"],"authority":"demo_review_only_not_authoritative",
      "risk_engine_effect":False,"data_mode":"synthetic"}
