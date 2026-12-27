import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import AuditLog

_AUDIT_WRITE_LOCK = threading.Lock()


def canonical_serialize(record_dict: Dict[str, Any]) -> str:
    return json.dumps(record_dict, sort_keys=True, separators=(",", ":"), default=str)


def compute_record_hash(prev_hash: str, record_payload: Dict[str, Any]) -> str:
    serialized = canonical_serialize(record_payload)
    material = f"{prev_hash}||{serialized}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def append_audit_record(
    db: Session,
    *,
    stage: str,
    actor: str,
    payload: Dict[str, Any],
    incident_id: Optional[str] = None,
    decision: Optional[str] = None,
    rule: Optional[str] = None,
    risk: Optional[float] = None,
    blast_radius: Optional[int] = None,
    prior_state: Optional[Dict[str, Any]] = None,
    verification: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    settings = get_settings()
    with _AUDIT_WRITE_LOCK:
        if settings.DATABASE_URL.startswith("sqlite"):
            try:
                db.execute(text("BEGIN IMMEDIATE"))
            except Exception:
                pass
        last_record = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev_hash = last_record.hash if last_record else settings.AUDIT_GENESIS_HASH

        record_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        ts = datetime.now(timezone.utc)

        hash_input = {
            "record_id": record_id,
            "incident_id": incident_id,
            "stage": stage,
            "timestamp": ts.isoformat(),
            "actor": actor,
            "payload": payload,
            "decision": decision,
            "rule": rule,
            "risk": risk,
            "blast_radius": blast_radius,
            "prior_state": prior_state,
            "verification": verification,
        }
        current_hash = compute_record_hash(prev_hash, hash_input)

        entry = AuditLog(
            record_id=record_id,
            incident_id=incident_id,
            stage=stage,
            timestamp=ts,
            actor=actor,
            payload=payload,
            decision=decision,
            rule=rule,
            risk=risk,
            blast_radius=blast_radius,
            prior_state=prior_state,
            verification=verification,
            prev_hash=prev_hash,
            hash=current_hash,
        )
        db.add(entry)
        db.commit()
        db.refresh(entry)
        return entry


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    settings = get_settings()
    records: List[AuditLog] = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    if not records:
        return {
            "valid": True,
            "total_records": 0,
            "checked_records": 0,
            "broken_at_record_id": None,
            "message": "Audit log is empty; genesis state is valid.",
        }

    expected_prev = settings.AUDIT_GENESIS_HASH
    for idx, rec in enumerate(records):
        if rec.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_records": len(records),
                "checked_records": idx,
                "broken_at_record_id": rec.record_id,
                "message": f"Previous hash mismatch at record {rec.record_id}",
            }

        ts_iso = rec.timestamp.replace(tzinfo=timezone.utc).isoformat() if rec.timestamp.tzinfo is None else rec.timestamp.isoformat()
        hash_input = {
            "record_id": rec.record_id,
            "incident_id": rec.incident_id,
            "stage": rec.stage,
            "timestamp": ts_iso,
            "actor": rec.actor,
            "payload": rec.payload,
            "decision": rec.decision,
            "rule": rec.rule,
            "risk": rec.risk,
            "blast_radius": rec.blast_radius,
            "prior_state": rec.prior_state,
            "verification": rec.verification,
        }
        recomputed = compute_record_hash(rec.prev_hash, hash_input)
        if recomputed != rec.hash:
            return {
                "valid": False,
                "total_records": len(records),
                "checked_records": idx,
                "broken_at_record_id": rec.record_id,
                "message": f"Hash mismatch at record {rec.record_id} (tampering detected)",
            }
        expected_prev = rec.hash

    return {
        "valid": True,
        "total_records": len(records),
        "checked_records": len(records),
        "broken_at_record_id": None,
        "message": f"All {len(records)} audit records verified with intact SHA-256 hash chain.",
    }
