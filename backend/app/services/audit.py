"""Tamper-evident audit logging.

Each row stores prev_hash and entry_hash = SHA256(prev_hash + canonical_json(entry)). A Postgres transaction-level
advisory lock serialises writers so the chain is linear. Verification recomputes every hash; any edited or deleted
row in the middle of the chain breaks it. (Retention purges remove whole prefixes, which is detectable and expected.)
"""
import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.logging import request_id_var
from app.models import AuditLog

GENESIS = "0" * 64
_AUDIT_LOCK_KEY = 0x43594246  # "CYBF"


def _canonical(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str)


def _entry_dict(row: AuditLog) -> dict[str, Any]:
    return {
        "organisation_id": str(row.organisation_id) if row.organisation_id else None,
        "actor_type": row.actor_type,
        "actor_id": row.actor_id,
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "outcome": row.outcome,
        "ip": row.ip,
        "request_id": row.request_id,
        "details": row.details,
        "created_at": row.created_at.astimezone(UTC).isoformat(),
    }


def compute_hash(prev_hash: str, row: AuditLog) -> str:
    return hashlib.sha256((prev_hash + _canonical(_entry_dict(row))).encode()).hexdigest()


def record(
    db: Session,
    *,
    action: str,
    actor_type: str,
    actor_id: str | uuid.UUID | None = None,
    organisation_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: str | uuid.UUID | None = None,
    outcome: str = "success",
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an audit entry in the caller's transaction (committed together with the audited change)."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _AUDIT_LOCK_KEY})
    prev = db.execute(select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)).scalar()
    row = AuditLog(
        organisation_id=organisation_id,
        actor_type=actor_type,
        actor_id=str(actor_id) if actor_id else None,
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id else None,
        outcome=outcome,
        ip=ip,
        request_id=request_id_var.get(),
        details=details,
        # microsecond precision is preserved by timestamptz, so the hash input round-trips exactly
        created_at=datetime.now(UTC),
        prev_hash=prev or GENESIS,
    )
    row.entry_hash = compute_hash(row.prev_hash, row)
    db.add(row)
    db.flush()
    return row


def verify_chain(db: Session, batch: int = 5000) -> dict[str, Any]:
    """Walk the whole chain in id order. Returns {'valid': bool, 'checked': n, 'first_bad_id': id|None}."""
    checked = 0
    expected_prev: str | None = None
    last_id = 0
    while True:
        rows = db.execute(
            select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch)
        ).scalars().all()
        if not rows:
            break
        for row in rows:
            # The first surviving row may follow a retention purge, so its prev_hash is not checked against GENESIS.
            if expected_prev is not None and row.prev_hash != expected_prev:
                return {"valid": False, "checked": checked, "first_bad_id": row.id, "reason": "broken link"}
            if compute_hash(row.prev_hash, row) != row.entry_hash:
                return {"valid": False, "checked": checked, "first_bad_id": row.id, "reason": "hash mismatch"}
            expected_prev = row.entry_hash
            checked += 1
            last_id = row.id
    return {"valid": True, "checked": checked, "first_bad_id": None, "reason": None}
