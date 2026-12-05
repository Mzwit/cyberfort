"""Data retention purge. Run daily (cron / Celery beat in Phase 5)."""
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models import AuditLog, NetworkEvent, Notification, RefreshToken, SecurityEvent
from app.services import audit


def purge(db: Session, settings: Settings, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(UTC)
    plan = [
        ("security_events", SecurityEvent, SecurityEvent.occurred_at, settings.retention_security_events_days),
        ("network_events", NetworkEvent, NetworkEvent.occurred_at, settings.retention_network_events_days),
        ("notifications", Notification, Notification.created_at, settings.retention_notifications_days),
        ("audit_logs", AuditLog, AuditLog.created_at, settings.retention_audit_logs_days),
    ]
    counts: dict[str, int] = {}
    for name, model, col, days in plan:
        counts[name] = db.execute(delete(model).where(col < now - timedelta(days=days))).rowcount or 0
    counts["refresh_tokens"] = db.execute(
        delete(RefreshToken).where(RefreshToken.expires_at < now - timedelta(days=1))
    ).rowcount or 0
    audit.record(db, action="retention.purge", actor_type="system", details=counts)
    db.commit()
    return counts
