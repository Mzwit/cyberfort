"""Scanning, threats, quarantine, signature content, events, audit and notifications."""
import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, enum_check, uuid_pk
from app.models.enums import (
    ACTOR_TYPES,
    DETECTION_METHODS,
    INTEL_KINDS,
    NET_DIRECTIONS,
    NET_VERDICTS,
    QUARANTINE_STATUS,
    SCAN_STATUS,
    SCAN_TYPES,
    SEVERITY,
    THREAT_STATUS,
    VERDICTS,
)

_DEVICE_FK = {"ondelete": "CASCADE"}


def device_fk(nullable: bool = False, index: bool = False):
    return mapped_column(
        UUID(as_uuid=True), ForeignKey("devices.id", **_DEVICE_FK), nullable=nullable, index=index
    )


class ThreatIntelligenceSource(Base):
    __tablename__ = "threat_intelligence_sources"
    __table_args__ = (CheckConstraint(enum_check("kind", INTEL_KINDS), name="kind"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    kind: Mapped[str] = mapped_column(String(30), nullable=False)
    url: Mapped[str] = mapped_column(String(500), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    sync_cursor: Mapped[dict | None] = mapped_column(JSONB)  # e.g. lastModEndDate for NVD incremental sync
    last_sync_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at_col()


class MalwareSignature(Base):
    __tablename__ = "malware_signatures"
    __table_args__ = (
        CheckConstraint(enum_check("severity", SEVERITY), name="severity"),
        UniqueConstraint("sha256", "signature_set_version"),
        Index("ix_malware_signatures_sha256", "sha256"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    threat_name: Mapped[str] = mapped_column(String(200), nullable=False)
    family: Mapped[str | None] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    signature_set_version: Mapped[int] = mapped_column(Integer, nullable=False)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("threat_intelligence_sources.id", ondelete="SET NULL"))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # false-positive withdrawals
    created_at: Mapped[datetime] = created_at_col()


class YaraRule(Base):
    __tablename__ = "yara_rules"
    __table_args__ = (UniqueConstraint("name", "ruleset_version"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    ruleset_version: Mapped[int] = mapped_column(Integer, nullable=False)
    rule_text: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("threat_intelligence_sources.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created_at_col()


class ScanSession(Base):
    __tablename__ = "scan_sessions"
    __table_args__ = (
        CheckConstraint(enum_check("scan_type", SCAN_TYPES), name="scan_type"),
        CheckConstraint(enum_check("status", SCAN_STATUS), name="status"),
        UniqueConstraint("device_id", "client_scan_id"),
        Index("ix_scan_sessions_device_started", "device_id", "started_at"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    device_id: Mapped[uuid.UUID] = device_fk()
    client_scan_id: Mapped[str] = mapped_column(String(64), nullable=False)  # idempotency key from agent
    scan_type: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    objects_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    threats_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    engine_version: Mapped[str | None] = mapped_column(String(40))
    signature_version: Mapped[str | None] = mapped_column(String(40))
    error: Mapped[str | None] = mapped_column(Text)
    received_at: Mapped[datetime] = created_at_col()


class ScanResult(Base):
    """Non-clean results only (clean files are counted in scan_sessions.objects_scanned, not stored)."""

    __tablename__ = "scan_results"
    __table_args__ = (
        CheckConstraint(enum_check("verdict", VERDICTS), name="verdict"),
        Index("ix_scan_results_sha256", "sha256"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    scan_session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_sessions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    object_path: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64))
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    detection_method: Mapped[str | None] = mapped_column(String(20))
    threat_name: Mapped[str | None] = mapped_column(String(200))
    confidence: Mapped[float | None] = mapped_column(Float)
    explanation: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict | None] = mapped_column(JSONB)


class DetectedThreat(Base):
    __tablename__ = "detected_threats"
    __table_args__ = (
        CheckConstraint(enum_check("severity", SEVERITY), name="severity"),
        CheckConstraint(enum_check("detection_method", DETECTION_METHODS), name="detection_method"),
        CheckConstraint(enum_check("status", THREAT_STATUS), name="status"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        Index("ix_detected_threats_device_status", "device_id", "status"),
        Index("ix_detected_threats_detected_at", "detected_at"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    device_id: Mapped[uuid.UUID] = device_fk()
    scan_result_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scan_results.id", ondelete="SET NULL")
    )
    threat_name: Mapped[str] = mapped_column(String(200), nullable=False)
    family: Mapped[str | None] = mapped_column(String(120))
    category: Mapped[str | None] = mapped_column(String(60))  # trojan/ransomware/spyware/pua/...
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    explanation: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str | None] = mapped_column(String(64))
    object_path: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class QuarantinedFile(Base):
    __tablename__ = "quarantined_files"
    __table_args__ = (CheckConstraint(enum_check("status", QUARANTINE_STATUS), name="status"),)
    id: Mapped[uuid.UUID] = uuid_pk()
    device_id: Mapped[uuid.UUID] = device_fk(index=True)
    threat_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("detected_threats.id", ondelete="SET NULL")
    )
    original_path: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="quarantined")
    quarantined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        CheckConstraint(enum_check("severity", SEVERITY), name="severity"),
        UniqueConstraint("device_id", "client_event_id"),
        Index("ix_security_events_org_occurred", "organisation_id", "occurred_at"),
        Index("ix_security_events_device_occurred", "device_id", "occurred_at"),
        Index("ix_security_events_received_at", "received_at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[uuid.UUID] = device_fk()
    client_event_id: Mapped[str] = mapped_column(String(64), nullable=False)  # idempotency key
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    source: Mapped[str] = mapped_column(String(60), nullable=False)  # agent component that produced it
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    details: Mapped[dict | None] = mapped_column(JSONB)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[datetime] = created_at_col()


class NetworkEvent(Base):
    """Privacy: stores destination host/IP/port only, never full URLs, paths or payloads."""

    __tablename__ = "network_events"
    __table_args__ = (
        CheckConstraint(enum_check("direction", NET_DIRECTIONS), name="direction"),
        CheckConstraint(enum_check("verdict", NET_VERDICTS), name="verdict"),
        CheckConstraint(enum_check("risk", SEVERITY), name="risk"),
        UniqueConstraint("device_id", "client_event_id"),
        Index("ix_network_events_device_occurred", "device_id", "occurred_at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[uuid.UUID] = device_fk()
    client_event_id: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    direction: Mapped[str] = mapped_column(String(10), nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), nullable=False)
    remote_host: Mapped[str | None] = mapped_column(String(255))
    remote_ip: Mapped[str | None] = mapped_column(String(64))
    remote_port: Mapped[int | None] = mapped_column(Integer)
    process_name: Mapped[str | None] = mapped_column(String(260))  # Windows image name / Android package
    verdict: Mapped[str] = mapped_column(String(10), nullable=False)
    risk: Mapped[str] = mapped_column(String(10), nullable=False)
    explanation: Mapped[str | None] = mapped_column(Text)
    received_at: Mapped[datetime] = created_at_col()


class AuditLog(Base):
    """Append-only, hash-chained audit trail. entry_hash = SHA256(prev_hash || canonical JSON of entry)."""

    __tablename__ = "audit_logs"
    __table_args__ = (
        CheckConstraint(enum_check("actor_type", ACTOR_TYPES), name="actor_type"),
        Index("ix_audit_logs_org_created", "organisation_id", "created_at"),
        Index("ix_audit_logs_action", "action"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    organisation_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="SET NULL")
    )
    actor_type: Mapped[str] = mapped_column(String(10), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(40))
    target_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(10), nullable=False, default="success")
    ip: Mapped[str | None] = mapped_column(String(64))
    request_id: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (
        CheckConstraint(enum_check("severity", SEVERITY), name="severity"),
        Index("ix_notifications_org_created", "organisation_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE")
    )  # NULL = visible to all org admins/analysts
    device_id: Mapped[uuid.UUID | None] = device_fk(nullable=True)
    severity: Mapped[str] = mapped_column(String(10), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at_col()


class IntegrityChallenge(Base):
    """Single-use nonce for a Play Integrity request; only its SHA-256 is stored."""

    __tablename__ = "integrity_challenges"
    id: Mapped[uuid.UUID] = uuid_pk()
    device_id: Mapped[uuid.UUID] = device_fk(index=True)
    nonce_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at_col()
