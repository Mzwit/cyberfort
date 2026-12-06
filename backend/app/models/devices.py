import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, created_at_col, enum_check, uuid_pk
from app.models.enums import DEVICE_STATUS, PLATFORMS


class DevicePlatform(Base):
    """Reference table of supported platforms (seeded by migration)."""

    __tablename__ = "device_platforms"
    __table_args__ = (CheckConstraint(enum_check("code", PLATFORMS), name="code"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(20), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False)
    min_supported_os: Mapped[str] = mapped_column(String(80), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)


class DevicePolicy(Base):
    """Versioned security policy document. Policies are immutable; edits create a new version."""

    __tablename__ = "device_policies"
    __table_args__ = (UniqueConstraint("organisation_id", "name", "version"),)
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    settings: Mapped[dict] = mapped_column(JSONB, nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at_col()


class DeviceGroup(Base):
    __tablename__ = "device_groups"
    __table_args__ = (UniqueConstraint("organisation_id", "name"),)
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("device_policies.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at_col()


class EnrollmentToken(Base):
    """One-time or limited-use secret an admin hands to a device installer. Only the hash is stored."""

    __tablename__ = "enrollment_tokens"
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    label: Mapped[str | None] = mapped_column(String(120))
    group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="SET NULL")
    )
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    use_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at_col()


class Device(Base):
    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(enum_check("status", DEVICE_STATUS), name="status"),
        Index("ix_devices_org_status", "organisation_id", "status"),
        Index("ix_devices_last_seen_at", "last_seen_at"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False
    )
    platform_id: Mapped[int] = mapped_column(Integer, ForeignKey("device_platforms.id"), nullable=False)
    group_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("device_groups.id", ondelete="SET NULL"), index=True
    )
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("device_policies.id", ondelete="SET NULL")
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    os_name: Mapped[str] = mapped_column(String(120), nullable=False)
    os_version: Mapped[str] = mapped_column(String(80), nullable=False)
    os_build: Mapped[str | None] = mapped_column(String(80))
    architecture: Mapped[str | None] = mapped_column(String(20))
    agent_version: Mapped[str] = mapped_column(String(40), nullable=False)
    hardware_fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)  # SHA-256 computed on device
    # Base64 SubjectPublicKeyInfo (EC P-256) of a non-exportable key held on the device; when set, the
    # device secret alone no longer yields a token.
    binding_public_key: Mapped[str | None] = mapped_column(Text)
    binding_last_proof_ms: Mapped[int | None] = mapped_column(BigInteger)
    credential_hash: Mapped[str] = mapped_column(String(64), nullable=False)  # SHA-256 of 256-bit secret
    credential_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    security_state: Mapped[dict | None] = mapped_column(JSONB)  # last reported protection status
    enrolled_at: Mapped[datetime] = created_at_col()
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ip: Mapped[str | None] = mapped_column(String(64))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Consumer edition: set when the device self-enrolled with a free trial (None = managed/enterprise
    # device enrolled with a token, which is not subject to licensing).
    trial_ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    licence_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("licences.id", ondelete="SET NULL"), index=True
    )

    platform: Mapped[DevicePlatform] = relationship(lazy="joined")

    @property
    def key_bound(self) -> bool:
        return self.binding_public_key is not None


class InstalledSoftware(Base):
    """Current software inventory snapshot per device (replaced on each upload)."""

    __tablename__ = "installed_software"
    __table_args__ = (
        UniqueConstraint("device_id", "software_key"),
        Index("ix_installed_software_vendor_product", "normalized_vendor", "normalized_product"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    device_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    software_key: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(300), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(200))
    version: Mapped[str | None] = mapped_column(String(100))
    package_id: Mapped[str | None] = mapped_column(String(300))  # MSI ProductCode / Android package name
    normalized_vendor: Mapped[str | None] = mapped_column(String(200))
    normalized_product: Mapped[str] = mapped_column(String(300), nullable=False)
    cpe23: Mapped[str | None] = mapped_column(String(400))
    install_source: Mapped[str | None] = mapped_column(String(60))  # registry/msi/appx/play/sideload/system
    first_seen_at: Mapped[datetime] = created_at_col()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
