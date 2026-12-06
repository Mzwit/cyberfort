"""Consumer licensing: licence keys sold through a payment provider, and the provider events behind them."""
import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, enum_check, uuid_pk
from app.models.enums import LICENCE_PROVIDERS, LICENCE_STATUS


class Licence(Base):
    """A licence key. Only a SHA-256 of the normalised key is stored; the key is shown or emailed once."""

    __tablename__ = "licences"
    __table_args__ = (
        CheckConstraint(enum_check("status", LICENCE_STATUS), name="status"),
        CheckConstraint(enum_check("provider", LICENCE_PROVIDERS), name="provider"),
        CheckConstraint("seats >= 1 AND seats <= 1000", name="seats_range"),
        UniqueConstraint("provider", "provider_ref"),
    )
    id: Mapped[uuid.UUID] = uuid_pk()
    organisation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    key_hint: Mapped[str] = mapped_column(String(8), nullable=False)  # last characters, for support
    plan: Mapped[str] = mapped_column(String(40), nullable=False, default="personal")
    seats: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # None = does not expire
    customer_email: Mapped[str | None] = mapped_column(String(320), index=True)
    provider: Mapped[str] = mapped_column(String(10), nullable=False, default="manual")
    provider_ref: Mapped[str | None] = mapped_column(String(100))  # subscription or transaction id
    provider_customer_id: Mapped[str | None] = mapped_column(String(100))
    emailed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at_col()
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BillingEvent(Base):
    """Every payment-provider webhook received, for idempotency and for audit."""

    __tablename__ = "billing_events"
    __table_args__ = (UniqueConstraint("provider", "event_id"),)
    id: Mapped[uuid.UUID] = uuid_pk()
    provider: Mapped[str] = mapped_column(String(10), nullable=False)
    event_id: Mapped[str] = mapped_column(String(100), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    outcome: Mapped[str] = mapped_column(String(40), nullable=False)
    licence_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("licences.id", ondelete="SET NULL")
    )
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    received_at: Mapped[datetime] = created_at_col()
