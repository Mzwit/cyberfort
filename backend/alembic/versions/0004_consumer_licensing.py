"""Consumer licensing: licences, billing events, device trial and licence

Revision ID: 0004
Revises: 0003
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "licences",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organisation_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("organisations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column("key_hint", sa.String(8), nullable=False),
        sa.Column("plan", sa.String(40), nullable=False),
        sa.Column("seats", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("customer_email", sa.String(320)),
        sa.Column("provider", sa.String(10), nullable=False),
        sa.Column("provider_ref", sa.String(100)),
        sa.Column("provider_customer_id", sa.String(100)),
        sa.Column("emailed_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="status"),
        sa.CheckConstraint("provider IN ('manual', 'paddle', 'paypal')", name="provider"),
        sa.CheckConstraint("seats >= 1 AND seats <= 1000", name="seats_range"),
        sa.UniqueConstraint("key_hash"),
        sa.UniqueConstraint("provider", "provider_ref"),
    )
    op.create_index("ix_licences_organisation_id", "licences", ["organisation_id"])
    op.create_index("ix_licences_customer_email", "licences", ["customer_email"])
    op.create_table(
        "billing_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("provider", sa.String(10), nullable=False),
        sa.Column("event_id", sa.String(100), nullable=False),
        sa.Column("event_type", sa.String(80), nullable=False),
        sa.Column("outcome", sa.String(40), nullable=False),
        sa.Column("licence_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("licences.id", ondelete="SET NULL")),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("provider", "event_id"),
    )
    op.add_column("devices", sa.Column("trial_ends_at", sa.DateTime(timezone=True)))
    op.add_column("devices", sa.Column("licence_id", postgresql.UUID(as_uuid=True),
                                       sa.ForeignKey("licences.id", ondelete="SET NULL")))
    op.create_index("ix_devices_licence_id", "devices", ["licence_id"])
    op.create_index("ix_devices_hardware_fingerprint", "devices", ["hardware_fingerprint"])


def downgrade() -> None:
    op.drop_index("ix_devices_hardware_fingerprint", "devices")
    op.drop_index("ix_devices_licence_id", "devices")
    op.drop_column("devices", "licence_id")
    op.drop_column("devices", "trial_ends_at")
    op.drop_table("billing_events")
    op.drop_table("licences")
