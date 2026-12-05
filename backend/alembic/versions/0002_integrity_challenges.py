"""Play Integrity challenges

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "integrity_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("device_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("nonce_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], name=op.f("fk_integrity_challenges_device_id_devices"),
                                ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integrity_challenges")),
        sa.UniqueConstraint("nonce_hash", name=op.f("uq_integrity_challenges_nonce_hash")),
    )
    op.create_index(op.f("ix_integrity_challenges_device_id"), "integrity_challenges", ["device_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_integrity_challenges_device_id"), table_name="integrity_challenges")
    op.drop_table("integrity_challenges")
