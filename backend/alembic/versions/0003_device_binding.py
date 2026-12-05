"""Device key binding

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("binding_public_key", sa.Text(), nullable=True))
    op.add_column("devices", sa.Column("binding_last_proof_ms", sa.BigInteger(), nullable=True))


def downgrade() -> None:
    op.drop_column("devices", "binding_last_proof_ms")
    op.drop_column("devices", "binding_public_key")
