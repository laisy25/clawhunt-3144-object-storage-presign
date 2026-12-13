"""create storage_presign_audit

Revision ID: 0001_storage_audit
Revises:
Create Date: 2026-12-13 23:55:00+00:00

The only table this unit owns: one append-only row per issued presigned link.
Dialect neutral on purpose - PostgreSQL 16 is the production target, SQLite is
what the test suite and a quick local start use, and both accept ``sa.Uuid()``.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_storage_audit"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "storage_presign_audit",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("org_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("bucket", sa.String(length=63), nullable=False),
        sa.Column("object_key", sa.String(length=512), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=True),
        sa.Column("max_bytes", sa.BigInteger(), nullable=True),
        sa.Column("expires_in", sa.Integer(), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "expires_in >= 60 AND expires_in <= 3600",
            name="ck_storage_audit_expires_range",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_storage_presign_audit"),
    )
    op.create_index("ix_storage_presign_audit_org_id", "storage_presign_audit", ["org_id"], unique=False)
    op.create_index("ix_storage_audit_org_created", "storage_presign_audit", ["org_id", "created_at"], unique=False)
    op.create_index("ix_storage_audit_object", "storage_presign_audit", ["object_key"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_storage_audit_object", table_name="storage_presign_audit")
    op.drop_index("ix_storage_audit_org_created", table_name="storage_presign_audit")
    op.drop_index("ix_storage_presign_audit_org_id", table_name="storage_presign_audit")
    op.drop_table("storage_presign_audit")
