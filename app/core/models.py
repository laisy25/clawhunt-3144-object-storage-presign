"""SQLAlchemy models owned by the storage unit.

One table, ``storage_presign_audit``: an append-only log of every presigned link
handed out. It follows the platform wide column conventions (UUID ``id``,
``org_id`` / ``site_id`` data scope, UTC ``created_at`` / ``updated_at``, soft
delete through ``deleted_at``) so the integration server can mount it on the same
metadata as the rest of the member space schema.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Index, Integer, String, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for this unit (mount it or merge it with the platform base)."""


class StoragePresignAudit(Base):
    """One issued presigned link: who, which scope, which object, how long."""

    __tablename__ = "storage_presign_audit"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False, index=True)
    site_id: Mapped[uuid.UUID] = mapped_column(Uuid(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_by: Mapped[uuid.UUID | None] = mapped_column(Uuid(), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    action: Mapped[str] = mapped_column(String(32), nullable=False)
    bucket: Mapped[str] = mapped_column(String(63), nullable=False)
    object_key: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    max_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    expires_in: Mapped[int] = mapped_column(Integer, nullable=False)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (
        CheckConstraint("expires_in >= 60 AND expires_in <= 3600", name="ck_storage_audit_expires_range"),
        Index("ix_storage_audit_org_created", "org_id", "created_at"),
        Index("ix_storage_audit_object", "object_key"),
    )

    def __repr__(self) -> str:  # noqa: D105 - no secrets in this model
        return (
            "StoragePresignAudit(action="
            + self.action
            + ", org_id="
            + str(self.org_id)
            + ", object_key="
            + self.object_key
            + ")"
        )
