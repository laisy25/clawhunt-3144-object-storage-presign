"""Issue audit for presigned links (optional, env gated, fail closed by default).

``record_issue`` is called by the HTTP layer *before* the link is returned to the
client. It is intentionally boring: build one row, ``commit()`` explicitly, and
turn any database failure into a refusal to sign (unless the operator opted into
``OSS_AUDIT_FAIL_OPEN=true``).

Why "explicit commit" matters here: a capability URL is a security relevant act.
If the write stays pending in a session that is later discarded, the platform has
handed out a credential it cannot attribute to anybody. Committing before the
response is built is what makes "who got this link" answerable.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from app.core.db import audit_dsn, audit_fail_open, session_scope
from app.core.models import StoragePresignAudit
from app.core.storage.errors import AuditWriteError

logger = logging.getLogger("app.core.audit")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_uuid(value: object, field: str) -> uuid.UUID | None:
    """Best effort conversion; the HTTP layer already validated these ids."""

    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(field + " is not a UUID") from exc


def record_issue(
    *,
    action: str,
    org_id: object,
    site_id: object,
    created_by: object,
    bucket: str,
    object_key: str,
    expires_in: int,
    request_id: str,
    content_type: str | None = None,
    max_bytes: int | None = None,
    dsn: str | None = None,
) -> str | None:
    """Persist one issued-link row and return its id (``None`` when auditing is off).

    Raises :class:`AuditWriteError` when the row cannot be committed and the
    deployment did not opt into fail-open behaviour.
    """

    resolved_dsn = dsn or audit_dsn()
    if not resolved_dsn:
        # Auditing is off: this unit still works as a plain library.
        return None

    now = _utc_now()
    row = StoragePresignAudit(
        id=uuid.uuid4(),
        org_id=_as_uuid(org_id, "org_id"),
        site_id=_as_uuid(site_id, "site_id"),
        created_at=now,
        created_by=_as_uuid(created_by, "created_by"),
        updated_at=now,
        deleted_at=None,
        action=str(action)[:32],
        bucket=str(bucket)[:63],
        object_key=str(object_key)[:512],
        content_type=(str(content_type)[:128] if content_type else None),
        max_bytes=int(max_bytes) if max_bytes is not None else None,
        expires_in=int(expires_in),
        request_id=str(request_id)[:64],
    )

    try:
        with session_scope(resolved_dsn) as session:
            session.add(row)
            session.commit()  # explicit: the row must exist before the link does
    except (SQLAlchemyError, RuntimeError) as exc:
        if audit_fail_open():
            logger.warning(
                "storage.audit.write_failed_but_fail_open",
                extra={"request_id": request_id, "action": action},
            )
            return None
        logger.error(
            "storage.audit.write_failed",
            extra={"request_id": request_id, "action": action},
        )
        raise AuditWriteError("the issue audit could not be persisted") from exc

    logger.info(
        "storage.audit.issued",
        extra={"request_id": request_id, "action": action, "audit_id": str(row.id)},
    )
    return str(row.id)


def audit_is_enabled(dsn: str | None = None) -> bool:
    return bool(dsn or audit_dsn())


def audit_row_as_dict(row: Any) -> dict[str, Any]:
    """Small helper for tests/ops: a JSON friendly view of an audit row."""

    return {
        "id": str(row.id),
        "org_id": str(row.org_id),
        "site_id": str(row.site_id),
        "action": row.action,
        "bucket": row.bucket,
        "object_key": row.object_key,
        "content_type": row.content_type,
        "max_bytes": row.max_bytes,
        "expires_in": row.expires_in,
        "request_id": row.request_id,
        "created_at": row.created_at,
    }
