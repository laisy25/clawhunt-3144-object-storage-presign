"""Database plumbing for the optional issue audit.

The storage unit is not the owner of the platform database, so this module stays
deliberately small and **optional**: when ``OSS_AUDIT_DSN`` is unset the toolkit
signs links without touching a database at all (a pure library user, a unit test,
a smoke environment). When it is set, every issued link is written to
``storage_presign_audit`` inside one explicit transaction and committed before the
HTTP response leaves the process.

Why an audit row at all: a presigned URL is a capability that outlives the
request. The platform needs to answer "which user, in which org/site, was handed
a link to which object, for how long" - and the object storage itself only sees
the link, not the human. That is exactly the table this module writes.

Conventions follow the platform rules: UUID primary keys, ``org_id`` / ``site_id``
data scope, UTC timestamps, soft delete via ``deleted_at``.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Iterator, Mapping

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

AUDIT_DSN_ENV = "OSS_AUDIT_DSN"
AUDIT_FAIL_OPEN_ENV = "OSS_AUDIT_FAIL_OPEN"

_ENGINES: dict[str, Engine] = {}
_SESSIONMAKERS: dict[str, sessionmaker[Session]] = {}


def audit_dsn(env: Mapping[str, str] | None = None) -> str | None:
    """Return the configured audit DSN, or ``None`` when auditing is off."""

    source = os.environ if env is None else env
    value = source.get(AUDIT_DSN_ENV)
    if value is None:
        return None
    value = value.strip()
    return value or None


def audit_fail_open(env: Mapping[str, str] | None = None) -> bool:
    """``OSS_AUDIT_FAIL_OPEN=true`` trades an audit gap for availability.

    Default is fail closed: if the row cannot be committed, the link is not
    issued. A capability that cannot be attributed to a user should not exist.
    """

    source = os.environ if env is None else env
    raw = (source.get(AUDIT_FAIL_OPEN_ENV) or "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def get_engine(dsn: str | None = None) -> Engine | None:
    """Build (and cache) one engine per DSN; ``None`` when auditing is disabled."""

    resolved = dsn or audit_dsn()
    if not resolved:
        return None
    engine = _ENGINES.get(resolved)
    if engine is None:
        connect_args: dict[str, object] = {}
        if resolved.startswith("sqlite"):
            # Test/quick-start friendly: the file may be shared by the audit
            # writer, the assertions and the migration runner.
            connect_args = {"check_same_thread": False}
        engine = create_engine(resolved, pool_pre_ping=True, future=True, connect_args=connect_args)
        _ENGINES[resolved] = engine
    return engine


def get_sessionmaker(dsn: str | None = None) -> sessionmaker[Session] | None:
    engine = get_engine(dsn)
    if engine is None:
        return None
    key = str(engine.url)
    factory = _SESSIONMAKERS.get(key)
    if factory is None:
        factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
        _SESSIONMAKERS[key] = factory
    return factory


def dispose_engines() -> None:
    """Drop cached engines (used by tests between DSNs)."""

    for engine in _ENGINES.values():
        engine.dispose()
    _ENGINES.clear()
    _SESSIONMAKERS.clear()


@contextmanager
def session_scope(dsn: str | None = None) -> Iterator[Session]:
    """Context manager yielding a session, rolling back on any exception."""

    factory = get_sessionmaker(dsn)
    if factory is None:  # pragma: no cover - guarded by callers
        raise RuntimeError("audit database is not configured")
    session = factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
