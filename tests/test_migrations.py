"""The three migration steps, executed for real.

The audit table is the only schema this unit owns, and it is delivered as an
Alembic revision so the integration server can run it on PostgreSQL 16 next to
the rest of the platform. A migration that only ever goes up is not a migration,
so the test walks the full cycle on a throwaway SQLite database:

1. ``upgrade head``   - table appears with the platform columns
2. ``downgrade base`` - table disappears again, cleanly
3. ``upgrade head``   - and it comes back, so the revision is re-entrant

The same commands are the ones recorded in ``evidence/migrations.txt``.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text

from app.core.db import dispose_engines
from app.core.models import Base
from tests.alembic_support import REVISION, downgrade, make_config, upgrade, upgrade_sql

TABLE = "storage_presign_audit"

EXPECTED_COLUMNS = {
    "id",
    "org_id",
    "site_id",
    "created_at",
    "created_by",
    "updated_at",
    "deleted_at",
    "action",
    "bucket",
    "object_key",
    "content_type",
    "max_bytes",
    "expires_in",
    "request_id",
}


@pytest.fixture
def migration_dsn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    dsn = "sqlite:///" + (tmp_path / "migrations.db").as_posix()
    monkeypatch.setenv("OSS_AUDIT_DSN", dsn)
    yield dsn
    dispose_engines()


def _tables(dsn: str) -> set[str]:
    engine = create_engine(dsn, future=True)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def _revision(dsn: str) -> str | None:
    engine = create_engine(dsn, future=True)
    try:
        with engine.connect() as connection:
            row = connection.execute(text("SELECT version_num FROM alembic_version")).first()
            return str(row[0]) if row else None
    finally:
        engine.dispose()


def test_upgrade_downgrade_upgrade_cycle(migration_dsn: str) -> None:
    assert TABLE not in _tables(migration_dsn)

    upgrade(migration_dsn)  # step 1
    assert TABLE in _tables(migration_dsn)
    assert _revision(migration_dsn) == REVISION

    downgrade(migration_dsn)  # step 2
    assert TABLE not in _tables(migration_dsn)

    upgrade(migration_dsn)  # step 3
    assert TABLE in _tables(migration_dsn)
    assert _revision(migration_dsn) == REVISION


def test_table_has_the_platform_columns_and_indexes(migration_dsn: str) -> None:
    upgrade(migration_dsn)

    engine = create_engine(migration_dsn, future=True)
    try:
        inspector = inspect(engine)
        columns = {column["name"] for column in inspector.get_columns(TABLE)}
        indexes = {index["name"] for index in inspector.get_indexes(TABLE)}
    finally:
        engine.dispose()

    assert EXPECTED_COLUMNS <= columns
    assert "ix_storage_audit_org_created" in indexes or any("org" in name for name in indexes)


def test_model_and_migration_describe_the_same_table(migration_dsn: str) -> None:
    """Drift guard: a column added to the model must not be missing from the revision."""

    upgrade(migration_dsn)

    engine = create_engine(migration_dsn, future=True)
    try:
        migrated = {column["name"] for column in inspect(engine).get_columns(TABLE)}
    finally:
        engine.dispose()

    declared = {column.name for column in Base.metadata.tables[TABLE].columns}
    assert declared == migrated


def test_expiry_check_constraint_exists_in_the_migration(migration_dsn: str) -> None:
    upgrade(migration_dsn)

    engine = create_engine(migration_dsn, future=True)
    try:
        with engine.connect() as connection:
            ddl = connection.execute(
                text("SELECT sql FROM sqlite_master WHERE type='table' AND name='" + TABLE + "'")
            ).scalar_one()
    finally:
        engine.dispose()

    assert "expires_in" in ddl
    assert "3600" in ddl


def test_migration_renders_sql_for_the_offline_runner(migration_dsn: str, capsys) -> None:
    """``upgrade --sql`` is what a DBA reviews before a production run."""

    upgrade_sql(make_config(migration_dsn).get_main_option("sqlalchemy.url"))

    printed = capsys.readouterr().out
    assert "CREATE TABLE storage_presign_audit" in printed
    assert "expires_in" in printed
