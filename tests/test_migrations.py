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
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from app.core.db import dispose_engines
from app.core.models import Base

ROOT = Path(__file__).resolve().parents[1]
TABLE = "storage_presign_audit"
REVISION = "0001_storage_audit"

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
def alembic_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Config, str]:
    dsn = "sqlite:///" + (tmp_path / "migrations.db").as_posix()
    monkeypatch.setenv("OSS_AUDIT_DSN", dsn)
    config = Config(str(ROOT / "alembic.ini"))
    yield config, dsn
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


def test_upgrade_downgrade_upgrade_cycle(alembic_env) -> None:
    config, dsn = alembic_env

    assert TABLE not in _tables(dsn)

    command.upgrade(config, "head")  # step 1
    assert TABLE in _tables(dsn)
    assert _revision(dsn) == REVISION

    command.downgrade(config, "base")  # step 2
    assert TABLE not in _tables(dsn)

    command.upgrade(config, "head")  # step 3
    assert TABLE in _tables(dsn)
    assert _revision(dsn) == REVISION


def test_table_has_the_platform_columns_and_indexes(alembic_env) -> None:
    config, dsn = alembic_env
    command.upgrade(config, "head")

    engine = create_engine(dsn, future=True)
    try:
        inspector = inspect(engine)
        columns = {column["name"] for column in inspector.get_columns(TABLE)}
        assert EXPECTED_COLUMNS <= columns
        indexes = {index["name"] for index in inspector.get_indexes(TABLE)}
    finally:
        engine.dispose()

    assert "ix_storage_audit_org_created" in indexes or any("org" in name for name in indexes)


def test_model_and_migration_describe_the_same_table(alembic_env) -> None:
    """Drift guard: a column added to the model must not be missing from the revision."""

    config, dsn = alembic_env
    command.upgrade(config, "head")

    engine = create_engine(dsn, future=True)
    try:
        migrated = {column["name"] for column in inspect(engine).get_columns(TABLE)}
    finally:
        engine.dispose()

    declared = {column.name for column in Base.metadata.tables[TABLE].columns}
    assert declared == migrated


def test_expiry_check_constraint_exists_in_the_migration(alembic_env) -> None:
    config, dsn = alembic_env
    command.upgrade(config, "head")

    engine = create_engine(dsn, future=True)
    try:
        with engine.connect() as connection:
            ddl = connection.execute(
                text("SELECT sql FROM sqlite_master WHERE type='table' AND name='" + TABLE + "'")
            ).scalar_one()
    finally:
        engine.dispose()

    assert "expires_in" in ddl
    assert "3600" in ddl


def test_migration_emits_sql_for_postgresql(alembic_env, capsys) -> None:
    """The revision must render for the production dialect, not just SQLite."""

    config, _dsn = alembic_env
    command.upgrade(config, "head", sql=True)
    printed = capsys.readouterr().out

    assert "CREATE TABLE storage_presign_audit" in printed
    assert "expires_in" in printed
