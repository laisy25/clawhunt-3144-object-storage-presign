"""Helpers to run the Alembic revision from inside pytest.

The ``alembic.ini`` file is what CI and operators use, but loading it in-process
would also call ``logging.config.fileConfig``, which binds a ``StreamHandler`` to
whatever ``sys.stderr`` pytest is capturing at that moment - and later log records
then fail with "I/O operation on closed file". Building the config without the ini
file keeps the migration logic identical and the log stream intact.
"""

from __future__ import annotations

import os
from pathlib import Path

from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[1]
REVISION = "0001_storage_audit"


def make_config(dsn: str) -> Config:
    """Alembic config pointed at this repo's migrations, with no logging side effects."""

    os.environ["OSS_AUDIT_DSN"] = dsn
    config = Config()
    config.set_main_option("script_location", str(ROOT / "migrations"))
    config.set_main_option("prepend_sys_path", str(ROOT))
    config.set_main_option("sqlalchemy.url", dsn)
    return config


def upgrade(dsn: str, revision: str = "head") -> None:
    command.upgrade(make_config(dsn), revision)


def downgrade(dsn: str, revision: str = "base") -> None:
    command.downgrade(make_config(dsn), revision)


def upgrade_sql(dsn: str, revision: str = "head") -> None:
    """Offline mode: emit the DDL instead of touching a database."""

    command.upgrade(make_config(dsn), revision, sql=True)
