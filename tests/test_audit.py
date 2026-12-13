"""The optional issue audit: one committed row per issued link.

Review checklist item: a write endpoint must commit before it answers. A
presigned URL is a capability that outlives the request, so "who was handed a
link to which object, for how long" has to be durable *before* the link leaves
the process. These tests prove that by reading the row back over a **separate
connection** - a row still sitting in a session would not be visible there.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.db import dispose_engines, get_sessionmaker
from app.core.models import StoragePresignAudit
from tests.conftest import ORG_A, SITE_A

ROOT = Path(__file__).resolve().parents[1]
UPLOAD = "/api/storage/upload-url"


def _migrate(dsn: str) -> None:
    config = Config(str(ROOT / "alembic.ini"))
    command.upgrade(config, "head")


@pytest.fixture
def audit_dsn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    dsn = "sqlite:///" + (tmp_path / "audit.db").as_posix()
    monkeypatch.setenv("OSS_AUDIT_DSN", dsn)
    _migrate(dsn)
    yield dsn
    dispose_engines()


def _rows(dsn: str) -> list[StoragePresignAudit]:
    engine = create_engine(dsn, future=True)
    try:
        with Session(engine) as session:
            return list(session.scalars(select(StoragePresignAudit).order_by(StoragePresignAudit.created_at)))
    finally:
        engine.dispose()


def _payload(**overrides):
    body = {
        "business_prefix": "kb/sop",
        "content_type": "application/pdf",
        "max_bytes": 4096,
        "expires": 300,
    }
    body.update(overrides)
    return body


def test_upload_url_commits_one_row_visible_from_another_connection(api_client, headers_a, audit_dsn) -> None:
    response = api_client.post(UPLOAD, json=_payload(), headers=headers_a)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["audit_id"], "the endpoint must report the audit row it committed"

    rows = _rows(audit_dsn)  # separate engine, separate connection: proves commit
    assert len(rows) == 1
    row = rows[0]
    assert str(row.id) == body["audit_id"]
    assert str(row.org_id) == ORG_A
    assert str(row.site_id) == SITE_A
    assert row.action == "upload_url"
    assert row.object_key == body["key"]
    assert row.bucket == body["bucket"]
    assert row.content_type == "application/pdf"
    assert row.max_bytes == 4096
    assert row.expires_in == 300
    assert row.request_id == body["request_id"]
    assert row.deleted_at is None
    assert row.created_by is not None

    created = row.created_at
    if created.tzinfo is None:  # SQLite drops the offset; the value is UTC by contract
        created = created.replace(tzinfo=timezone.utc)
    assert abs(datetime.now(timezone.utc) - created) < timedelta(minutes=5)


def test_each_call_adds_exactly_one_row(api_client, headers_a, audit_dsn) -> None:
    for _ in range(3):
        assert api_client.post(UPLOAD, json=_payload(), headers=headers_a).status_code == 200
    assert len(_rows(audit_dsn)) == 3


def test_download_url_is_audited_too(api_client, headers_a, audit_dsn, bucket, client) -> None:
    upload = api_client.post(UPLOAD, json=_payload(), headers=headers_a).json()
    client.put_object(Bucket=bucket, Key=upload["key"], Body=b"%PDF-1.4 audited")

    response = api_client.get("/api/storage/download-url", params={"key": upload["key"]}, headers=headers_a)
    assert response.status_code == 200, response.text
    assert response.json()["audit_id"]

    rows = _rows(audit_dsn)
    assert [row.action for row in rows] == ["upload_url", "download_url"]
    assert rows[1].object_key == upload["key"]
    assert rows[1].expires_in == 300


def test_auditing_off_by_default_issues_a_link_without_a_row(api_client, headers_a, tmp_path: Path) -> None:
    """Without ``OSS_AUDIT_DSN`` the unit is a plain library: no database, no row."""

    response = api_client.post(UPLOAD, json=_payload(), headers=headers_a)
    assert response.status_code == 200
    assert response.json()["audit_id"] is None
    assert not list(tmp_path.glob("*.db"))


def test_an_unwritable_audit_database_fails_closed(api_client, headers_a, tmp_path: Path, monkeypatch) -> None:
    """Default posture: no audit row means no link, and the answer is a 503."""

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("OSS_AUDIT_DSN", "sqlite:///" + (blocker / "audit.db").as_posix())
    monkeypatch.delenv("OSS_AUDIT_FAIL_OPEN", raising=False)
    dispose_engines()

    response = api_client.post(UPLOAD, json=_payload(), headers=headers_a)

    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "audit_unavailable"
    dispose_engines()


def test_fail_open_mode_issues_the_link_without_an_audit_row(
    api_client, headers_a, tmp_path: Path, monkeypatch
) -> None:
    """An operator can trade attribution for availability, explicitly."""

    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setenv("OSS_AUDIT_DSN", "sqlite:///" + (blocker / "audit.db").as_posix())
    monkeypatch.setenv("OSS_AUDIT_FAIL_OPEN", "true")
    dispose_engines()

    response = api_client.post(UPLOAD, json=_payload(), headers=headers_a)

    assert response.status_code == 200, response.text
    assert response.json()["audit_id"] is None
    dispose_engines()


def test_expiry_range_is_enforced_by_the_database_as_well(audit_dsn) -> None:
    """The table refuses an out-of-range window even if the application is bypassed."""

    factory = get_sessionmaker(audit_dsn)
    assert factory is not None
    now = datetime.now(timezone.utc)
    row = StoragePresignAudit(
        id=uuid.uuid4(),
        org_id=uuid.UUID(ORG_A),
        site_id=uuid.UUID(SITE_A),
        created_at=now,
        created_by=None,
        updated_at=now,
        deleted_at=None,
        action="upload_url",
        bucket="member-space-test",
        object_key=ORG_A + "/" + SITE_A + "/kb/sop/2026/12/x.pdf",
        content_type="application/pdf",
        max_bytes=1024,
        expires_in=999999,
        request_id="rid",
    )
    session = factory()
    try:
        session.add(row)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    finally:
        session.close()


def test_audit_table_carries_the_platform_columns(audit_dsn) -> None:
    engine = create_engine(audit_dsn, future=True)
    try:
        columns = {row[1] for row in engine.connect().execute(text("PRAGMA table_info(storage_presign_audit)"))}
    finally:
        engine.dispose()
    assert {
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
        "expires_in",
        "request_id",
    } <= columns
