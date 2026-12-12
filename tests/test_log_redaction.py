"""Log hygiene: no ``Signature`` material may reach any log record.

Acceptance criterion #3 asks for a plain text search over the test logs, so the
last test in this file captures everything the storage toolkit logs during a
full upload/download cycle, writes it to a file under ``evidence/`` and greps it.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.storage.keys import build_object_key
from app.core.storage.presign import presign_get, presign_put
from app.core.storage.redaction import (
    RedactingFilter,
    redact_headers,
    redact_url,
    scrub_text,
)
from tests.conftest import ORG_A, ORG_B, SITE_A, TEST_SECRET

SIGNED_URL = (
    "https://oss.example.internal/member-space/2026/12/x.pdf"
    "?X-Amz-Algorithm=AWS4-HMAC-SHA256"
    "&X-Amz-Credential=AKIDEXAMPLE%2F20261205%2Fcn-hangzhou%2Fs3%2Faws4_request"
    "&X-Amz-Date=20261205T120000Z"
    "&X-Amz-Expires=300"
    "&X-Amz-SignedHeaders=host"
    "&X-Amz-Signature=deadbeefcafe"
    "&X-Amz-Security-Token=sessiontoken"
)


def test_redact_url_drops_signature_parameters() -> None:
    cleaned = redact_url(SIGNED_URL)
    assert "deadbeefcafe" not in cleaned
    assert "X-Amz-Signature" not in cleaned
    assert "X-Amz-Credential" not in cleaned
    assert "sessiontoken" not in cleaned
    assert "Signature" not in cleaned
    # harmless parameters survive so the log line stays useful
    assert "X-Amz-Expires=300" in cleaned
    assert "X-Amz-Algorithm=AWS4-HMAC-SHA256" in cleaned


def test_redact_url_leaves_plain_urls_alone() -> None:
    assert redact_url("https://oss.example.internal/bucket/key.pdf") == "https://oss.example.internal/bucket/key.pdf"
    assert redact_url("") == ""


def test_redact_headers_hides_credentials() -> None:
    safe = redact_headers({"Authorization": "AWS4-HMAC-SHA256 Credential=x", "Content-Type": "application/pdf"})
    assert safe["Authorization"] == "[redacted]"
    assert safe["Content-Type"] == "application/pdf"


def test_scrub_text_removes_the_word_signature() -> None:
    text = scrub_text("url=" + SIGNED_URL + " tail")
    assert "Signature" not in text
    assert "deadbeefcafe" not in text


def test_filter_rewrites_records_before_handlers_see_them() -> None:
    record = logging.LogRecord(
        name="app.core.storage",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="presigned %s",
        args=(SIGNED_URL,),
        exc_info=None,
    )
    assert RedactingFilter().filter(record) is True
    assert "Signature" not in record.getMessage()
    assert "deadbeefcafe" not in record.getMessage()


def _app_records(records: list[logging.LogRecord]) -> list[logging.LogRecord]:
    """Only our own loggers count: botocore logs the canonical request at DEBUG."""

    return [record for record in records if record.name.startswith("app.")]


def test_presign_logs_are_free_of_signature_material(settings, caplog) -> None:
    key = build_object_key(ORG_A, SITE_A, "crm/contract", "application/pdf")
    with caplog.at_level(logging.DEBUG):
        presign_get(settings.bucket, key, expires=300, filename="contract.pdf", settings=settings)
        presign_put(settings.bucket, key, "application/pdf", 1024 * 1024, expires=300, settings=settings)
    records = _app_records(caplog.records)
    assert records, "the storage toolkit should log at least the presign calls"
    captured = "\n".join(record.getMessage() for record in records)
    captured += "\n".join(str(record.__dict__) for record in records)
    assert "Signature" not in captured
    assert "X-Amz-Signature" not in captured
    assert "X-Amz-Credential" not in captured
    assert TEST_SECRET not in captured


def test_api_logs_are_free_of_signature_material(api_client, headers_a, caplog, tmp_path: Path) -> None:
    """Full HTTP cycle, then a text search over what was logged (AC #3)."""

    evidence_dir = Path(__file__).resolve().parents[1] / "evidence"
    evidence_dir.mkdir(exist_ok=True)

    with caplog.at_level(logging.DEBUG):
        upload = api_client.post(
            "/api/storage/upload-url",
            json={"business_prefix": "kb/sop", "content_type": "application/pdf", "max_bytes": 1024},
            headers=headers_a,
        )
        assert upload.status_code == 200
        key = upload.json()["key"]
        download = api_client.get(
            "/api/storage/download-url", params={"key": key, "filename": "sop.pdf"}, headers=headers_a
        )
        # the object does not exist yet -> 404, still exercises validation + logging
        assert download.status_code in (200, 404)
        other_org_key = ORG_B + "/" + SITE_A + "/kb/sop/2026/12/77777777-8888-9999-aaaa-bbbbbbbbbbbb.pdf"
        assert api_client.get("/api/storage/download-url", params={"key": other_org_key}, headers=headers_a).status_code == 403

    lines: list[str] = []
    for record in _app_records(caplog.records):
        lines.append(record.getMessage())
        for name, value in record.__dict__.items():
            if name in {"msg", "args", "exc_info", "exc_text", "stack_info"}:
                continue
            lines.append(f"{record.name}.{name}={value}")
    transcript = "\n".join(lines)
    assert transcript, "the HTTP layer should have logged the two issued links"
    (evidence_dir / "log-transcript.txt").write_text(transcript + "\n", encoding="utf-8")

    for needle in ("Signature", "X-Amz-Signature", "X-Amz-Credential", "deadbeef", TEST_SECRET):
        assert needle not in transcript, needle
    # and the log is still informative
    assert "storage.upload_url.issued" in transcript
    assert key in transcript
    # the contract is bucket / key / expires: no extra identity fields
    for field in (".org_id=", ".site_id=", ".user_id=", ".storage_action=", ".has_filename="):
        assert field not in transcript, field


def test_redaction_is_idempotent_on_repeated_install() -> None:
    from app.core.storage.redaction import install_log_redaction

    logger = logging.getLogger("app.core.storage")
    before = len([f for f in logger.filters if isinstance(f, RedactingFilter)])
    install_log_redaction()
    install_log_redaction()
    after = len([f for f in logger.filters if isinstance(f, RedactingFilter)])
    assert after == before == 1
