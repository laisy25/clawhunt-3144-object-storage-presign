"""``presign_get``: expiry window, content-disposition, and a real download round trip."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlsplit

import pytest

from app.core.storage.keys import build_object_key
from app.core.storage.presign import (
    MAX_EXPIRES,
    MIN_EXPIRES,
    build_content_disposition,
    presign_get,
    validate_expires,
)
from tests.conftest import ORG, SITE, TEST_SECRET

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
OBJECT_ID = "11111111-2222-3333-4444-555555555555"
KEY = build_object_key(ORG, SITE, "crm/contract", "application/pdf", now=NOW, object_id=OBJECT_ID)
BODY = b"%PDF-1.4 fake contract body, fictional member space data"


@pytest.mark.parametrize("expires", [MIN_EXPIRES, 300, 600, MAX_EXPIRES, 300.0])
def test_expires_in_range_is_accepted(expires: object) -> None:
    assert validate_expires(expires) in (60, 300, 600, 3600)


@pytest.mark.parametrize("expires", [59, 0, -1, 3601, 86400, None, True, False, "300", 60.5, float("nan")])
def test_expires_out_of_range_raises_value_error(expires: object) -> None:
    with pytest.raises(ValueError):
        validate_expires(expires)


@pytest.mark.parametrize("expires", [59, 3601])
def test_presign_get_rejects_out_of_range_before_calling_storage(settings, expires: int) -> None:
    with pytest.raises(ValueError):
        presign_get(settings.bucket, KEY, expires=expires, settings=settings)


def test_presign_get_rejects_invalid_key(settings) -> None:
    with pytest.raises(ValueError):
        presign_get(settings.bucket, "../" + KEY, expires=300, settings=settings)


def test_presign_get_returns_signed_url(settings) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings, now=NOW)
    assert link.method == "GET"
    assert link.bucket == settings.bucket
    assert link.key == KEY
    assert link.expires_in == 300
    assert link.expires_at == NOW + timedelta(seconds=300)
    assert "X-Amz-Expires=300" in link.url
    assert "X-Amz-Signature=" in link.url
    assert TEST_SECRET not in link.url


def test_download_round_trip_really_returns_the_object(settings, client, bucket, http) -> None:
    key = build_object_key(ORG, SITE, "crm/contract", "application/pdf", now=NOW)
    client.put_object(Bucket=bucket, Key=key, Body=BODY, ContentType="application/pdf")

    link = presign_get(bucket, key, expires=300, settings=settings)
    response = http.get(link.url, timeout=10)
    assert response.status_code == 200
    assert response.content == BODY


def test_filename_is_embedded_in_the_signed_url(settings) -> None:
    """The download name travels as a signed ``response-content-disposition`` parameter."""

    link = presign_get(settings.bucket, KEY, expires=300, filename="会员合同 2026.pdf", settings=settings)
    query = dict(parse_qsl(urlsplit(link.url).query))
    disposition = query["response-content-disposition"]
    # the parameter is percent encoded once more by the URL itself, so decode it
    assert disposition.startswith("attachment;")
    assert "filename*=UTF-8''" in disposition
    assert "%E4%BC%9A%E5%91%98" in disposition  # "会员" in percent encoding


def test_no_filename_keeps_the_url_plain(settings) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings)
    assert "response-content-disposition" not in link.url


@pytest.mark.parametrize(
    ("filename", "expected"),
    [
        ("../../etc/passwd", "passwd"),
        ("a\\b\\c.pdf", "c.pdf"),
        ("contract.pdf", "contract.pdf"),
    ],
)
def test_filename_is_reduced_to_a_basename(filename: str, expected: str) -> None:
    disposition = build_content_disposition(filename)
    assert 'filename="' + expected + '"' in disposition


def test_filename_header_injection_is_neutralised() -> None:
    disposition = build_content_disposition('evil"\r\nX-Injected: 1.pdf')
    assert "\r" not in disposition
    assert "\n" not in disposition
    # exactly one quoted ascii filename: the quote cannot break out of the value
    assert disposition.count('filename="') == 1
    ascii_part = disposition.split('filename="', 1)[1].split('";', 1)[0]
    assert '"' not in ascii_part
    assert "\r" not in ascii_part and "\n" not in ascii_part


def test_filename_that_is_only_dots_becomes_a_plain_attachment() -> None:
    assert build_content_disposition("  ..  ") == "attachment"


def test_filename_none_means_plain_attachment() -> None:
    assert build_content_disposition(None) == "attachment"


def test_long_filename_is_trimmed_but_keeps_the_extension() -> None:
    disposition = build_content_disposition("a" * 400 + ".pdf")
    assert len(disposition) < 700
    assert ".pdf" in disposition


def test_presign_logs_do_not_contain_signature_material(settings, caplog) -> None:
    with caplog.at_level(logging.INFO, logger="app.core.storage"):
        presign_get(settings.bucket, KEY, expires=300, filename="x.pdf", settings=settings)
    text = "\n".join(record.getMessage() + str(record.__dict__) for record in caplog.records)
    assert "Signature" not in text
    assert "X-Amz-Signature" not in text
    assert TEST_SECRET not in text
    assert "storage.presign.get" in text
    assert settings.bucket in text
    assert KEY in text
    assert "storage_action" not in text
    assert "has_filename" not in text
