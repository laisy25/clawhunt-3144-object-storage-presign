"""``presign_put``: allow-listed types, size cap, signed headers, real uploads."""

from __future__ import annotations

import logging

import pytest

from app.core.storage.keys import build_object_key
from app.core.storage.presign import MAX_UPLOAD_BYTES, presign_put, validate_max_bytes
from tests.conftest import ORG, SITE, TEST_SECRET

OBJECT_ID = "22222222-3333-4444-5555-666666666666"
KEY = build_object_key(ORG, SITE, "member/avatar", "image/png", now=None, object_id=OBJECT_ID)
PNG = b"\x89PNG\r\n\x1a\n" + b"fictional avatar bytes" * 4


def test_key_fixture_matches_the_rule() -> None:
    assert KEY.endswith(OBJECT_ID + ".png")
    assert KEY.startswith(ORG + "/" + SITE + "/member/avatar/")


@pytest.mark.parametrize(
    "content_type",
    [
        "text/html",
        "image/gif",
        "application/zip",
        "application/vnd.ms-excel",
        "",
        None,
        123,
    ],
)
def test_content_type_allow_list(settings, content_type: object) -> None:
    with pytest.raises(ValueError):
        presign_put(settings.bucket, KEY, content_type, 1024, expires=300, settings=settings)  # type: ignore[arg-type]


@pytest.mark.parametrize("content_type", ["IMAGE/PNG", " image/png ", "image/png; charset=binary"])
def test_content_type_is_canonicalised(settings, content_type: str) -> None:
    upload = presign_put(settings.bucket, KEY, content_type, 1024, expires=300, settings=settings)
    assert upload.content_type == "image/png"
    assert upload.headers["Content-Type"] == "image/png"


@pytest.mark.parametrize("max_bytes", [0, -1, MAX_UPLOAD_BYTES + 1, True, "1024", 1.5, None])
def test_max_bytes_rejections(settings, max_bytes: object) -> None:
    with pytest.raises(ValueError):
        presign_put(settings.bucket, KEY, "image/png", max_bytes, expires=300, settings=settings)  # type: ignore[arg-type]


def test_max_bytes_accepts_a_positive_integer() -> None:
    assert validate_max_bytes(1024) == 1024
    assert validate_max_bytes(1024.0) == 1024


def test_presign_put_returns_link_headers_and_post_policy(settings) -> None:
    upload = presign_put(settings.bucket, KEY, "image/png", 4096, expires=600, settings=settings)
    assert upload.method == "PUT"
    assert "X-Amz-Signature=" in upload.url
    assert upload.headers == {"Content-Type": "image/png"}
    assert upload.max_bytes == 4096
    assert upload.expires_in == 600
    assert upload.post_url
    assert upload.post_fields["key"] == KEY
    assert upload.post_fields["Content-Type"] == "image/png"
    assert "policy" in upload.post_fields


def test_presign_put_rejects_invalid_key(settings) -> None:
    with pytest.raises(ValueError):
        presign_put(settings.bucket, "/etc/passwd", "image/png", 1024, expires=300, settings=settings)


def test_upload_then_read_back(settings, client, bucket, http) -> None:
    upload = presign_put(bucket, KEY, "image/png", 4096, expires=300, settings=settings)
    response = http.put(upload.url, data=PNG, headers=dict(upload.headers), timeout=10)
    assert response.status_code == 200, response.text

    stored = client.get_object(Bucket=bucket, Key=KEY)
    assert stored["Body"].read() == PNG
    assert stored["ContentType"] == "image/png"


def test_post_policy_upload_works(settings, bucket, client, http) -> None:
    key = build_object_key(ORG, SITE, "kb/sop", "application/pdf")
    upload = presign_put(bucket, key, "application/pdf", 4096, expires=300, settings=settings)
    files = {"file": ("sop.pdf", b"%PDF-1.4 fictional sop", "application/pdf")}
    response = http.post(upload.post_url, data=dict(upload.post_fields), files=files, timeout=10)
    assert response.status_code in (200, 201, 204), response.text
    assert client.get_object(Bucket=bucket, Key=key)["Body"].read() == b"%PDF-1.4 fictional sop"


def test_presign_put_logs_carry_only_bucket_key_expires(settings, caplog) -> None:
    with caplog.at_level(logging.INFO, logger="app.core.storage"):
        presign_put(settings.bucket, KEY, "image/png", 2048, expires=300, settings=settings)
    text = "\n".join(record.getMessage() + str(record.__dict__) for record in caplog.records)
    assert "Signature" not in text
    assert TEST_SECRET not in text
    assert settings.bucket in text and KEY in text
    # the log contract is exactly bucket / key / expires, nothing else
    assert "max_bytes" not in text
    assert "content_type" not in text
    assert "storage_action" not in text
    assert "has_filename" not in text
