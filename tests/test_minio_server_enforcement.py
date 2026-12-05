"""Tests that only a real MinIO (or any real S3) can prove.

A mock S3 accepts every presigned URL, ignores ``response-content-disposition``
and does not enforce the POST policy conditions, so the behaviours below are
asserted against the MinIO service container in CI (``S3_TEST_ENDPOINT``).
Locally they skip, which shows up as ``skipped`` in the pytest summary - never as
a pass.

* expired presigned URL -> 403
* presigned PUT with a different ``Content-Type`` -> 4xx
* POST policy with a body above ``max_bytes`` -> 4xx
* download link really carries ``response-content-disposition``
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from botocore.credentials import Credentials

from app.core.storage.keys import build_object_key
from app.core.storage.presign import presign_get, presign_put
from tests.conftest import ORG_A, SITE_A, signed_url_backdated

pytestmark = pytest.mark.minio

BODY = b"%PDF-1.4 fictional member space contract"


def credentials(settings) -> Credentials:
    """The credentials the service signs with, so a backdated URL is genuinely valid."""

    return Credentials(settings.credentials.access_key_id, settings.credentials.secret_access_key)


@pytest.fixture
def object_key(client, bucket) -> str:
    key = build_object_key(ORG_A, SITE_A, "crm/contract", "application/pdf", now=datetime(2026, 12, 5, tzinfo=timezone.utc))
    client.put_object(Bucket=bucket, Key=key, Body=BODY, ContentType="application/pdf")
    return key


def test_fresh_presigned_url_still_works(minio_only, settings, bucket, object_key, http) -> None:
    """Control case: enforcement must not be "everything is 403"."""

    link = presign_get(bucket, object_key, expires=120, settings=settings)
    response = http.get(link.url, timeout=10)
    assert response.status_code == 200
    assert response.content == BODY


def test_expired_presigned_url_returns_403(minio_only, settings, bucket, object_key, http) -> None:
    """AC #2: a link whose window has passed is refused by the storage server."""

    expired = signed_url_backdated(
        minio_only,
        bucket,
        object_key,
        age_seconds=600,
        expires=60,
        credentials=credentials(settings),
    )
    response = http.get(expired, timeout=10)
    assert response.status_code == 403, response.text


def test_the_expired_403_is_about_time_not_signature(minio_only, settings, bucket, object_key, http) -> None:
    """A backdated signature that is still inside its window is accepted."""

    still_valid = signed_url_backdated(
        minio_only,
        bucket,
        object_key,
        age_seconds=1,
        expires=120,
        credentials=credentials(settings),
    )
    assert http.get(still_valid, timeout=10).status_code == 200


def test_download_link_carries_content_disposition(minio_only, settings, bucket, object_key, http) -> None:
    link = presign_get(bucket, object_key, expires=120, filename="会员合同 2026.pdf", settings=settings)
    response = http.get(link.url, timeout=10)
    assert response.status_code == 200
    disposition = response.headers.get("content-disposition", "")
    assert disposition.startswith("attachment")
    assert "filename*=UTF-8''" in disposition


def test_presigned_put_rejects_a_different_content_type(minio_only, settings, bucket, http) -> None:
    key = build_object_key(ORG_A, SITE_A, "member/avatar", "image/png")
    upload = presign_put(bucket, key, "image/png", 4096, expires=300, settings=settings)
    response = http.put(
        upload.url,
        data=b"\x89PNG\r\n\x1a\nfictional",
        headers={"Content-Type": "text/html"},
        timeout=10,
    )
    assert response.status_code >= 400, response.text


def test_post_policy_rejects_a_body_above_max_bytes(minio_only, settings, bucket, http) -> None:
    key = build_object_key(ORG_A, SITE_A, "kb/sop", "application/pdf")
    upload = presign_put(bucket, key, "application/pdf", 64, expires=300, settings=settings)
    oversized = b"%PDF-1.4" + b"x" * 4096
    response = http.post(
        upload.post_url,
        data=dict(upload.post_fields),
        files={"file": ("sop.pdf", oversized, "application/pdf")},
        timeout=10,
    )
    assert response.status_code >= 400, response.text
    assert b"EntityTooLarge" in response.content or b"too large" in response.content.lower()
