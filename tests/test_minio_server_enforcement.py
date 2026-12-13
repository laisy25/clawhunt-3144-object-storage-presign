"""Behaviour only a real S3 implementation can prove (acceptance criterion 2).

A mock S3 accepts every presigned URL, ignores ``response-content-disposition``
and does not enforce the POST policy conditions, so the cases below run against
the MinIO service container in CI (``docker-compose.test.yml``). Locally they show
up as ``skipped`` - never as a pass.

Covered here:

* a link whose window has closed returns 403 - asserted two ways: with a link
  minted by the SDK and waited out (the honest, slow path), and with a link whose
  signature is valid but backdated (the fast path, minted by the independent
  implementation in ``tests/sigv4_verify.py``)
* a fresh link keeps working (control: enforcement is not "everything is 403")
* editing the key of a live link is refused (the signature covers the path)
* a presigned PUT with a different ``Content-Type`` than the one signed is refused
* a POST policy body above ``max_bytes`` is refused with ``EntityTooLarge``
* the download link really carries ``response-content-disposition``
"""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from app.core.storage.keys import build_object_key
from app.core.storage.presign import MIN_EXPIRES, presign_get, presign_put
from tests.conftest import ORG_A, SITE_A
from tests.sigv4_verify import presign_url, verify_presigned_url

pytestmark = pytest.mark.minio

BODY = b"%PDF-1.4 fictional member space contract"


@pytest.fixture
def object_key(client, bucket) -> str:
    key = build_object_key(
        ORG_A, SITE_A, "crm/contract", "application/pdf", now=datetime(2026, 12, 5, tzinfo=timezone.utc)
    )
    client.put_object(Bucket=bucket, Key=key, Body=BODY, ContentType="application/pdf")
    return key


def test_fresh_presigned_url_still_works(minio_only, settings, bucket, object_key, http) -> None:
    """Control case: enforcement must not be "everything is 403"."""

    link = presign_get(bucket, object_key, expires=120, settings=settings)
    response = http.get(str(link), timeout=10)
    assert response.status_code == 200
    assert response.content == BODY


def test_expired_presigned_url_returns_403(minio_only, settings, bucket, object_key, http) -> None:
    """AC #2, slow path: the SDK mints the minimum window and we wait it out."""

    link = presign_get(bucket, object_key, expires=MIN_EXPIRES, settings=settings)
    # 1) inside the window the very same URL serves the object
    assert http.get(str(link), timeout=10).status_code == 200
    # 2) after the window it is refused, and the server says why
    time.sleep(MIN_EXPIRES + 5)
    response = http.get(str(link), timeout=10)
    assert response.status_code == 403, response.text
    body = response.text.lower()
    assert "expired" in body or "accessdenied" in body, response.text


def test_backdated_but_correctly_signed_link_is_403_expired(minio_only, settings, bucket, object_key, http) -> None:
    """AC #2, fast path: a valid signature outside its window is still refused.

    The URL is minted by our own SigV4 implementation, so this also proves that
    the independent implementation produces something the server accepts - the
    control call below uses the same code with a current timestamp.
    """

    fresh = presign_url(
        settings.endpoint,
        bucket,
        object_key,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=60,
    )
    control = http.get(fresh, timeout=10)
    assert control.status_code == 200, control.text  # same implementation, current time

    backdated = presign_url(
        settings.endpoint,
        bucket,
        object_key,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=60,
        amz_date=datetime.now(timezone.utc) - timedelta(seconds=180),
    )
    verified = verify_presigned_url(backdated, secret_key=settings.credentials.secret_access_key)
    assert verified.valid and verified.expired

    response = http.get(backdated, timeout=10)
    assert response.status_code == 403, response.text
    assert "expired" in response.text.lower(), response.text


def test_tampered_key_on_a_live_link_is_403(minio_only, settings, bucket, object_key, http) -> None:
    """The path is covered by the signature, so a substituted key is refused."""

    link = str(presign_get(bucket, object_key, expires=300, settings=settings))
    assert http.get(link, timeout=10).status_code == 200

    other_key = object_key.replace(".pdf", "-other.pdf")
    tampered = link.replace(object_key, other_key)
    assert tampered != link
    response = http.get(tampered, timeout=10)
    assert response.status_code == 403, response.text


def test_download_link_carries_content_disposition(minio_only, settings, bucket, object_key, http) -> None:
    link = presign_get(bucket, object_key, expires=120, filename="会员合同 2026.pdf", settings=settings)
    response = http.get(str(link), timeout=10)
    assert response.status_code == 200
    disposition = response.headers.get("content-disposition", "")
    assert disposition.startswith("attachment")
    assert "filename*=UTF-8''" in disposition


def test_presigned_put_rejects_a_different_content_type(minio_only, settings, bucket, http) -> None:
    key = build_object_key(ORG_A, SITE_A, "member/avatar", "image/png")
    upload = presign_put(bucket, key, "image/png", 4096, expires=300, settings=settings)
    # the independent verifier agrees that Content-Type is inside the signature
    assert verify_presigned_url(upload.url, secret_key=settings.credentials.secret_access_key, headers=upload.headers, method="PUT").valid

    response = http.put(
        upload.url,
        data=b"\x89PNG\r\n\x1a\nfictional",
        headers={"Content-Type": "text/html"},
        timeout=10,
    )
    assert response.status_code >= 400, response.text


def test_presigned_put_with_the_signed_header_succeeds(minio_only, settings, bucket, http) -> None:
    """Control for the case above: the same ticket works when used as documented."""

    key = build_object_key(ORG_A, SITE_A, "member/avatar", "image/png")
    upload = presign_put(bucket, key, "image/png", 4096, expires=300, settings=settings)
    response = http.put(upload.url, data=b"\x89PNG\r\n\x1a\nfictional", headers=upload.headers, timeout=10)
    assert response.status_code == 200, response.text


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
