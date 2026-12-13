"""Acceptance criterion 1/2 support: the signed link is checked by a second implementation.

``tests/sigv4_verify.py`` recomputes the signature with hashlib/hmac only - it
never imports botocore. These tests use it to show that

* a link the toolkit produced is *cryptographically* what it claims to be
  (two independent implementations agree on the same bytes),
* the expiry really is inside the signature (editing ``X-Amz-Expires`` breaks it),
* ``Content-Type`` is genuinely pinned on the upload link,
* a backdated link keeps a valid signature but is out of its window - the cheap
  way to prove expiry semantics without sleeping a minute.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.storage.keys import build_object_key
from app.core.storage.presign import MAX_EXPIRES, presign_get, presign_put
from tests.conftest import ORG, SITE
from tests.sigv4_verify import (
    SIGNATURE_PARAM,
    presign_url,
    verify_presigned_url,
)

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)
KEY = build_object_key(ORG, SITE, "kb/sop", "application/pdf", now=NOW)


def test_download_link_verifies_with_the_independent_implementation(settings) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings)

    result = verify_presigned_url(link.url, secret_key=settings.credentials.secret_access_key)

    assert result.valid, result.reason
    assert result.expires_in == 300
    assert result.signed_headers == ("host",)
    assert result.credential_scope is not None
    assert result.credential_scope[:2] == (settings.credentials.access_key_id, result.amz_date.strftime("%Y%m%d"))


def test_upload_link_signs_the_content_type_it_returns(settings) -> None:
    upload = presign_put(settings.bucket, KEY, "application/pdf", 1024 * 1024, expires=300, settings=settings)

    result = verify_presigned_url(
        upload.url,
        secret_key=settings.credentials.secret_access_key,
        headers=upload.headers,
        method="PUT",
    )

    assert result.valid, result.reason
    assert "content-type" in result.signed_headers
    assert upload.headers["Content-Type"] == "application/pdf"


def test_upload_link_without_its_header_does_not_verify(settings) -> None:
    upload = presign_put(settings.bucket, KEY, "image/png", 4096, expires=300, settings=settings)

    result = verify_presigned_url(upload.url, secret_key=settings.credentials.secret_access_key, method="PUT")

    assert not result.valid
    assert "missing signed header" in result.reason


def test_a_different_secret_does_not_verify(settings) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings)

    assert not verify_presigned_url(link.url, secret_key="not-the-secret").valid


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(lambda url: url.replace(KEY, KEY.replace(".pdf", ".png")), id="path"),
        pytest.param(lambda url: url.replace("X-Amz-Expires=300", "X-Amz-Expires=3600"), id="expires"),
        pytest.param(lambda url: url + "&response-content-disposition=inline", id="extra-query"),
        pytest.param(
            lambda url: url.split("&" + SIGNATURE_PARAM)[0],
            id="no-signature",
        ),
        pytest.param(
            lambda url: url[:-8] + "00000000",
            id="signature-bytes",
        ),
    ],
)
def test_tampering_breaks_the_signature(settings, mutation) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings)
    tampered = mutation(str(link))

    assert not verify_presigned_url(tampered, secret_key=settings.credentials.secret_access_key).valid


def test_expiry_is_inside_the_signature_not_a_comment(settings) -> None:
    """Raising ``X-Amz-Expires`` by hand cannot extend the window."""

    link = presign_get(settings.bucket, KEY, expires=60, settings=settings)
    assert verify_presigned_url(str(link), secret_key=settings.credentials.secret_access_key).expires_in == 60

    forged = str(link).replace("X-Amz-Expires=60", "X-Amz-Expires=3600")
    result = verify_presigned_url(forged, secret_key=settings.credentials.secret_access_key)
    assert not result.valid
    assert "signature does not match" in result.reason


def test_backdated_link_has_a_valid_signature_but_is_expired(settings) -> None:
    backdated = presign_url(
        settings.endpoint,
        settings.bucket,
        KEY,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=60,
        amz_date=datetime.now(timezone.utc) - timedelta(seconds=120),
    )

    result = verify_presigned_url(backdated, secret_key=settings.credentials.secret_access_key)

    assert result.valid, result.reason  # the signature is perfect
    assert result.expired is True  # the window closed two minutes ago


def test_fresh_link_is_not_expired(settings) -> None:
    fresh = presign_url(
        settings.endpoint,
        settings.bucket,
        KEY,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=300,
    )

    result = verify_presigned_url(fresh, secret_key=settings.credentials.secret_access_key)
    assert result.valid and not result.expired


def test_download_link_with_a_filename_still_verifies(settings) -> None:
    """The ``response-content-disposition`` parameter is part of the canonical query."""

    link = presign_get(settings.bucket, KEY, expires=120, filename="会员合同 2026.pdf", settings=settings)

    result = verify_presigned_url(str(link), secret_key=settings.credentials.secret_access_key)
    assert result.valid, result.reason
    assert result.expires_in == 120


def test_verifier_enforces_a_server_side_ceiling(settings) -> None:
    """A link longer than the allowed window is invalid even with a valid signature."""

    too_long = presign_url(
        settings.endpoint,
        settings.bucket,
        KEY,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=MAX_EXPIRES * 24,
    )

    result = verify_presigned_url(too_long, secret_key=settings.credentials.secret_access_key)

    assert not result.valid
    assert "expires above the server cap" in result.reason


def test_verifier_flags_a_malformed_timestamp(settings) -> None:
    link = presign_get(settings.bucket, KEY, expires=300, settings=settings)
    broken = str(link).replace("X-Amz-Date=", "X-Amz-Date=notadate")

    result = verify_presigned_url(broken, secret_key=settings.credentials.secret_access_key)
    assert not result.valid


@pytest.mark.parametrize(
    "key",
    [
        "kb/sop/2026/12/plain.pdf",
        "kb with space/2026/12/a+b (1).pdf",
        "kb/2026/12/über.pdf",
        "kb/2026/12/100%.pdf",
    ],
)
def test_the_two_implementations_agree_on_awkward_paths(settings, key: str) -> None:
    """Encoding of the canonical URI is where implementations usually drift."""

    signed = presign_url(
        settings.endpoint,
        settings.bucket,
        key,
        access_key_id=settings.credentials.access_key_id,
        secret_key=settings.credentials.secret_access_key,
        expires=300,
    )

    result = verify_presigned_url(signed, secret_key=settings.credentials.secret_access_key)
    assert result.valid, (key, result.reason)
