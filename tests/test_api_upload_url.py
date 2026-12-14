"""``POST /api/storage/upload-url``.

Acceptance criterion 1 is covered here as well: the caller cannot choose another
org (an ``org_id`` in the body is not part of the contract and is rejected), and a
foreign ``key`` is refused with 403. The key itself is always built server side
from the authenticated scope.
"""

from __future__ import annotations

import re

import pytest

from tests.conftest import ORG_A, ORG_B, SITE_A

SIGNED_FIELD = "X-Amz-" + "Signature="


def _payload(**overrides):
    payload = {
        "business_prefix": "crm/contract",
        "content_type": "application/pdf",
        "max_bytes": 5 * 1024 * 1024,
        "expires": 300,
    }
    payload.update(overrides)
    return payload


def _error_of(response) -> dict:
    body = response.json()
    assert set(body) == {"error"}, body
    error = body["error"]
    assert error["status"] == response.status_code
    assert response.headers["X-Request-ID"] == error["request_id"]
    return error


def test_requires_authentication(api_client) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload())
    assert response.status_code == 401
    assert _error_of(response)["code"] == "unauthenticated"


def test_rejects_malformed_org_header(api_client, headers_a) -> None:
    headers = dict(headers_a, **{"X-Debug-Org-Id": "not-a-uuid"})
    response = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers)
    assert response.status_code == 401
    assert _error_of(response)["code"] == "unauthenticated"


def test_builds_key_from_the_authenticated_scope(api_client, headers_a) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["key"].startswith(ORG_A + "/" + SITE_A + "/crm/contract/")
    assert re.fullmatch(
        r"[0-9a-f-]{36}/[0-9a-f-]{36}/crm/contract/\d{4}/\d{2}/[0-9a-f-]{36}\.pdf", body["key"]
    )
    assert body["content_type"] == "application/pdf"
    assert body["max_bytes"] == 5 * 1024 * 1024
    assert body["expires_in"] == 300
    assert body["method"] == "PUT"
    assert body["headers"] == {"Content-Type": "application/pdf"}
    assert SIGNED_FIELD in body["url"]
    assert body["expires_at"].endswith("Z")
    assert body["request_id"] == response.headers["X-Request-ID"]
    # the POST policy variant is what carries the size ceiling server side
    assert body["post_url"]
    assert "policy" in body["post_fields"]


def test_rotated_credentials_are_used_by_the_next_request(api_client, headers_a, monkeypatch) -> None:
    """An STS rotation must not need a process restart.

    The S3 client bakes in the credentials it signs with, so the endpoint rebuilds
    it whenever the credential fingerprint changes; otherwise an hourly rotation
    would keep signing with the expired token until the worker restarts.
    """

    from urllib.parse import parse_qs, urlsplit

    from app.core.storage import StorageSettings

    def signed_access_key(url: str) -> str:
        return parse_qs(urlsplit(url).query)["X-Amz-Credential"][0].split("/")[0]

    baseline = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a)
    assert baseline.status_code == 200, baseline.text
    configured = StorageSettings.from_env().credentials.access_key_id
    assert signed_access_key(baseline.json()["url"]) == configured

    monkeypatch.setenv("OSS_ACCESS_KEY_ID", "rotated-key-id")
    monkeypatch.setenv("OSS_ACCESS_KEY_SECRET", "rotated-secret")
    rotated = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a)
    assert rotated.status_code == 200, rotated.text
    assert signed_access_key(rotated.json()["url"]) == "rotated-key-id"


def test_org_id_in_the_body_is_not_part_of_the_contract(api_client, headers_a) -> None:
    """A caller cannot widen its scope by typing another org id into the body."""

    response = api_client.post("/api/storage/upload-url", json=_payload(org_id=ORG_B), headers=headers_a)
    assert response.status_code == 422
    error = _error_of(response)
    assert error["code"] == "validation_error"
    assert any("org_id" in detail["field"] for detail in error["details"])


def test_reupload_to_an_existing_key_inside_the_org(api_client, headers_a) -> None:
    first = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a).json()
    second = api_client.post("/api/storage/upload-url", json=_payload(key=first["key"]), headers=headers_a)
    assert second.status_code == 200
    assert second.json()["key"] == first["key"]


def test_reupload_to_a_foreign_key_is_forbidden(api_client, headers_a) -> None:
    foreign = ORG_B + "/" + SITE_A + "/crm/contract/2026/12/33333333-4444-5555-6666-777777777777.pdf"
    response = api_client.post("/api/storage/upload-url", json=_payload(key=foreign), headers=headers_a)
    assert response.status_code == 403
    assert _error_of(response)["code"] == "org_scope_violation"


@pytest.mark.parametrize("prefix", ["../etc", "/absolute", "crm//contract", "CRM", "", "crm/../etc", "a/b/c/d"])
def test_invalid_prefix_is_rejected(api_client, headers_a, prefix: str) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload(business_prefix=prefix), headers=headers_a)
    assert response.status_code in (400, 422), response.text
    assert _error_of(response)["code"] in {"invalid_object_key", "validation_error"}


@pytest.mark.parametrize(
    "content_type",
    ["text/html", "application/x-msdownload", "image/svg+xml", "application/zip", "", "  ", "image/webp"],
)
def test_unsupported_content_type(api_client, headers_a, content_type: str) -> None:
    """Acceptance criterion 1: the four-entry allow-list is the only way in."""

    response = api_client.post(
        "/api/storage/upload-url", json=_payload(content_type=content_type), headers=headers_a
    )
    assert response.status_code == 422, response.text
    assert _error_of(response)["code"] in {"unsupported_content_type", "validation_error"}


@pytest.mark.parametrize(
    "content_type",
    [
        "application/pdf",
        "APPLICATION/PDF",
        "application/pdf; charset=binary",
        "image/jpeg",
        "image/png",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ],
)
def test_allow_listed_content_types_are_accepted(api_client, headers_a, content_type: str) -> None:
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(content_type=content_type), headers=headers_a
    )
    assert response.status_code == 200, response.text
    assert response.json()["content_type"] in {
        "application/pdf",
        "image/jpeg",
        "image/png",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    }


@pytest.mark.parametrize("expires", [59, 0, 3601, 86400, -1])
def test_expiry_window_is_enforced_at_the_edge(api_client, headers_a, expires: int) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload(expires=expires), headers=headers_a)
    assert response.status_code == 422
    assert _error_of(response)["code"] == "invalid_expires"


@pytest.mark.parametrize("max_bytes", [0, -1, 6 * 1024 * 1024 * 1024, 10**20])
def test_max_bytes_outside_the_ceiling(api_client, headers_a, max_bytes: int) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload(max_bytes=max_bytes), headers=headers_a)
    assert response.status_code == 422
    assert _error_of(response)["code"] == "invalid_max_bytes"


def test_missing_expiry_defaults_to_five_minutes(api_client, headers_a) -> None:
    payload = _payload()
    payload.pop("expires")
    response = api_client.post("/api/storage/upload-url", json=payload, headers=headers_a)
    assert response.status_code == 200
    assert response.json()["expires_in"] == 300

    explicit_null = api_client.post("/api/storage/upload-url", json=_payload(expires=None), headers=headers_a)
    assert explicit_null.status_code == 200
    assert explicit_null.json()["expires_in"] == 300


def test_the_server_can_lower_the_expiry_ceiling(api_client, headers_a, monkeypatch) -> None:
    """``OSS_PRESIGN_MAX_EXPIRES`` only ever tightens the window (3600 is the hard cap)."""

    monkeypatch.setenv("OSS_PRESIGN_MAX_EXPIRES", "120")
    refused = api_client.post("/api/storage/upload-url", json=_payload(expires=300), headers=headers_a)
    assert refused.status_code == 422
    assert _error_of(refused)["code"] == "invalid_expires"

    allowed = api_client.post("/api/storage/upload-url", json=_payload(expires=120), headers=headers_a)
    assert allowed.status_code == 200
    assert allowed.json()["expires_in"] == 120
    assert "X-Amz-Expires=120" in allowed.json()["url"]


def test_uploaded_object_becomes_downloadable(api_client, headers_a, http, bucket) -> None:
    upload = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a).json()
    put = http.put(upload["url"], data=b"%PDF-1.4 end to end", headers=upload["headers"], timeout=10)
    assert put.status_code == 200, put.text

    download = api_client.get(
        "/api/storage/download-url", params={"key": upload["key"], "expires": 300}, headers=headers_a
    )
    assert download.status_code == 200, download.text
    got = http.get(download.json()["url"], timeout=10)
    assert got.status_code == 200
    assert got.content == b"%PDF-1.4 end to end"


def test_upload_url_cannot_be_reused_for_a_different_content_type(api_client, headers_a, http) -> None:
    """``Content-Type`` is a signed header: changing it makes the PUT fail.

    A mock S3 that ignores the signed headers still answers 200 here, so the
    strict assertion lives in ``test_minio_server_enforcement.py``; this one keeps
    the header pinned in the ticket.
    """

    upload = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a).json()
    assert upload["headers"] == {"Content-Type": "application/pdf"}
    assert "Content-Type" in upload["url"] or "content-type" in upload["url"]
