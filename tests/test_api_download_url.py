"""``GET /api/storage/download-url``: signing, scope check, envelope.

The cross-organisation cases here are acceptance criterion 1 ("跨 org 访问") at
the HTTP boundary: a key that lives under another org must be refused with 403
before anything is signed, and the refusal must not leak a link.
"""

from __future__ import annotations

import pytest

from app.core.storage.keys import build_object_key
from tests.conftest import ORG_A, ORG_B, SITE_A, SITE_B, TEST_SECRET

BODY = b"fictional member space sop"
SIGNED_FIELD = "X-Amz-" + "Signature="


@pytest.fixture(scope="module")
def stored_key(api_client, headers_a, bucket, client) -> str:
    key = build_object_key(ORG_A, SITE_A, "kb/sop", "application/pdf")
    client.put_object(Bucket=bucket, Key=key, Body=BODY, ContentType="application/pdf")
    return key


def _error_of(response) -> dict:
    body = response.json()
    assert set(body) == {"error"}, body
    error = body["error"]
    assert {"code", "message", "status", "request_id"} <= set(error)
    assert error["status"] == response.status_code
    assert response.headers["X-Request-ID"] == error["request_id"]
    return error


def test_requires_authentication(api_client, stored_key) -> None:
    response = api_client.get("/api/storage/download-url", params={"key": stored_key})
    assert response.status_code == 401
    assert _error_of(response)["code"] == "unauthenticated"


def test_returns_a_signed_link(api_client, headers_a, stored_key, http) -> None:
    response = api_client.get(
        "/api/storage/download-url", params={"key": stored_key, "expires": 120}, headers=headers_a
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["method"] == "GET"
    assert body["expires_in"] == 120
    assert body["key"] == stored_key
    assert body["audit_id"] is None
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert body["expires_at"].endswith("Z")
    assert SIGNED_FIELD in body["url"]
    assert TEST_SECRET not in body["url"]
    # the link is the proof: the object comes back over plain HTTP
    assert http.get(body["url"], timeout=10).content == BODY


def test_filename_is_signed_into_the_link(api_client, headers_a, stored_key) -> None:
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": stored_key, "filename": "SOP-会员空间.pdf"},
        headers=headers_a,
    )
    assert response.status_code == 200
    url = response.json()["url"]
    assert "response-content-disposition=" in url
    assert "attachment" in url


def test_other_org_key_is_forbidden(api_client, headers_a, bucket, client) -> None:
    foreign = build_object_key(ORG_B, SITE_B, "kb/sop", "application/pdf")
    client.put_object(Bucket=bucket, Key=foreign, Body=b"secret of another org")
    response = api_client.get("/api/storage/download-url", params={"key": foreign}, headers=headers_a)
    assert response.status_code == 403
    error = _error_of(response)
    assert error["code"] == "org_scope_violation"
    assert "url" not in response.text


def test_foreign_key_is_refused_before_the_object_check(api_client, headers_a) -> None:
    """A key in another org that does not even exist is still 403, not 404."""

    foreign = ORG_B + "/" + SITE_B + "/kb/sop/2026/12/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.pdf"
    response = api_client.get("/api/storage/download-url", params={"key": foreign}, headers=headers_a)
    assert response.status_code == 403


def test_org_prefix_trap_is_forbidden(api_client, headers_a) -> None:
    """``orgA2`` must not match ``orgA``: the comparison is per path segment."""

    trap = ORG_A.replace("1", "2") + "/" + SITE_A + "/kb/sop/2026/12/44444444-5555-6666-7777-888888888888.pdf"
    response = api_client.get("/api/storage/download-url", params={"key": trap}, headers=headers_a)
    assert response.status_code == 403


@pytest.mark.parametrize(
    "key",
    [
        "../" + ORG_A + "/x.pdf",
        "/" + ORG_A + "/" + SITE_A + "/kb/2026/12/55555555-6666-7777-8888-999999999999.pdf",
        ORG_A + "//" + SITE_A + "/kb/2026/12/55555555-6666-7777-8888-999999999999.pdf",
        ORG_A + "/" + SITE_A + "/kb/2026/12/not-a-uuid.pdf",
        ORG_A + "/" + SITE_A + "/kb/2026/12/55555555-6666-7777-8888-999999999999.exe",
        ORG_A + "/" + SITE_A + "/kb/../2026/12/55555555-6666-7777-8888-999999999999.pdf",
        ORG_A + "/" + SITE_A + "/kb/2026/13/55555555-6666-7777-8888-999999999999.pdf",
    ],
)
def test_invalid_keys_are_rejected(api_client, headers_a, key: str) -> None:
    response = api_client.get("/api/storage/download-url", params={"key": key}, headers=headers_a)
    assert response.status_code == 422, response.text
    assert _error_of(response)["code"] == "invalid_object_key"


def test_missing_object_is_not_found(api_client, headers_a) -> None:
    key = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/66666666-7777-8888-9999-aaaaaaaaaaaa.pdf"
    response = api_client.get("/api/storage/download-url", params={"key": key}, headers=headers_a)
    assert response.status_code == 404
    assert _error_of(response)["code"] == "object_not_found"


@pytest.mark.parametrize("expires", [59, 3601, 0, -5, 86400])
def test_expiry_window_is_enforced(api_client, headers_a, stored_key, expires: int) -> None:
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": stored_key, "expires": expires},
        headers=headers_a,
    )
    assert response.status_code == 422, response.text
    assert _error_of(response)["code"] == "invalid_expires"


@pytest.mark.parametrize("expires", [59, 3601, 0, -5, 86400])
def test_out_of_range_expiry_is_refused_even_when_the_object_is_absent(
    api_client, headers_a, expires: int
) -> None:
    """The expiry verdict must not depend on whether the object happens to exist.

    Before the fix the endpoint probed the bucket first, so an out-of-range
    ``expires`` on a key that does not exist answered ``404 object_not_found``
    (and ``502 storage_unavailable`` when the backend was down) instead of the
    documented ``422 invalid_expires``.
    """

    missing = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/77777777-8888-9999-aaaa-bbbbbbbbbbbb.pdf"
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": missing, "expires": expires},
        headers=headers_a,
    )
    assert response.status_code == 422, response.text
    assert _error_of(response)["code"] == "invalid_expires"


def test_invalid_request_does_not_touch_the_storage_backend(
    api_client, headers_a, bucket, monkeypatch
) -> None:
    """A rejected request must not cost a HEAD: refuse first, probe second."""

    from app.api import storage as storage_api

    calls: list[tuple[str, str]] = []

    def spy(bucket: str, key: str, **_: object) -> bool:
        calls.append((bucket, key))
        return True

    monkeypatch.setattr(storage_api, "object_exists", spy)

    missing = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/88888888-9999-aaaa-bbbb-cccccccccccc.pdf"
    refused = api_client.get(
        "/api/storage/download-url",
        params={"key": missing, "expires": 86400},
        headers=headers_a,
    )
    assert refused.status_code == 422, refused.text
    assert calls == [], calls

    # Control: a well formed request does reach the backend exactly once.
    allowed = api_client.get(
        "/api/storage/download-url",
        params={"key": missing, "expires": 120},
        headers=headers_a,
    )
    assert allowed.status_code == 200, allowed.text
    assert calls == [(bucket, missing)], calls


def test_expiry_threshold_values_are_accepted(api_client, headers_a, stored_key) -> None:
    for expires in (60, 3600):
        response = api_client.get(
            "/api/storage/download-url",
            params={"key": stored_key, "expires": expires},
            headers=headers_a,
        )
        assert response.status_code == 200
        assert response.json()["expires_in"] == expires
        assert "X-Amz-Expires=" + str(expires) in response.json()["url"]


def test_default_expiry_is_five_minutes(api_client, headers_a, stored_key) -> None:
    response = api_client.get("/api/storage/download-url", params={"key": stored_key}, headers=headers_a)
    assert response.status_code == 200
    assert response.json()["expires_in"] == 300


def test_the_server_can_lower_the_expiry_ceiling(api_client, headers_a, stored_key, monkeypatch) -> None:
    monkeypatch.setenv("OSS_PRESIGN_MAX_EXPIRES", "120")
    refused = api_client.get(
        "/api/storage/download-url", params={"key": stored_key, "expires": 600}, headers=headers_a
    )
    assert refused.status_code == 422
    assert _error_of(refused)["code"] == "invalid_expires"

    allowed = api_client.get(
        "/api/storage/download-url", params={"key": stored_key, "expires": 120}, headers=headers_a
    )
    assert allowed.status_code == 200
    assert "X-Amz-Expires=120" in allowed.json()["url"]


def test_health_endpoint(api_client) -> None:
    response = api_client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_openapi_documents_both_endpoints(api_client) -> None:
    """The integration team reads the schema, so it has to be there and honest."""

    document = api_client.get("/openapi.json")
    assert document.status_code == 200
    paths = document.json()["paths"]
    assert "post" in paths["/api/storage/upload-url"]
    assert "get" in paths["/api/storage/download-url"]
    assert api_client.get("/docs").status_code == 200
