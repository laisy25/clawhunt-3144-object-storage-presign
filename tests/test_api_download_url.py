"""``GET /api/storage/download-url`` including the cross-organisation check."""

from __future__ import annotations

import pytest

from app.core.storage.keys import build_object_key
from tests.conftest import ORG_A, ORG_B, SITE_A, SITE_B, TEST_SECRET

BODY = b"fictional member space sop"


@pytest.fixture(scope="module")
def stored_key(api_client, headers_a, bucket, client) -> str:
    key = build_object_key(ORG_A, SITE_A, "kb/sop", "application/pdf")
    client.put_object(Bucket=bucket, Key=key, Body=BODY, ContentType="application/pdf")
    return key


def test_requires_authentication(api_client, stored_key) -> None:
    assert api_client.get("/api/storage/download-url", params={"key": stored_key}).status_code == 401


def test_returns_a_signed_link(api_client, headers_a, stored_key, http) -> None:
    response = api_client.get(
        "/api/storage/download-url", params={"key": stored_key, "expires": 120}, headers=headers_a
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["method"] == "GET"
    assert body["expires_in"] == 120
    assert body["key"] == stored_key
    assert "X-Amz-Signature=" in body["url"]
    assert TEST_SECRET not in body["url"]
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
    assert response.json()["detail"]["code"] == "org_scope_violation"


def test_org_prefix_trap_is_forbidden(api_client, headers_a) -> None:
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
    ],
)
def test_invalid_keys_are_rejected(api_client, headers_a, key: str) -> None:
    response = api_client.get("/api/storage/download-url", params={"key": key}, headers=headers_a)
    assert response.status_code == 400
    assert response.json()["detail"]["code"] == "invalid_object_key"


def test_missing_object_is_not_found(api_client, headers_a) -> None:
    key = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/66666666-7777-8888-9999-aaaaaaaaaaaa.pdf"
    response = api_client.get("/api/storage/download-url", params={"key": key}, headers=headers_a)
    assert response.status_code == 404
    assert response.json()["detail"]["code"] == "object_not_found"


@pytest.mark.parametrize("expires", [59, 3601])
def test_expiry_window_is_enforced(api_client, headers_a, stored_key, expires: int) -> None:
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": stored_key, "expires": expires},
        headers=headers_a,
    )
    assert response.status_code == 422


def test_expiry_threshold_values_are_accepted(api_client, headers_a, stored_key) -> None:
    for expires in (60, 3600):
        response = api_client.get(
            "/api/storage/download-url",
            params={"key": stored_key, "expires": expires},
            headers=headers_a,
        )
        assert response.status_code == 200
        assert response.json()["expires_in"] == expires


def test_health_endpoint(api_client) -> None:
    response = api_client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
