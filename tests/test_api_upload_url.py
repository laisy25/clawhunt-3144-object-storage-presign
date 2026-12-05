"""``POST /api/storage/upload-url``."""

from __future__ import annotations

import re

import pytest

from tests.conftest import ORG_A, ORG_B, SITE_A


def _payload(**overrides):
    payload = {
        "business_prefix": "crm/contract",
        "content_type": "application/pdf",
        "max_bytes": 5 * 1024 * 1024,
        "expires": 300,
    }
    payload.update(overrides)
    return payload


def test_requires_authentication(api_client) -> None:
    response = api_client.post("/api/storage/upload-url", json=_payload())
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "unauthenticated"


def test_rejects_malformed_org_header(api_client, headers_a) -> None:
    headers = dict(headers_a, **{"X-Debug-Org-Id": "not-a-uuid"})
    assert api_client.post("/api/storage/upload-url", json=_payload(), headers=headers).status_code == 401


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
    assert "X-Amz-Signature=" in body["url"]
    assert body["expires_at"].endswith("Z")


def test_key_is_inside_the_caller_org_not_the_client_claim(api_client, headers_a) -> None:
    """An org id in the body is not part of the contract: only the dependency decides."""

    response = api_client.post(
        "/api/storage/upload-url",
        json=_payload(org_id=ORG_B),
        headers=headers_a,
    )
    assert response.status_code == 200
    assert response.json()["key"].startswith(ORG_A + "/")


def test_reupload_to_an_existing_key_inside_the_org(api_client, headers_a) -> None:
    first = api_client.post("/api/storage/upload-url", json=_payload(), headers=headers_a).json()
    second = api_client.post(
        "/api/storage/upload-url", json=_payload(key=first["key"]), headers=headers_a
    )
    assert second.status_code == 200
    assert second.json()["key"] == first["key"]


def test_reupload_to_a_foreign_key_is_forbidden(api_client, headers_a) -> None:
    foreign = ORG_B + "/" + SITE_A + "/crm/contract/2026/12/33333333-4444-5555-6666-777777777777.pdf"
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(key=foreign), headers=headers_a
    )
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "org_scope_violation"


@pytest.mark.parametrize("prefix", ["../etc", "/absolute", "crm//contract", "CRM", ""])
def test_invalid_prefix_is_a_bad_request(api_client, headers_a, prefix: str) -> None:
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(business_prefix=prefix), headers=headers_a
    )
    assert response.status_code in (400, 422)


def test_unsupported_content_type(api_client, headers_a) -> None:
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(content_type="text/html"), headers=headers_a
    )
    assert response.status_code == 415
    assert response.json()["detail"]["code"] == "unsupported_content_type"


@pytest.mark.parametrize("expires", [59, 0, 3601, 86400])
def test_expiry_window_is_enforced_at_the_edge(api_client, headers_a, expires: int) -> None:
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(expires=expires), headers=headers_a
    )
    assert response.status_code == 422


def test_max_bytes_above_the_ceiling(api_client, headers_a) -> None:
    response = api_client.post(
        "/api/storage/upload-url", json=_payload(max_bytes=6 * 1024 * 1024 * 1024), headers=headers_a
    )
    assert response.status_code == 422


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
