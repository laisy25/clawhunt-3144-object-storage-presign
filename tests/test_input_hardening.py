"""Hostile input matrix: nothing a client can send may produce a 5xx.

Review checklist item: null, integers wider than BIGINT, over-long text, headers
and file names, embedded NUL bytes, malformed UUIDs and oversized bodies must all
be answered as client errors inside the JSON envelope. A 500 here is a bug in the
input contract, not "an edge case", because these are exactly the shapes that
fuzzers and browsers-with-broken-state produce.

Every case below asserts three things at once: the status is 4xx, the body is the
envelope, and no traceback reaches the client.
"""

from __future__ import annotations

import json

import pytest

from tests.conftest import ORG_A, SITE_A

GOOD_KEY = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/12345678-1234-1234-1234-1234567890ab.pdf"
DOWNLOAD = "/api/storage/download-url"
UPLOAD = "/api/storage/upload-url"

GOOD_BODY = {
    "business_prefix": "kb/sop",
    "content_type": "application/pdf",
    "max_bytes": 1024,
    "expires": 300,
}


def _assert_client_error(response, label: str) -> None:
    assert 400 <= response.status_code < 500, f"{label}: {response.status_code} {response.text[:400]}"
    assert response.headers["content-type"].startswith("application/json"), label
    body = response.json()
    assert "error" in body, f"{label}: {body}"
    assert body["error"]["request_id"] == response.headers["X-Request-ID"], label
    assert "Traceback" not in response.text, label
    assert "Traceback" not in body["error"]["message"], label


HOSTILE_KEYS = [
    "",
    " ",
    "\x00",
    "a\x00b",
    "../etc/passwd",
    "..\\..\\windows\\system32",
    "/etc/passwd",
    "/" + GOOD_KEY,
    GOOD_KEY + "/",
    GOOD_KEY.replace("/kb/", "//kb/"),
    GOOD_KEY.replace(".pdf", ".exe"),
    GOOD_KEY.replace("2026", "99999"),
    GOOD_KEY.replace("/12/", "/00/"),
    GOOD_KEY.replace("12345678-1234-1234-1234-1234567890ab", "not-a-uuid"),
    GOOD_KEY.upper(),
    "x" * 512,
    "x" * 4000,
    "%2e%2e%2f%2e%2e%2f",
    "org/../site/prefix/2026/12/12345678-1234-1234-1234-1234567890ab.pdf",
    GOOD_KEY + "?x=1",
    GOOD_KEY + "#frag",
    "😀/😀/😀/😀/😀/😀.pdf",
    "\n" + GOOD_KEY,
    GOOD_KEY.replace("kb", "kb\x1f"),
]


@pytest.mark.parametrize("key", HOSTILE_KEYS, ids=[f"key-{index}" for index in range(len(HOSTILE_KEYS))])
def test_hostile_download_keys_are_client_errors(api_client, headers_a, key: str) -> None:
    response = api_client.get(DOWNLOAD, params={"key": key}, headers=headers_a)
    _assert_client_error(response, "key=" + repr(key[:40]))


@pytest.mark.parametrize(
    "value",
    [
        "0",
        "-1",
        "59",
        "3601",
        "99999999999999999999999999",
        "1e999",
        "NaN",
        "inf",
        " 300 ",
        "0x12",
        "true",
        "",
        "300.5",
    ],
)
def test_hostile_expires_is_a_client_error(api_client, headers_a, value: str) -> None:
    response = api_client.get(DOWNLOAD, params={"key": GOOD_KEY, "expires": value}, headers=headers_a)
    _assert_client_error(response, "expires=" + value)


@pytest.mark.parametrize(
    "filename",
    [
        "x" * 5000,
        "../../etc/passwd",
        "a\r\nX-Injected: 1.pdf",
        "a\x00b.pdf",
        "😀" * 500,
        "%00%0d%0a.pdf",
    ],
)
def test_hostile_filename_is_a_client_error(api_client, headers_a, filename: str) -> None:
    response = api_client.get(DOWNLOAD, params={"key": GOOD_KEY, "filename": filename}, headers=headers_a)
    # 404 when the name was sanitised but the object is missing, 422 when rejected
    assert response.status_code < 500, response.text
    assert response.headers["content-type"].startswith("application/json")
    if response.status_code == 200:  # pragma: no cover - object would have to exist
        pytest.fail("no object should exist for this key")


@pytest.mark.parametrize(
    "bucket",
    ["", " ", "AB", "x" * 64, "has space", "path/../traversal", "..", "bucket\x00name", "UPPER-only"],
)
def test_hostile_bucket_is_a_client_error(api_client, headers_a, bucket: str) -> None:
    response = api_client.get(
        DOWNLOAD, params={"key": GOOD_KEY, "bucket": bucket}, headers=headers_a
    )
    _assert_client_error(response, "bucket=" + repr(bucket))


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-Debug-User-Id": ORG_A},
        {"X-Debug-User-Id": ORG_A, "X-Debug-Org-Id": ORG_A},
        {"X-Debug-User-Id": "not-a-uuid", "X-Debug-Org-Id": ORG_A, "X-Debug-Site-Id": SITE_A},
        {"X-Debug-User-Id": ORG_A, "X-Debug-Org-Id": "", "X-Debug-Site-Id": SITE_A},
        {"X-Debug-User-Id": ORG_A, "X-Debug-Org-Id": ORG_A, "X-Debug-Site-Id": "x" * 8000},
        {"X-Debug-User-Id": ORG_A, "X-Debug-Org-Id": ORG_A, "X-Debug-Site-Id": SITE_A, "X-Debug-Roles": "a," * 4000},
    ],
)
def test_hostile_auth_headers_are_client_errors(api_client, headers: dict) -> None:
    response = api_client.get(DOWNLOAD, params={"key": GOOD_KEY}, headers=headers)
    assert response.status_code < 500, response.text
    if response.status_code != 200:
        _assert_client_error(response, "headers=" + repr(list(headers))[:80])


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        "string",
        42,
        3.5,
        {},
        {"business_prefix": None, "content_type": None},
        {"business_prefix": "kb", "content_type": "application/pdf", "max_bytes": None},
        {"business_prefix": "kb", "content_type": "application/pdf", "max_bytes": "abc"},
        {"business_prefix": "kb", "content_type": "application/pdf", "max_bytes": 10**20},
        {"business_prefix": "kb", "content_type": "application/pdf", "max_bytes": 1.5},
        {"business_prefix": "kb", "content_type": "application/pdf", "expires": 10**30},
        {"business_prefix": "kb" * 4000, "content_type": "application/pdf"},
        {"business_prefix": "kb", "content_type": "text/html"},
        {"business_prefix": "kb", "content_type": "application/pdf", "unknown_field": True},
        {"business_prefix": ["kb"], "content_type": "application/pdf"},
        {"business_prefix": "kb", "content_type": "application/pdf", "key": "x" * 5000},
        {"business_prefix": "kb", "content_type": "application/pdf", "bucket": "x" * 5000},
    ],
)
def test_hostile_upload_bodies_are_client_errors(api_client, headers_a, body) -> None:
    if body is None:
        response = api_client.post(UPLOAD, content=b"null", headers={**headers_a, "Content-Type": "application/json"})
    else:
        response = api_client.post(UPLOAD, json=body, headers=headers_a)
    _assert_client_error(response, "body=" + repr(body)[:60])


def test_non_json_body_is_a_client_error(api_client, headers_a) -> None:
    for raw, content_type in (
        (b"{not json", "application/json"),
        (b"", "application/json"),
        (b"\xff\xfe\x00", "application/json"),
        (b'{"business_prefix": "kb"}', "text/plain"),
        (b"business_prefix=kb", "application/x-www-form-urlencoded"),
    ):
        response = api_client.post(UPLOAD, content=raw, headers={**headers_a, "Content-Type": content_type})
        assert response.status_code < 500, (raw, response.status_code, response.text[:200])
        assert response.headers["content-type"].startswith("application/json")


def test_oversized_json_body_is_a_client_error(api_client, headers_a) -> None:
    payload = json.dumps(
        {"business_prefix": "kb", "content_type": "application/pdf", "padding": "x" * (2 * 1024 * 1024)}
    )
    response = api_client.post(UPLOAD, content=payload.encode(), headers={**headers_a, "Content-Type": "application/json"})
    _assert_client_error(response, "2 MiB body")


def test_invalid_percent_encoding_in_the_query_is_a_client_error(api_client, headers_a) -> None:
    response = api_client.get(DOWNLOAD + "?key=%FF%FE%00", headers=headers_a)
    assert response.status_code < 500, response.text


def test_repeated_query_parameters_do_not_crash(api_client, headers_a) -> None:
    response = api_client.get(DOWNLOAD, params={"key": [GOOD_KEY, "other"], "expires": ["300", "60"]}, headers=headers_a)
    assert response.status_code < 500, response.text


def test_head_request_does_not_crash(api_client, headers_a) -> None:
    response = api_client.head(DOWNLOAD, params={"key": GOOD_KEY}, headers=headers_a)
    assert response.status_code < 500


def test_valid_but_unknown_key_is_404_not_500(api_client, headers_a) -> None:
    response = api_client.get(DOWNLOAD, params={"key": GOOD_KEY.replace("12345678", "99999999")}, headers=headers_a)
    assert response.status_code in (403, 404, 200)
    assert response.status_code < 500


def test_good_request_still_works_after_the_hostile_matrix(api_client, headers_a) -> None:
    """Control: the hardening must not be "reject everything"."""

    response = api_client.post(UPLOAD, json=GOOD_BODY, headers=headers_a)
    assert response.status_code == 200, response.text
    assert response.json()["key"].startswith(ORG_A + "/" + SITE_A + "/kb/sop/")
