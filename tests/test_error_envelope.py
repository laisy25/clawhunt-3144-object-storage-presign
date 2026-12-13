"""One JSON envelope for every failure, including the ones the framework raises.

Review checklist item: 404 / 405 / 422 (and a genuine 500) must all leave the
service in the same shape, so an integration client can branch on
``error.code`` instead of guessing whether ``detail`` is a string, a dict or a
list. The correlation id must be the same in the body and in the header, so a log
line and a browser report can be matched.
"""

from __future__ import annotations

import pytest

from tests.conftest import ORG_A, SITE_A

KEY = ORG_A + "/" + SITE_A + "/kb/sop/2026/12/12345678-1234-1234-1234-1234567890ab.pdf"


def _assert_envelope(response, status: int, code: str | None = None) -> dict:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/json"), response.headers["content-type"]
    body = response.json()
    assert set(body) == {"error"}, body
    error = body["error"]
    assert set(error) >= {"code", "message", "status", "request_id"}, error
    assert error["status"] == status
    assert isinstance(error["message"], str) and error["message"]
    assert error["request_id"] == response.headers["X-Request-ID"]
    if code is not None:
        assert error["code"] == code, error
    return error


def test_unknown_path_is_a_json_404(api_client, headers_a) -> None:
    _assert_envelope(api_client.get("/api/storage/nope", headers=headers_a), 404, "not_found")


def test_unknown_service_path_is_a_json_404(api_client) -> None:
    _assert_envelope(api_client.get("/does-not-exist"), 404, "not_found")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("put", "/api/storage/download-url?key=" + KEY),
        ("post", "/api/storage/download-url"),
        ("get", "/api/storage/upload-url"),
        ("delete", "/api/storage/upload-url"),
        ("patch", "/api/storage/download-url"),
    ],
)
def test_wrong_method_is_a_json_405(api_client, headers_a, method: str, path: str) -> None:
    response = getattr(api_client, method)(path, headers=headers_a)
    _assert_envelope(response, 405, "method_not_allowed")


def test_bad_query_parameter_is_a_json_422(api_client, headers_a) -> None:
    response = api_client.get(
        "/api/storage/download-url", params={"key": KEY, "expires": "not-a-number"}, headers=headers_a
    )
    error = _assert_envelope(response, 422, "validation_error")
    assert any(detail["field"] == "query.expires" for detail in error["details"])
    # the offending input is never echoed back
    assert "not-a-number" not in str(error["details"])


def test_bad_body_is_a_json_422(api_client, headers_a) -> None:
    response = api_client.post("/api/storage/upload-url", json={"business_prefix": "kb"}, headers=headers_a)
    error = _assert_envelope(response, 422, "validation_error")
    fields = {detail["field"] for detail in error["details"]}
    assert "body.content_type" in fields


def test_framework_validation_error_has_no_html_and_no_trace(api_client, headers_a) -> None:
    response = api_client.post(
        "/api/storage/upload-url", content=b"{not json", headers={**headers_a, "Content-Type": "application/json"}
    )
    error = _assert_envelope(response, 422, "validation_error")
    assert "Traceback" not in str(error)
    assert "pydantic" not in response.text.lower()


def test_unhandled_exception_is_a_json_500(lenient_client, headers_a, monkeypatch) -> None:
    """The escape hatch matters: a bug must still answer in the envelope."""

    import app.api.storage as storage_module

    def explode(*_args, **_kwargs):
        raise RuntimeError("simulated bug")

    monkeypatch.setattr(storage_module, "get_settings", explode)
    response = lenient_client.get("/api/storage/download-url", params={"key": KEY}, headers=headers_a)
    error = _assert_envelope(response, 500, "internal_error")
    assert "simulated bug" not in response.text
    assert "Traceback" not in response.text
    assert error["message"] == "internal server error"


def test_caller_supplied_request_id_is_echoed(api_client, headers_a) -> None:
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": KEY},
        headers={**headers_a, "X-Request-ID": "trace-abc-123"},
    )
    assert response.status_code == 404  # valid key, no object behind it
    assert response.headers["X-Request-ID"] == "trace-abc-123"


def test_oversized_request_id_is_replaced_not_echoed(api_client, headers_a) -> None:
    hostile = "x" * 4000
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": KEY},
        headers={**headers_a, "X-Request-ID": hostile},
    )
    generated = response.headers["X-Request-ID"]
    assert generated != hostile
    assert len(generated) <= 64


def test_request_id_with_control_characters_is_replaced(api_client, headers_a) -> None:
    response = api_client.get(
        "/api/storage/download-url",
        params={"key": KEY},
        headers={**headers_a, "X-Request-ID": "abc def"},
    )
    assert response.headers["X-Request-ID"] != "abc def"


def test_missing_storage_configuration_is_a_json_503(api_client, headers_a, monkeypatch) -> None:
    monkeypatch.delenv("OSS_ENDPOINT", raising=False)
    response = api_client.get("/api/storage/download-url", params={"key": KEY}, headers=headers_a)
    _assert_envelope(response, 503, "storage_not_configured")


def test_missing_auth_mode_is_a_json_503(api_client, headers_a, monkeypatch) -> None:
    monkeypatch.setenv("APP_AUTH_MODE", "iam")
    response = api_client.get("/api/storage/download-url", params={"key": KEY}, headers=headers_a)
    _assert_envelope(response, 503, "iam_not_wired")


def test_invalid_auth_mode_value_fails_closed(api_client, headers_a, monkeypatch) -> None:
    monkeypatch.setenv("APP_AUTH_MODE", "trust-me")
    response = api_client.get("/api/storage/download-url", params={"key": KEY}, headers=headers_a)
    _assert_envelope(response, 503, "auth_misconfigured")


def test_unauthorised_has_no_link_and_no_key(api_client) -> None:
    response = api_client.get("/api/storage/download-url", params={"key": KEY})
    error = _assert_envelope(response, 401, "unauthenticated")
    assert "url" not in response.text
    assert KEY not in str(error)
