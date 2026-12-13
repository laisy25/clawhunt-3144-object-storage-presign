"""FastAPI application for the storage unit.

Run locally::

    uvicorn app.main:app --reload

The app only owns the two ``/api/storage`` endpoints plus a health probe; every
domain router of the member space platform is mounted by the integration server.

Error shape
-----------
Every failure - including the ones FastAPI/Starlette generate themselves (404,
405, 422, 413) - leaves the process as the same JSON envelope::

    {"error": {"code": "invalid_object_key",
               "message": "...",
               "status": 422,
               "request_id": "b0f0..."}}

with the same ``request_id`` echoed in the ``X-Request-ID`` response header. A
caller never has to parse HTML, never has to distinguish ``{"detail": "Not Found"}``
from ``{"detail": [{...}]}``, and never sees a stack trace. Success responses stay
plain payloads with a ``request_id`` field added.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Sequence

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.storage import router as storage_router
from app.core.storage import (
    AuditWriteError,
    InvalidBucket,
    InvalidExpiryError,
    InvalidObjectKey,
    InvalidUploadSize,
    StorageBackendError,
    StorageConfigError,
    StorageError,
    UnsupportedContentType,
)
from app.core.storage.redaction import install_log_redaction

logger = logging.getLogger("app")
install_log_redaction(("app", "app.core.storage", "app.api.storage", "app.core.audit"))

REQUEST_ID_HEADER = "X-Request-ID"
MAX_REQUEST_ID_LENGTH = 64
MAX_VALIDATION_DETAILS = 10

#: Fallback code for status codes that Starlette itself raises.
_STATUS_CODES = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "unprocessable_entity",
    429: "too_many_requests",
    500: "internal_error",
    501: "not_implemented",
    502: "bad_gateway",
    503: "service_unavailable",
}


def sanitize_request_id(value: object) -> str | None:
    """Accept a caller supplied correlation id only when it is boring ASCII."""

    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > MAX_REQUEST_ID_LENGTH:
        return None
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in candidate):
        return None
    return candidate


def _request_id(request: Request) -> str:
    existing = getattr(request.state, "request_id", None)
    if isinstance(existing, str) and existing:
        return existing
    generated = uuid.uuid4().hex
    request.state.request_id = generated
    return generated


def error_response(
    request: Request,
    status_code: int,
    code: str,
    message: str,
    details: Sequence[dict[str, Any]] | None = None,
) -> JSONResponse:
    """The one and only error envelope."""

    request_id = _request_id(request)
    body: dict[str, Any] = {
        "error": {
            "code": code,
            "message": message,
            "status": status_code,
            "request_id": request_id,
        }
    }
    if details:
        body["error"]["details"] = list(details)
    return JSONResponse(status_code=status_code, content=body, headers={REQUEST_ID_HEADER: request_id})


def create_app() -> FastAPI:
    application = FastAPI(
        title="Member Space · Object Storage API",
        version="1.1.0",
        description="Presigned upload/download links for the member space platform.",
    )
    application.include_router(storage_router)

    @application.middleware("http")
    async def request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
        request.state.request_id = sanitize_request_id(request.headers.get(REQUEST_ID_HEADER)) or uuid.uuid4().hex
        response = await call_next(request)
        response.headers[REQUEST_ID_HEADER] = request.state.request_id
        return response

    @application.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for error in exc.errors()[:MAX_VALIDATION_DETAILS]:
            location = ".".join(str(part) for part in error.get("loc", ()))
            details.append(
                {
                    "field": location,
                    "message": str(error.get("msg", "invalid value"))[:200],
                    "type": str(error.get("type", "value_error"))[:64],
                }
            )
        return error_response(request, 422, "validation_error", "request validation failed", details)

    @application.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail = exc.detail
        if isinstance(detail, dict) and "code" in detail:
            return error_response(
                request,
                exc.status_code,
                str(detail.get("code", "error")),
                str(detail.get("message", "request failed")),
            )
        code = _STATUS_CODES.get(exc.status_code, "error")
        message = detail if isinstance(detail, str) and detail else code.replace("_", " ")
        return error_response(request, exc.status_code, code, message)

    @application.exception_handler(InvalidExpiryError)
    async def _expiry_handler(request: Request, exc: InvalidExpiryError) -> JSONResponse:
        return error_response(request, 422, "invalid_expires", str(exc))

    @application.exception_handler(InvalidUploadSize)
    async def _size_handler(request: Request, exc: InvalidUploadSize) -> JSONResponse:
        return error_response(request, 422, "invalid_max_bytes", str(exc))

    @application.exception_handler(UnsupportedContentType)
    async def _type_handler(request: Request, exc: UnsupportedContentType) -> JSONResponse:
        return error_response(request, 422, "unsupported_content_type", str(exc))

    @application.exception_handler(InvalidBucket)
    async def _bucket_handler(request: Request, exc: InvalidBucket) -> JSONResponse:
        return error_response(request, 422, "invalid_bucket", str(exc))

    @application.exception_handler(InvalidObjectKey)
    async def _key_handler(request: Request, exc: InvalidObjectKey) -> JSONResponse:
        return error_response(request, 422, "invalid_object_key", str(exc))

    @application.exception_handler(StorageConfigError)
    async def _config_handler(request: Request, exc: StorageConfigError) -> JSONResponse:
        logger.error("storage.config_error", extra={"request_id": _request_id(request), "reason": str(exc)[:200]})
        return error_response(request, 503, "storage_not_configured", "object storage is not configured")

    @application.exception_handler(AuditWriteError)
    async def _audit_handler(request: Request, exc: AuditWriteError) -> JSONResponse:
        logger.error("storage.audit_unavailable", extra={"request_id": _request_id(request)})
        return error_response(request, 503, "audit_unavailable", "the issue audit could not be persisted")

    @application.exception_handler(StorageBackendError)
    async def _backend_handler(request: Request, exc: StorageBackendError) -> JSONResponse:
        logger.error("storage.backend_error", extra={"request_id": _request_id(request), "reason": str(exc)[:200]})
        return error_response(request, 502, "storage_unavailable", "object storage is unavailable")

    @application.exception_handler(StorageError)
    async def _storage_handler(request: Request, exc: StorageError) -> JSONResponse:
        logger.error("storage.error", extra={"request_id": _request_id(request), "reason": str(exc)[:200]})
        return error_response(request, 502, "storage_unavailable", "object storage is unavailable")

    @application.exception_handler(Exception)
    async def _unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        # Log with the correlation id, answer with nothing that helps an attacker.
        logger.exception("unhandled_exception", extra={"request_id": _request_id(request)})
        return error_response(request, 500, "internal_error", "internal server error")

    @application.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "storage-api"}

    return application


app = create_app()
