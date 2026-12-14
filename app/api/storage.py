"""Presigned-URL HTTP layer.

Two endpoints, both scoped to the caller's ``org_id``:

``POST /api/storage/upload-url``    build a key server side and return an upload link
``GET  /api/storage/download-url``  cross-check the key prefix, then return a download link

The organisation check compares the first path segment of the key with the
authenticated user's ``org_id``. A mismatch is answered with 403 and never with
404: the object may well exist, we simply refuse to sign it.

Both endpoints share the toolkit validators (``validate_expires``,
``validate_object_key``, ``validate_bucket``, ``normalize_content_type``), so the
HTTP surface cannot accept anything the library would reject - there is exactly
one place where the rules live. The only extra HTTP level guards are length caps
(``max_length``) that keep a 10 MB body from ever reaching a validator.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import CurrentUser, get_current_user
from app.core.audit import record_issue
from app.core.storage import (
    StorageSettings,
    build_object_key,
    key_belongs_to_org,
    make_client,
    object_exists,
    presign_get,
    presign_put,
    validate_bucket,
    validate_expires,
    validate_object_key,
)
from app.core.storage.presign import DEFAULT_EXPIRES
from app.core.storage.redaction import install_log_redaction

logger = logging.getLogger("app.api.storage")
install_log_redaction()

router = APIRouter(prefix="/api/storage", tags=["storage"])

DEFAULT_MAX_BYTES = 20 * 1024 * 1024
MAX_KEY_LENGTH = 512
MAX_PREFIX_LENGTH = 96
MAX_CONTENT_TYPE_LENGTH = 200
MAX_FILENAME_LENGTH = 180


def request_id_of(request: Request) -> str:
    value = getattr(request.state, "request_id", "")
    return value if isinstance(value, str) else ""


class UploadUrlRequest(BaseModel):
    """Upload ticket request.

    ``key`` is optional: when omitted the server derives it from the caller's
    scope (``{org}/{site}/{business_prefix}/{yyyy}/{mm}/{uuid}.{ext}``), which is
    the shape the platform wants. Supplying a key is for re-uploading over an
    existing object and is still scope checked.
    """

    model_config = ConfigDict(extra="forbid")

    business_prefix: str = Field(..., min_length=1, max_length=MAX_PREFIX_LENGTH, examples=["crm/contract"])
    content_type: str = Field(..., min_length=1, max_length=MAX_CONTENT_TYPE_LENGTH, examples=["application/pdf"])
    max_bytes: int = Field(DEFAULT_MAX_BYTES, description="upper bound for the object body")
    expires: int | None = Field(None, description="60-3600 seconds; the server caps it")
    key: str | None = Field(None, max_length=MAX_KEY_LENGTH, description="re-upload target inside the caller org")
    bucket: str | None = Field(None, max_length=63, description="override OSS_BUCKET; must be a valid name")


class UploadUrlResponse(BaseModel):
    url: str
    method: str
    bucket: str
    key: str
    content_type: str
    max_bytes: int
    headers: dict[str, str]
    expires_in: int
    expires_at: str
    post_url: str
    post_fields: dict[str, str]
    audit_id: str | None = None
    request_id: str


class DownloadUrlResponse(BaseModel):
    url: str
    method: str
    bucket: str
    key: str
    expires_in: int
    expires_at: str
    audit_id: str | None = None
    request_id: str


def get_settings() -> StorageSettings:
    """Environment-derived settings, resolved per request so key rotation is live."""

    return StorageSettings.from_env()


def _client_fingerprint(settings: StorageSettings) -> tuple[object, ...]:
    """Everything the cached S3 client bakes in at construction time.

    A boto3 client captures the endpoint, region and credentials when it is
    created, so a deployment that swaps a short lived STS triple in the
    environment has to be compared on exactly those values before reusing it.
    """

    credentials = settings.credentials
    return (
        settings.endpoint,
        settings.region,
        settings.force_path_style,
        settings.connect_timeout,
        settings.read_timeout,
        credentials.access_key_id,
        credentials.secret_access_key,
        credentials.session_token,
    )


def get_storage_client(request: Request) -> Any:
    """One S3 client per credential set, created lazily and rebuilt on rotation.

    Caching a client for the whole process would keep signing with the credentials
    it was born with: an hourly ``OSS_STS_*`` rotation (README section 5) would then
    fail with ``ExpiredToken`` until the worker restarted. The cached instance is
    therefore tied to :func:`_client_fingerprint` and replaced as soon as the
    environment changes.
    """

    settings = get_settings()
    fingerprint = _client_fingerprint(settings)
    client = getattr(request.app.state, "storage_client", None)
    if client is None or getattr(request.app.state, "storage_client_fingerprint", None) != fingerprint:
        client = make_client(settings)
        request.app.state.storage_client = client
        request.app.state.storage_client_fingerprint = fingerprint
    return client


def _effective_ttl(expires: int | None, settings: StorageSettings) -> int:
    """Default a missing ``expires`` to 300 s, never above the server cap."""

    if expires is None:
        return min(DEFAULT_EXPIRES, settings.presign_max_expires)
    return expires


def _forbid_foreign_key(user: CurrentUser, key: str, action: str, request_id: str) -> None:
    # The key's first segment is the owning org, so the audit trail needs no
    # extra field to explain the refusal.
    logger.warning(
        "storage." + action + ".org_mismatch",
        extra={"key": key, "request_id": request_id},
    )
    raise HTTPException(
        status_code=403,
        detail={"code": "org_scope_violation", "message": "key does not belong to the current org"},
    )


@router.post("/upload-url", response_model=UploadUrlResponse, status_code=200)
def create_upload_url(
    payload: UploadUrlRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
) -> UploadUrlResponse:
    """Sign an upload link for a key inside the caller's org."""

    request_id = request_id_of(request)
    settings = get_settings()

    if payload.key is not None:
        key = validate_object_key(payload.key)
        if not key_belongs_to_org(key, user.org_id):
            _forbid_foreign_key(user, key, "upload_url", request_id)
    else:
        key = build_object_key(
            org_id=user.org_id,
            site_id=user.site_id,
            business_prefix=payload.business_prefix,
            content_type=payload.content_type,
        )

    upload = presign_put(
        bucket=payload.bucket or "",
        key=key,
        content_type=payload.content_type,
        max_bytes=payload.max_bytes,
        expires=_effective_ttl(payload.expires, settings),
        settings=settings,
        client=get_storage_client(request),
    )

    audit_id = record_issue(
        action="upload_url",
        org_id=user.org_id,
        site_id=user.site_id,
        created_by=user.user_id,
        bucket=upload.bucket,
        object_key=key,
        content_type=upload.content_type,
        max_bytes=upload.max_bytes,
        expires_in=upload.expires_in,
        request_id=request_id,
    )

    # Strict log contract: bucket, key, expires (+ correlation id). No URL.
    logger.info(
        "storage.upload_url.issued",
        extra={"bucket": upload.bucket, "key": upload.key, "expires": upload.expires_in, "request_id": request_id},
    )
    return UploadUrlResponse(**upload.as_dict(), audit_id=audit_id, request_id=request_id)


@router.get("/download-url", response_model=DownloadUrlResponse)
def create_download_url(
    request: Request,
    key: str = Query(..., min_length=1, max_length=MAX_KEY_LENGTH, description="object key"),
    expires: int | None = Query(None, description="60-3600 seconds; the server caps it"),
    filename: str | None = Query(None, max_length=MAX_FILENAME_LENGTH, description="suggested download name"),
    bucket: str | None = Query(None, max_length=63),
    user: CurrentUser = Depends(get_current_user),
) -> DownloadUrlResponse:
    """Sign a download link, but only for keys under the caller's org."""

    request_id = request_id_of(request)
    settings = get_settings()
    validated = validate_object_key(key)
    if not key_belongs_to_org(validated, user.org_id):
        _forbid_foreign_key(user, validated, "download_url", request_id)

    # Validate the whole request BEFORE the storage probe, on the same principle
    # as the org check above: answer from what we know, then ask the backend.
    # Probing first made an out-of-range ``expires`` answer 404 (object absent) or
    # 502 (backend down) instead of the documented 422, and made every malformed
    # request cost a round trip to the document store.
    ttl = validate_expires(_effective_ttl(expires, settings), cap=settings.presign_max_expires)
    target_bucket = validate_bucket(bucket or settings.bucket)

    client = get_storage_client(request)
    if not object_exists(target_bucket, validated, client=client, settings=settings):
        raise HTTPException(
            status_code=404,
            detail={"code": "object_not_found", "message": "object not found"},
        )

    link = presign_get(
        bucket=target_bucket,
        key=validated,
        expires=ttl,
        filename=filename,
        settings=settings,
        client=client,
    )

    audit_id = record_issue(
        action="download_url",
        org_id=user.org_id,
        site_id=user.site_id,
        created_by=user.user_id,
        bucket=link.bucket,
        object_key=link.key,
        content_type=None,
        max_bytes=None,
        expires_in=link.expires_in,
        request_id=request_id,
    )

    logger.info(
        "storage.download_url.issued",
        extra={"bucket": link.bucket, "key": link.key, "expires": link.expires_in, "request_id": request_id},
    )
    return DownloadUrlResponse(
        url=link.url,
        method=link.method,
        bucket=link.bucket,
        key=link.key,
        expires_in=link.expires_in,
        expires_at=link.expires_at.isoformat(timespec="seconds").replace("+00:00", "Z"),
        audit_id=audit_id,
        request_id=request_id,
    )


__all__ = [
    "DownloadUrlResponse",
    "UploadUrlRequest",
    "UploadUrlResponse",
    "create_download_url",
    "create_upload_url",
    "get_settings",
    "get_storage_client",
    "router",
]
