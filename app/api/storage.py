"""Presigned-URL HTTP layer.

Two endpoints, both scoped to the caller's ``org_id``:

``POST /api/storage/upload-url``    build a key server side and return an upload link
``GET  /api/storage/download-url``  cross-check the key prefix, then return a download link

The organisation check compares the first path segment of the key with the
authenticated user's ``org_id``. A mismatch is answered with 403 and never with
404: the object may well exist, we simply refuse to sign it.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser, get_current_user
from app.core.storage import (
    PresignedUpload,
    PresignedUrl,
    StorageSettings,
    build_object_key,
    key_belongs_to_org,
    make_client,
    presign_get,
    presign_put,
    validate_object_key,
)
from app.core.storage.presign import DEFAULT_EXPIRES, object_exists
from app.core.storage.redaction import install_log_redaction

logger = logging.getLogger("app.api.storage")
install_log_redaction()

router = APIRouter(prefix="/api/storage", tags=["storage"])

DEFAULT_MAX_BYTES = 20 * 1024 * 1024


class UploadUrlRequest(BaseModel):
    business_prefix: str = Field(..., min_length=1, max_length=96, examples=["crm/contract"])
    content_type: str = Field(..., examples=["application/pdf"])
    max_bytes: int = Field(DEFAULT_MAX_BYTES, gt=0, le=5 * 1024 * 1024 * 1024)
    expires: int = Field(DEFAULT_EXPIRES, ge=60, le=3600)
    key: str | None = Field(
        None,
        description="re-upload to an existing key; must stay inside the caller org",
        max_length=512,
    )
    bucket: str | None = Field(None, description="override OSS_BUCKET, rarely needed")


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


class DownloadUrlResponse(BaseModel):
    url: str
    method: str
    bucket: str
    key: str
    expires_in: int
    expires_at: str


def get_settings() -> StorageSettings:
    """Environment-derived settings, resolved per request so key rotation is live."""

    return StorageSettings.from_env()


def get_storage_client(request: Request) -> Any:
    """One S3 client per app instance, created lazily on first use."""

    client = getattr(request.app.state, "storage_client", None)
    if client is None:
        client = make_client(get_settings())
        request.app.state.storage_client = client
    return client


def _forbid_foreign_key(user: CurrentUser, key: str, action: str) -> None:
    logger.warning(
        "storage." + action + ".org_mismatch",
        extra={"org_id": user.org_id, "key_org": key.split("/", 1)[0], "key": key},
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

    if payload.key is not None:
        key = validate_object_key(payload.key)
        if not key_belongs_to_org(key, user.org_id):
            _forbid_foreign_key(user, key, "upload_url")
    else:
        key = build_object_key(
            org_id=user.org_id,
            site_id=user.site_id,
            business_prefix=payload.business_prefix,
            content_type=payload.content_type,
        )

    upload: PresignedUpload = presign_put(
        bucket=payload.bucket or "",
        key=key,
        content_type=payload.content_type,
        max_bytes=payload.max_bytes,
        expires=payload.expires,
        settings=get_settings(),
        client=get_storage_client(request),
    )
    logger.info(
        "storage.upload_url.issued",
        extra={
            "org_id": user.org_id,
            "site_id": user.site_id,
            "user_id": user.user_id,
            "bucket": upload.bucket,
            "key": upload.key,
            "expires": upload.expires_in,
            "max_bytes": upload.max_bytes,
        },
    )
    return UploadUrlResponse(**upload.as_dict())


@router.get("/download-url", response_model=DownloadUrlResponse)
def create_download_url(
    request: Request,
    key: str = Query(..., min_length=1, max_length=512, description="object key"),
    expires: int = Query(DEFAULT_EXPIRES, ge=60, le=3600),
    filename: str | None = Query(None, max_length=180, description="suggested download name"),
    bucket: str | None = Query(None),
    user: CurrentUser = Depends(get_current_user),
) -> DownloadUrlResponse:
    """Sign a download link, but only for keys under the caller's org."""

    validated = validate_object_key(key)
    if not key_belongs_to_org(validated, user.org_id):
        _forbid_foreign_key(user, validated, "download_url")

    settings = get_settings()
    client = get_storage_client(request)
    target_bucket = bucket or settings.bucket
    if not object_exists(target_bucket, validated, client=client, settings=settings):
        raise HTTPException(
            status_code=404,
            detail={"code": "object_not_found", "message": "object not found"},
        )

    link: PresignedUrl = presign_get(
        bucket=target_bucket,
        key=validated,
        expires=expires,
        filename=filename,
        settings=settings,
        client=client,
    )
    logger.info(
        "storage.download_url.issued",
        extra={
            "org_id": user.org_id,
            "site_id": user.site_id,
            "user_id": user.user_id,
            "bucket": link.bucket,
            "key": link.key,
            "expires": link.expires_in,
        },
    )
    return DownloadUrlResponse(
        url=link.url,
        method=link.method,
        bucket=link.bucket,
        key=link.key,
        expires_in=link.expires_in,
        expires_at=link.expires_at.isoformat().replace("+00:00", "Z"),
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
