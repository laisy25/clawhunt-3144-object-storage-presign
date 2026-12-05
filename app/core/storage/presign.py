"""Presigned URL generation (boto3, SigV4, S3 compatible endpoints).

Two functions, both validating before they talk to the object storage:

* :func:`presign_get` — download link carrying ``response-content-disposition``
* :func:`presign_put` — upload link plus the headers the client must send

Rules enforced here (not by the caller):

====================  =====================================================
``expires``           60 - 3600 seconds, anything else raises ``ValueError``
``content_type``      4-entry allow-list (jpeg/png/pdf/xlsx)
``key``               ``{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}``
logging               bucket, key, expires only - never a URL, never a signature
====================  =====================================================

The upload side returns two links on purpose. The plain presigned ``PUT`` is
what most clients want, and it pins ``Content-Type`` as a signed header so a
mismatched type is rejected by the server. But only a POST policy can carry
``content-length-range``, so ``post_url`` / ``post_fields`` are the link to use
when ``max_bytes`` has to be enforced by the storage server rather than politely
requested from the browser.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping
from urllib.parse import quote

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.storage.config import StorageSettings
from app.core.storage.errors import (
    InvalidExpiryError,
    InvalidUploadSize,
    StorageError,
)
from app.core.storage.keys import normalize_content_type, validate_object_key
from app.core.storage.redaction import install_log_redaction

logger = logging.getLogger("app.core.storage")
install_log_redaction()

MIN_EXPIRES = 60
MAX_EXPIRES = 3600
DEFAULT_EXPIRES = 300

#: Hard ceiling for a single upload; the per-request ``max_bytes`` must stay below it.
MAX_UPLOAD_BYTES = 5 * 1024 * 1024 * 1024

_FILENAME_MAX_LENGTH = 180
_UNSAFE_FILENAME_CHARS = frozenset('\\/:"<>|?*\r\n\t ')


@dataclass(frozen=True)
class PresignedUrl:
    """A presigned download link and the metadata that is safe to return."""

    url: str = field(repr=False)
    method: str
    bucket: str
    key: str
    expires_in: int
    expires_at: datetime
    headers: Mapping[str, str] = field(default_factory=dict)

    def as_dict(self, *, include_url: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "method": self.method,
            "bucket": self.bucket,
            "key": self.key,
            "expires_in": self.expires_in,
            "expires_at": self.expires_at.isoformat().replace("+00:00", "Z"),
            "headers": dict(self.headers),
        }
        if include_url:
            payload["url"] = self.url
        return payload


@dataclass(frozen=True)
class PresignedUpload:
    """A presigned upload link (PUT) plus the size-capped POST policy variant."""

    url: str = field(repr=False)
    method: str
    bucket: str
    key: str
    content_type: str
    max_bytes: int
    expires_in: int
    expires_at: datetime
    headers: Mapping[str, str] = field(default_factory=dict)
    post_url: str = field(default="", repr=False)
    post_fields: Mapping[str, str] = field(default_factory=dict)

    def as_dict(self, *, include_url: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "method": self.method,
            "bucket": self.bucket,
            "key": self.key,
            "content_type": self.content_type,
            "max_bytes": self.max_bytes,
            "expires_in": self.expires_in,
            "expires_at": self.expires_at.isoformat().replace("+00:00", "Z"),
            "headers": dict(self.headers),
            "post_url": self.post_url,
            "post_fields": dict(self.post_fields),
        }
        if include_url:
            payload["url"] = self.url
        return payload


def validate_expires(expires: object) -> int:
    """Return ``expires`` as an int inside [60, 3600] or raise :class:`ValueError`."""

    if isinstance(expires, bool) or expires is None:
        raise InvalidExpiryError("expires must be an integer number of seconds")
    if isinstance(expires, str):
        raise InvalidExpiryError("expires must be an integer, not a string")
    if isinstance(expires, float):
        if not expires.is_integer():
            raise InvalidExpiryError("expires must be a whole number of seconds")
        expires = int(expires)
    if not isinstance(expires, int):
        raise InvalidExpiryError("expires must be an integer number of seconds")
    if expires < MIN_EXPIRES or expires > MAX_EXPIRES:
        raise InvalidExpiryError(
            "expires must be between " + str(MIN_EXPIRES) + " and " + str(MAX_EXPIRES) + " seconds, got " + str(expires)
        )
    return expires


def validate_max_bytes(max_bytes: object) -> int:
    """Return ``max_bytes`` as a positive int no larger than :data:`MAX_UPLOAD_BYTES`."""

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, (int, float)):
        raise InvalidUploadSize("max_bytes must be a positive integer")
    if isinstance(max_bytes, float):
        if not max_bytes.is_integer():
            raise InvalidUploadSize("max_bytes must be a whole number of bytes")
        max_bytes = int(max_bytes)
    max_bytes = int(max_bytes)
    if max_bytes <= 0:
        raise InvalidUploadSize("max_bytes must be greater than zero")
    if max_bytes > MAX_UPLOAD_BYTES:
        raise InvalidUploadSize("max_bytes must not exceed " + str(MAX_UPLOAD_BYTES) + " bytes")
    return max_bytes


def build_content_disposition(filename: str | None) -> str:
    """Build an RFC 6266 / RFC 5987 ``content-disposition`` value.

    Path separators, quotes, CR/LF and control characters are removed so a
    crafted filename cannot rewrite the response headers of the storage server.
    """

    if filename is None:
        return "attachment"
    if not isinstance(filename, str):
        raise StorageError("filename must be a string")
    # Take the last path component of either separator style, then drop unsafe chars.
    candidate = filename.replace("\\", "/").rsplit("/", 1)[-1]
    candidate = "".join(ch for ch in candidate if ch not in _UNSAFE_FILENAME_CHARS and ord(ch) >= 32)
    candidate = candidate.strip(". ")
    if not candidate:
        return "attachment"
    if len(candidate) > _FILENAME_MAX_LENGTH:
        stem, dot, ext = candidate.rpartition(".")
        if dot and len(ext) <= 10:
            candidate = stem[: _FILENAME_MAX_LENGTH - len(ext) - 1] + "." + ext
        else:
            candidate = candidate[:_FILENAME_MAX_LENGTH]

    ascii_fallback = candidate.encode("ascii", "ignore").decode("ascii") or "download"
    ascii_fallback = ascii_fallback.replace("\\", "").replace('"', "")
    return (
        'attachment; filename="' + ascii_fallback + '"; '
        "filename*=UTF-8''" + quote(candidate, safe="")
    )


def make_client(settings: StorageSettings | None = None):
    """Create an S3 client with SigV4, path-style addressing and short timeouts."""

    resolved = settings or StorageSettings.from_env()
    addressing = "path" if resolved.force_path_style else "virtual"
    config = Config(
        signature_version="s3v4",
        s3={"addressing_style": addressing},
        connect_timeout=resolved.connect_timeout,
        read_timeout=resolved.read_timeout,
        retries={"max_attempts": 3, "mode": "standard"},
    )
    import boto3

    return boto3.client(
        "s3",
        endpoint_url=resolved.endpoint,
        aws_access_key_id=resolved.credentials.access_key_id,
        aws_secret_access_key=resolved.credentials.secret_access_key,
        aws_session_token=resolved.credentials.session_token,
        region_name=resolved.region,
        config=config,
    )


def _require_bucket(bucket: object, settings: StorageSettings | None) -> str:
    name = bucket if isinstance(bucket, str) and bucket.strip() else (settings.bucket if settings else "")
    name = name.strip() if isinstance(name, str) else ""
    if not name:
        raise StorageError("bucket is required (pass bucket= or set OSS_BUCKET)")
    if len(name) > 63 or "/" in name:
        raise StorageError("bucket name is not valid")
    return name


def _log_presign(action: str, bucket: str, key: str, expires: int, **extra: object) -> None:
    logger.info(
        "storage.presign." + action,
        extra={
            "storage_action": action,
            "bucket": bucket,
            "key": key,
            "expires": expires,
            **extra,
        },
    )


def presign_get(
    bucket: str,
    key: str,
    expires: int = DEFAULT_EXPIRES,
    filename: str | None = None,
    *,
    settings: StorageSettings | None = None,
    client: Any | None = None,
    now: datetime | None = None,
) -> PresignedUrl:
    """Create a download link, optionally forcing ``response-content-disposition``."""

    ttl = validate_expires(expires)
    validate_object_key(key)
    bucket_name = _require_bucket(bucket, settings)
    resolved = settings or StorageSettings.from_env()
    s3 = client or make_client(resolved)

    params: dict[str, Any] = {"Bucket": bucket_name, "Key": key}
    if filename is not None:
        params["ResponseContentDisposition"] = build_content_disposition(filename)

    try:
        url = s3.generate_presigned_url("get_object", Params=params, ExpiresIn=ttl)
    except (BotoCoreError, ClientError) as exc:  # pragma: no cover - network level
        raise StorageError("could not presign the download link") from exc

    issued_at = now or datetime.now(timezone.utc)
    _log_presign("get", bucket_name, key, ttl, has_filename=bool(filename))
    return PresignedUrl(
        url=url,
        method="GET",
        bucket=bucket_name,
        key=key,
        expires_in=ttl,
        expires_at=issued_at + timedelta(seconds=ttl),
    )


def presign_put(
    bucket: str,
    key: str,
    content_type: str,
    max_bytes: int,
    expires: int = DEFAULT_EXPIRES,
    *,
    settings: StorageSettings | None = None,
    client: Any | None = None,
    now: datetime | None = None,
) -> PresignedUpload:
    """Create an upload link that pins the content type and caps the object size."""

    ttl = validate_expires(expires)
    size_limit = validate_max_bytes(max_bytes)
    canonical_type = normalize_content_type(content_type)
    validate_object_key(key)
    bucket_name = _require_bucket(bucket, settings)
    resolved = settings or StorageSettings.from_env()
    s3 = client or make_client(resolved)

    try:
        url = s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": bucket_name, "Key": key, "ContentType": canonical_type},
            ExpiresIn=ttl,
        )
        post = s3.generate_presigned_post(
            Bucket=bucket_name,
            Key=key,
            Fields={"Content-Type": canonical_type},
            Conditions=[
                {"Content-Type": canonical_type},
                ["content-length-range", 1, size_limit],
            ],
            ExpiresIn=ttl,
        )
    except (BotoCoreError, ClientError) as exc:  # pragma: no cover - network level
        raise StorageError("could not presign the upload link") from exc

    issued_at = now or datetime.now(timezone.utc)
    # Strict log contract: bucket, key, expires - nothing else, for both directions.
    _log_presign("put", bucket_name, key, ttl)
    return PresignedUpload(
        url=url,
        method="PUT",
        bucket=bucket_name,
        key=key,
        content_type=canonical_type,
        max_bytes=size_limit,
        expires_in=ttl,
        expires_at=issued_at + timedelta(seconds=ttl),
        headers={"Content-Type": canonical_type},
        post_url=post["url"],
        post_fields=post["fields"],
    )


def object_exists(bucket: str, key: str, *, client: Any, settings: StorageSettings | None = None) -> bool:
    """Return True when the object is there; a 403 counts as "not visible"."""

    try:
        client.head_object(Bucket=_require_bucket(bucket, settings), Key=key)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in {"404", "NoSuchKey", "NotFound", "403", "AccessDenied"}:
            return False
        raise StorageError("could not check the object") from exc
    except BotoCoreError as exc:  # pragma: no cover - network level
        raise StorageError("could not check the object") from exc
    return True
