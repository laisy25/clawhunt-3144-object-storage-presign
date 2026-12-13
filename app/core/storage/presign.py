"""Presigned URL generation (boto3, SigV4, S3 compatible endpoints).

Two public functions, both validating before they talk to the object storage:

* :func:`presign_get` — download link carrying ``response-content-disposition``
* :func:`presign_put` — upload link plus the headers the client must send

Rules enforced here (not by the caller):

====================  =====================================================
``expires``           60 s .. effective cap, anything else raises ``ValueError``
``content_type``      4-entry allow-list (jpeg/png/pdf/xlsx)
``key``               ``{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}``
logging               bucket, key, expires only - never a URL, never a signature
====================  =====================================================

The expiry is capped twice on purpose. :func:`validate_expires` rejects an out of
range value (that is the documented contract), and :func:`_signed_ttl` clamps
whatever reaches the signing call, so a future caller that forgets to validate -
or an operator setting ``OSS_PRESIGN_MAX_EXPIRES`` - still cannot mint a link
that lives longer than the deployment allows.

The upload side returns two links on purpose. The plain presigned ``PUT`` is what
most clients want, and it pins ``Content-Type`` as a signed header so a
mismatched type is rejected by the server. But only a POST policy can carry
``content-length-range``, so ``post_url`` / ``post_fields`` are the link to use
when ``max_bytes`` has to be enforced by the storage server rather than politely
requested from the browser.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping
from urllib.parse import quote

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.core.storage.config import StorageSettings
from app.core.storage.errors import (
    InvalidBucket,
    InvalidExpiryError,
    InvalidUploadSize,
    StorageBackendError,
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
_BUCKET_ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789.-")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_z(moment: datetime) -> str:
    """Serialise a UTC instant as ``...Z`` (never ``+00:00``, never a local offset)."""

    return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class PresignedUrl(str):
    """A presigned download URL that also carries the metadata safe to return.

    It *is* a string (``"response-content-disposition" in presign_get(...)`` works,
    and so does ``httpx.get(presign_get(...))``) with attributes attached, because
    callers should not have to remember an extra accessor.
    """

    __slots__ = ("method", "bucket", "key", "expires_in", "expires_at", "headers")

    def __new__(  # noqa: D401 - str subclass construction
        cls,
        url: str,
        *,
        method: str = "GET",
        bucket: str = "",
        key: str = "",
        expires_in: int = DEFAULT_EXPIRES,
        expires_at: datetime | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> "PresignedUrl":
        instance = super().__new__(cls, url)
        instance.method = method
        instance.bucket = bucket
        instance.key = key
        instance.expires_in = expires_in
        instance.expires_at = expires_at or _utc_now()
        instance.headers = dict(headers or {})
        return instance

    @property
    def url(self) -> str:
        return str(self)

    def __repr__(self) -> str:  # noqa: D105 - keeps the link out of tracebacks
        return (
            "PresignedUrl(method="
            + self.method
            + ", bucket="
            + self.bucket
            + ", key="
            + self.key
            + ", expires_in="
            + str(self.expires_in)
            + ")"
        )

    def as_dict(self, *, include_url: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "method": self.method,
            "bucket": self.bucket,
            "key": self.key,
            "expires_in": self.expires_in,
            "expires_at": _iso_z(self.expires_at),
            "headers": dict(self.headers),
        }
        if include_url:
            payload["url"] = str(self)
        return payload


class PresignedUpload(dict):
    """A presigned upload: a mapping (``result["url"]``) with attribute access."""

    def __init__(
        self,
        *,
        url: str,
        bucket: str,
        key: str,
        content_type: str,
        max_bytes: int,
        expires_in: int,
        expires_at: datetime,
        headers: Mapping[str, str] | None = None,
        post_url: str = "",
        post_fields: Mapping[str, str] | None = None,
        method: str = "PUT",
    ) -> None:
        super().__init__(
            url=url,
            method=method,
            bucket=bucket,
            key=key,
            content_type=content_type,
            max_bytes=max_bytes,
            expires_in=expires_in,
            expires_at=_iso_z(expires_at),
            headers=dict(headers or {}),
            post_url=post_url,
            post_fields=dict(post_fields or {}),
        )
        self._expires_at = expires_at

    @property
    def url(self) -> str:
        return str(self["url"])

    @property
    def method(self) -> str:
        return str(self["method"])

    @property
    def bucket(self) -> str:
        return str(self["bucket"])

    @property
    def key(self) -> str:
        return str(self["key"])

    @property
    def content_type(self) -> str:
        return str(self["content_type"])

    @property
    def max_bytes(self) -> int:
        return int(self["max_bytes"])

    @property
    def expires_in(self) -> int:
        return int(self["expires_in"])

    @property
    def expires_at(self) -> datetime:
        return self._expires_at

    @property
    def headers(self) -> dict[str, str]:
        return dict(self["headers"])

    @property
    def post_url(self) -> str:
        return str(self["post_url"])

    @property
    def post_fields(self) -> dict[str, str]:
        return dict(self["post_fields"])

    def __repr__(self) -> str:  # noqa: D105 - keeps the links out of tracebacks
        return (
            "PresignedUpload(bucket="
            + self.bucket
            + ", key="
            + self.key
            + ", content_type="
            + self.content_type
            + ", max_bytes="
            + str(self.max_bytes)
            + ", expires_in="
            + str(self.expires_in)
            + ")"
        )

    def as_dict(self, *, include_url: bool = True) -> dict[str, Any]:
        payload = {name: value for name, value in self.items() if name != "url" or include_url}
        payload["headers"] = dict(self["headers"])
        payload["post_fields"] = dict(self["post_fields"])
        return payload


def validate_expires(expires: object, *, cap: int = MAX_EXPIRES) -> int:
    """Return ``expires`` as an int inside ``[60, cap]`` or raise :class:`ValueError`."""

    ceiling = max(MIN_EXPIRES, min(int(cap), MAX_EXPIRES))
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
    if expires < MIN_EXPIRES or expires > ceiling:
        raise InvalidExpiryError(
            "expires must be between " + str(MIN_EXPIRES) + " and " + str(ceiling) + " seconds, got " + str(expires)
        )
    return expires


def _signed_ttl(ttl: object, cap: int = MAX_EXPIRES) -> int:
    """Defence in depth: clamp whatever arrives at the signing call into range.

    The public entry points validate first, so this only fires for a caller that
    skipped validation or for a deployment with a tighter cap. It never *raises*,
    because the value has already been decided to be usable; it just refuses to
    sign a window longer than the server allows.
    """

    ceiling = max(MIN_EXPIRES, min(int(cap), MAX_EXPIRES))
    try:
        value = int(ttl)  # booleans and floats included on purpose: still clamped
    except (TypeError, ValueError):
        return DEFAULT_EXPIRES
    return max(MIN_EXPIRES, min(value, ceiling))


def validate_bucket(bucket: object) -> str:
    """Validate an S3 bucket name (3-63 chars, lowercase letters/digits/dot/dash)."""

    if not isinstance(bucket, str):
        raise InvalidBucket("bucket must be a string")
    name = bucket.strip()
    if not name:
        raise InvalidBucket("bucket is required (pass bucket= or set OSS_BUCKET)")
    if len(name) < 3 or len(name) > 63:
        raise InvalidBucket("bucket name must be 3-63 characters")
    if not set(name) <= _BUCKET_ALLOWED:
        raise InvalidBucket("bucket name may only contain lowercase letters, digits, '.' and '-'")
    if not name[0].isalnum() or not name[-1].isalnum():
        raise InvalidBucket("bucket name must start and end with a letter or digit")
    if ".." in name or ".-" in name or "-." in name:
        raise InvalidBucket("bucket name must not contain '..', '.-' or '-.'")
    return name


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


def _resolve_settings(settings: StorageSettings | None) -> StorageSettings:
    return settings or StorageSettings.from_env()


def make_client(settings: StorageSettings | None = None):
    """Create an S3 client with SigV4, path-style addressing and short timeouts."""

    resolved = _resolve_settings(settings)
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
    return validate_bucket(name)


def _log_presign(action: str, bucket: str, key: str, expires: int) -> None:
    # Strict log contract: bucket, key, expires. No URL, no header map, no query.
    logger.info(
        "storage.presign." + action,
        extra={"bucket": bucket, "key": key, "expires": expires},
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
    """Create a download link, optionally forcing ``response-content-disposition``.

    ``expires`` is seconds, 60-3600 (or the tighter operator cap) - anything else
    raises :class:`ValueError`. The returned object is the URL itself; the
    attached attributes (``expires_at``, ``key``, ...) are the metadata that is
    safe to hand back to a browser.
    """

    resolved = _resolve_settings(settings)
    cap = resolved.presign_max_expires
    ttl = validate_expires(expires, cap=cap)
    validate_object_key(key)
    bucket_name = _require_bucket(bucket, resolved)
    s3 = client or make_client(resolved)

    params: dict[str, Any] = {"Bucket": bucket_name, "Key": key}
    if filename is not None:
        params["ResponseContentDisposition"] = build_content_disposition(filename)

    try:
        url = s3.generate_presigned_url("get_object", Params=params, ExpiresIn=_signed_ttl(ttl, cap))
    except (BotoCoreError, ClientError) as exc:
        raise StorageBackendError("could not presign the download link") from exc

    issued_at = now or _utc_now()
    _log_presign("get", bucket_name, key, ttl)
    return PresignedUrl(
        url,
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
    """Create an upload link that pins the content type and caps the object size.

    Returns a mapping with ``url`` (presigned PUT), ``headers`` (the header set
    the client must send unchanged, ``Content-Type`` included) and the POST
    policy variant (``post_url`` / ``post_fields``) which is the one that carries
    ``content-length-range`` server side.
    """

    resolved = _resolve_settings(settings)
    cap = resolved.presign_max_expires
    ttl = validate_expires(expires, cap=cap)
    size_limit = validate_max_bytes(max_bytes)
    canonical_type = normalize_content_type(content_type)
    validate_object_key(key)
    bucket_name = _require_bucket(bucket, resolved)
    s3 = client or make_client(resolved)

    try:
        url = s3.generate_presigned_url(
            "put_object",
            Params={"Bucket": bucket_name, "Key": key, "ContentType": canonical_type},
            ExpiresIn=_signed_ttl(ttl, cap),
        )
        post = s3.generate_presigned_post(
            Bucket=bucket_name,
            Key=key,
            Fields={"Content-Type": canonical_type},
            Conditions=[
                {"Content-Type": canonical_type},
                ["content-length-range", 1, size_limit],
            ],
            ExpiresIn=_signed_ttl(ttl, cap),
        )
    except (BotoCoreError, ClientError) as exc:
        raise StorageBackendError("could not presign the upload link") from exc

    issued_at = now or _utc_now()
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
        raise StorageBackendError("could not check the object") from exc
    except BotoCoreError as exc:
        raise StorageBackendError("could not check the object") from exc
    return True


__all__ = [
    "DEFAULT_EXPIRES",
    "MAX_EXPIRES",
    "MAX_UPLOAD_BYTES",
    "MIN_EXPIRES",
    "PresignedUpload",
    "PresignedUrl",
    "build_content_disposition",
    "make_client",
    "object_exists",
    "presign_get",
    "presign_put",
    "validate_bucket",
    "validate_expires",
    "validate_max_bytes",
]
