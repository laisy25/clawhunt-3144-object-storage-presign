"""Object-storage presigned URL toolkit (S3 compatible, boto3).

Public surface:

* :func:`build_object_key` / :func:`validate_object_key` / :func:`key_belongs_to_org`
* :func:`presign_get` / :func:`presign_put`
* :class:`StorageSettings` (environment-only configuration)
"""

from app.core.storage.config import StorageCredentials, StorageSettings
from app.core.storage.errors import (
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
from app.core.storage.keys import (
    ALLOWED_CONTENT_TYPES,
    build_object_key,
    extension_for,
    key_belongs_to_org,
    normalize_content_type,
    normalize_org_id,
    split_key,
    validate_object_key,
)
from app.core.storage.presign import (
    MAX_EXPIRES,
    MAX_UPLOAD_BYTES,
    MIN_EXPIRES,
    PresignedUpload,
    PresignedUrl,
    build_content_disposition,
    make_client,
    object_exists,
    presign_get,
    presign_put,
    validate_bucket,
    validate_expires,
    validate_max_bytes,
)

__all__ = [
    "ALLOWED_CONTENT_TYPES",
    "MAX_EXPIRES",
    "MAX_UPLOAD_BYTES",
    "MIN_EXPIRES",
    "AuditWriteError",
    "InvalidBucket",
    "InvalidExpiryError",
    "InvalidObjectKey",
    "InvalidUploadSize",
    "PresignedUpload",
    "PresignedUrl",
    "StorageBackendError",
    "StorageConfigError",
    "StorageCredentials",
    "StorageError",
    "StorageSettings",
    "UnsupportedContentType",
    "build_content_disposition",
    "build_object_key",
    "extension_for",
    "key_belongs_to_org",
    "make_client",
    "normalize_content_type",
    "normalize_org_id",
    "object_exists",
    "presign_get",
    "presign_put",
    "split_key",
    "validate_bucket",
    "validate_expires",
    "validate_max_bytes",
    "validate_object_key",
]
