"""Exceptions for the storage toolkit.

Every validation failure raised by this package derives from :class:`ValueError`,
so callers get the documented contract ("out of range raises ValueError") while
the HTTP layer can still map the specific type onto a status code:

============================  ==============================================
``InvalidExpiryError``        ``expires`` outside the effective server cap
``UnsupportedContentType``    ``content_type`` outside the upload allow-list
``InvalidObjectKey``          key violates ``{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}``
``InvalidUploadSize``         ``max_bytes`` not a positive int below the ceiling
``InvalidBucket``             bucket name outside the S3 naming rules
``StorageConfigError``        required ``OSS_*`` variable missing/partial
``StorageBackendError``       the object storage answered with an error
============================  ==============================================
"""

from __future__ import annotations


class StorageError(Exception):
    """Base class for storage toolkit failures."""


class StorageConfigError(StorageError, RuntimeError):
    """Raised when a required ``OSS_*`` variable is missing or half configured."""


class InvalidExpiryError(StorageError, ValueError):
    """Raised when `expires` is not an integer inside the effective cap (60-3600 s)."""


class UnsupportedContentType(StorageError, ValueError):
    """Raised when `content_type` is outside the four-entry upload allow-list."""


class InvalidObjectKey(StorageError, ValueError):
    """Raised when an object key violates the `{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}` rule."""


class InvalidUploadSize(StorageError, ValueError):
    """Raised when `max_bytes` is not a positive integer below the hard ceiling."""


class InvalidBucket(StorageError, ValueError):
    """Raised when a bucket name cannot exist (length, characters, separators)."""


class StorageBackendError(StorageError):
    """Raised when the object storage refuses or fails the request."""


class AuditWriteError(StorageError):
    """Raised when the optional issue-audit row cannot be committed (fail closed)."""
