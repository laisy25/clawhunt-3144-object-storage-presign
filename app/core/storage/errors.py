"""Exceptions for the storage toolkit.

Every validation failure raised by this package derives from :class:`ValueError`
so callers can keep the documented contract
("effective duration out of range raises ValueError") while still catching the
specific type when they want to map it to an HTTP status code.
"""

from __future__ import annotations


class StorageError(Exception):
    """Base class for storage toolkit failures."""


class StorageConfigError(StorageError, RuntimeError):
    """Raised when the object storage configuration comes from nowhere but env vars."""


class InvalidExpiryError(StorageError, ValueError):
    """Raised when `expires` is not an integer inside [60, 3600] seconds."""


class UnsupportedContentType(StorageError, ValueError):
    """Raised when `content_type` is outside the four-entry upload allow-list."""


class InvalidObjectKey(StorageError, ValueError):
    """Raised when an object key violates the `{org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}` rule."""


class InvalidUploadSize(StorageError, ValueError):
    """Raised when `max_bytes` is not a positive integer below the hard ceiling."""
