"""Object key rules: ``{org_id}/{site_id}/{business_prefix}/{yyyy}/{mm}/{uuid}.{ext}``.

The key is the only thing the browser ever sees in a download URL, so it is
validated on the way in (upload) and on the way out (download). Rejecting
``..``, absolute paths and empty segments is what keeps a signed URL from
turning into an arbitrary-object read against the whole bucket.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Mapping

from app.core.storage.errors import InvalidObjectKey, UnsupportedContentType

#: Upload allow-list: the four document/image types the member space actually accepts.
ALLOWED_CONTENT_TYPES: Mapping[str, str] = {
    "image/jpeg": "jpg",
    "image/png": "png",
    "application/pdf": "pdf",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
}

EXT_TO_CONTENT_TYPE: Mapping[str, str] = {ext: ctype for ctype, ext in ALLOWED_CONTENT_TYPES.items()}

_PREFIX_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_YEAR = re.compile(r"^(20\d{2})$")
_MONTH = re.compile(r"^(0[1-9]|1[0-2])$")
_OBJECT_NAME = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

MAX_KEY_LENGTH = 512
MAX_PREFIX_SEGMENTS = 3


@dataclass(frozen=True)
class KeyParts:
    org_id: str
    site_id: str
    business_prefix: str
    year: str
    month: str
    object_id: str
    ext: str
    content_type: str


def normalize_content_type(content_type: object) -> str:
    """Return the canonical allow-listed content type or raise.

    Parameters are lowercase-stripped because HTTP clients disagree about case
    (``Application/PDF``), but the parameters (``; charset=``) are dropped: a
    signed header must match byte for byte, a stray parameter breaks the PUT.
    """

    if not isinstance(content_type, str) or not content_type.strip():
        raise UnsupportedContentType("content_type must be a non-empty string")
    canonical = content_type.split(";", 1)[0].strip().lower()
    if canonical not in ALLOWED_CONTENT_TYPES:
        raise UnsupportedContentType(
            "content_type not allowed: " + canonical + " (allowed: " + ", ".join(sorted(ALLOWED_CONTENT_TYPES)) + ")"
        )
    return canonical


def extension_for(content_type: object) -> str:
    return ALLOWED_CONTENT_TYPES[normalize_content_type(content_type)]


def _check_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise InvalidObjectKey(field + " must be a UUID string")
    text = value.strip().lower()
    if not text:
        raise InvalidObjectKey(field + " must not be empty")
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidObjectKey(field + " must be a UUID") from exc
    if str(parsed) != text:
        raise InvalidObjectKey(field + " must be a canonical UUID (8-4-4-4-12)")
    return text


def _check_prefix(prefix: object) -> str:
    if not isinstance(prefix, str) or not prefix.strip():
        raise InvalidObjectKey("business_prefix must be a non-empty string")
    text = prefix.strip()
    if text.startswith("/"):
        raise InvalidObjectKey("business_prefix must not start with '/'")
    if "\\" in text:
        raise InvalidObjectKey("business_prefix must not contain backslashes")
    if _CONTROL_CHARS.search(text):
        raise InvalidObjectKey("business_prefix must not contain control characters")
    segments = text.split("/")
    if len(segments) > MAX_PREFIX_SEGMENTS:
        raise InvalidObjectKey("business_prefix supports at most 3 segments")
    for segment in segments:
        if segment == "":
            raise InvalidObjectKey("business_prefix must not contain empty segments")
        if segment in (".", ".."):
            raise InvalidObjectKey("business_prefix must not contain '.' or '..' segments")
        if not _PREFIX_SEGMENT.match(segment):
            raise InvalidObjectKey(
                "business_prefix segment must match ^[a-z0-9][a-z0-9_-]{0,31}$: " + segment
            )
    return "/".join(segments)


def build_object_key(
    org_id: str,
    site_id: str,
    business_prefix: str,
    content_type: str,
    *,
    now: datetime | None = None,
    object_id: str | uuid.UUID | None = None,
) -> str:
    """Build the canonical object key for a new upload.

    >>> build_object_key("7f1c2b34-0000-4000-8000-000000000001",
    ...                  "9a3d4c56-0000-4000-8000-000000000002",
    ...                  "crm/contract", "application/pdf",
    ...                  object_id="0123456789abcdef0123456789abcdef")
    '7f1c2b34-0000-4000-8000-000000000001/9a3d4c56-0000-4000-8000-000000000002/crm/contract/2026/12/01234567-89ab-cdef-0123-456789abcdef.pdf'
    """

    org = _check_uuid(org_id, "org_id")
    site = _check_uuid(site_id, "site_id")
    prefix = _check_prefix(business_prefix)
    content_type = normalize_content_type(content_type)
    ext = ALLOWED_CONTENT_TYPES[content_type]

    moment = now or datetime.now(timezone.utc)
    if not isinstance(moment, datetime):
        raise InvalidObjectKey("now must be a datetime")
    if moment.tzinfo is None or moment.utcoffset() is None:
        # A naive datetime is a timezone bug waiting to happen: the yyyy/mm
        # partition would silently follow the process local zone.
        raise InvalidObjectKey("now must be timezone-aware (UTC)")
    moment = moment.astimezone(timezone.utc)
    year = f"{moment.year:04d}"
    month = f"{moment.month:02d}"

    if object_id is None:
        identifier = str(uuid.uuid4())
    elif isinstance(object_id, uuid.UUID):
        identifier = str(object_id)
    else:
        identifier = str(object_id).strip().lower()
        # Accept the 32-hex form and normalise it to 8-4-4-4-12 before validating.
        if len(identifier) == 32 and re.fullmatch(r"[0-9a-f]{32}", identifier):
            identifier = str(uuid.UUID(identifier))
    if not _OBJECT_NAME.match(identifier):
        raise InvalidObjectKey("object_id must be a canonical UUID")

    key = f"{org}/{site}/{prefix}/{year}/{month}/{identifier}.{ext}"
    if len(key) > MAX_KEY_LENGTH:
        raise InvalidObjectKey("object key is longer than " + str(MAX_KEY_LENGTH) + " characters")
    return key


def validate_object_key(key: object) -> str:
    """Validate a key received from a client and return it unchanged."""

    if not isinstance(key, str) or not key:
        raise InvalidObjectKey("key must be a non-empty string")
    if len(key) > MAX_KEY_LENGTH:
        raise InvalidObjectKey("key is longer than " + str(MAX_KEY_LENGTH) + " characters")
    if key.startswith("/"):
        raise InvalidObjectKey("key must not be an absolute path")
    if "\\" in key:
        raise InvalidObjectKey("key must not contain backslashes")
    if _CONTROL_CHARS.search(key):
        raise InvalidObjectKey("key must not contain control characters")
    if "?" in key or "#" in key:
        raise InvalidObjectKey("key must not contain query or fragment separators")
    segments = key.split("/")
    for segment in segments:
        if segment == "":
            raise InvalidObjectKey("key must not contain empty segments")
        if segment in (".", ".."):
            raise InvalidObjectKey("key must not contain '.' or '..' segments")
    if len(segments) < 6 or len(segments) > 6 + MAX_PREFIX_SEGMENTS - 1:
        raise InvalidObjectKey("key must look like {org}/{site}/{prefix}/{yyyy}/{mm}/{uuid}.{ext}")
    _check_uuid(segments[0], "key.org_id")
    _check_uuid(segments[1], "key.site_id")
    for segment in segments[2:-3]:
        if not _PREFIX_SEGMENT.match(segment):
            raise InvalidObjectKey("key prefix segment is invalid: " + segment)
    if not _YEAR.match(segments[-3]):
        raise InvalidObjectKey("key must carry a four digit year")
    if not _MONTH.match(segments[-2]):
        raise InvalidObjectKey("key must carry a two digit month")
    name, _, ext = segments[-1].rpartition(".")
    if not _OBJECT_NAME.match(name):
        raise InvalidObjectKey("key object name must be a canonical UUID")
    if ext not in EXT_TO_CONTENT_TYPE:
        raise InvalidObjectKey("key extension is not allow-listed: " + (ext or "<none>"))
    return key


def split_key(key: str) -> KeyParts:
    """Validate ``key`` and return its parts."""

    validate_object_key(key)
    segments = key.split("/")
    name, _, ext = segments[-1].rpartition(".")
    return KeyParts(
        org_id=segments[0],
        site_id=segments[1],
        business_prefix="/".join(segments[2:-3]),
        year=segments[-3],
        month=segments[-2],
        object_id=name,
        ext=ext,
        content_type=EXT_TO_CONTENT_TYPE[ext],
    )


def normalize_org_id(org_id: object) -> str:
    """Canonicalise an org id from the auth layer, raising the key error family."""

    return _check_uuid(org_id, "org_id")


def key_belongs_to_org(key: str, org_id: str) -> bool:
    """True when ``key`` lives under ``org_id``.

    Compares whole path segments, so ``orgA2/...`` never matches ``orgA``.
    """

    try:
        org = normalize_org_id(org_id)
        validate_object_key(key)
    except (InvalidObjectKey, ValueError):
        return False
    return key.split("/", 1)[0] == org
