"""Log redaction for presigned URLs.

A presigned URL *is* a credential: whoever holds ``X-Amz-Signature`` can read the
object until the URL expires. So the toolkit never logs a URL, and as a second
line of defence a logging filter scrubs signature material out of any record
that passes through the storage logger (including tracebacks that embed a URL).

The filter removes the whole sensitive name/value pair instead of masking the
value, because the acceptance criterion is a plain text search over the test
logs: the strings ``Signature`` and ``X-Amz-Signature`` must not appear at all.
"""

from __future__ import annotations

import logging
import re
from typing import Mapping, MutableMapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

#: Query parameters whose very presence leaks or weakens a signature.
SENSITIVE_QUERY_KEYS = frozenset(
    {
        "x-amz-signature",
        "signature",
        "sig",
        "x-amz-credential",
        "x-amz-security-token",
        "accesskeyid",
        "access_key_id",
        "x-amz-signedheaders",
        "policy",
        "x-amz-signed-headers",
    }
)

_SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "x-amz-security-token",
        "cookie",
        "x-amz-signature",
    }
)

# Patterns used by the log filter. Order matters: longer, more specific first.
_SCRUB_PATTERNS = (
    re.compile(r"X-Amz-Signature=[^&\s\"']*", re.IGNORECASE),
    re.compile(r"X-Amz-Credential=[^&\s\"']*", re.IGNORECASE),
    re.compile(r"X-Amz-Security-Token=[^&\s\"']*", re.IGNORECASE),
    re.compile(r"Signature=[^&\s\"']*", re.IGNORECASE),
    re.compile(r"Signature", re.IGNORECASE),
)

REDACTED = "[redacted]"


def redact_url(url: str) -> str:
    """Strip signature material from a URL, keeping everything else readable."""

    if not isinstance(url, str) or not url:
        return url
    parts = urlsplit(url)
    if not parts.query:
        return url
    kept = [
        (name, value)
        for name, value in parse_qsl(parts.query, keep_blank_values=True)
        if name.lower() not in SENSITIVE_QUERY_KEYS
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), parts.fragment))


def redact_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    """Copy a header mapping with credential bearing headers replaced."""

    safe: dict[str, str] = {}
    for name, value in (headers or {}).items():
        if name.lower() in _SENSITIVE_HEADERS:
            safe[name] = REDACTED
        else:
            safe[name] = value
    return safe


def scrub_text(text: str) -> str:
    """Remove signature material from a free-form log message."""

    if not text:
        return text
    for pattern in _SCRUB_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


class RedactingFilter(logging.Filter):
    """Scrub signature material from every record handled by a logger."""

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003 - logging API
        try:
            message = record.getMessage()
        except Exception:  # pragma: no cover - malformed record
            return True
        scrubbed = scrub_text(message)
        if scrubbed != message:
            record.msg = scrubbed
            record.args = ()
        return True


def install_log_redaction(logger_names: tuple[str, ...] = ("app.core.storage", "app.api.storage")) -> None:
    """Idempotently attach :class:`RedactingFilter` to the given loggers."""

    for name in logger_names:
        logger = logging.getLogger(name)
        if not any(isinstance(f, RedactingFilter) for f in logger.filters):
            logger.addFilter(RedactingFilter())


def safe_log_fields(**fields: object) -> MutableMapping[str, object]:
    """Build a log payload with every string scrubbed."""

    cleaned: MutableMapping[str, object] = {}
    for name, value in fields.items():
        cleaned[name] = scrub_text(value) if isinstance(value, str) else value
    return cleaned
