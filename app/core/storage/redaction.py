"""Log hygiene for signed links.

A presigned URL *is* a credential: whoever holds its signature query parameter can
read (or overwrite) the object until it expires. So the toolkit never logs a URL
or a header map, and this filter is the second line of defence for the cases the
first line cannot cover - a traceback, a third party library message, a warning
that embeds the request line.

The filter removes the sensitive ``name=value`` pair as a whole - name included.
A log line that still carries the field name next to a mask is ambiguous (a plain
text search for the field cannot tell "we redacted it" from "it leaked"), and the
name alone has no operational value. What must survive is everything that is
useful evidence: the URL path, the bucket, the expiry, the status code.
"""

from __future__ import annotations

import logging
import re
from typing import Mapping, MutableMapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

#: Query/header names whose *value* authenticates a request.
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

# ``name=value`` pairs, for any of the sensitive names, in any case. The leading
# delimiter is captured so that consecutive pairs keep their separators.
_NAME_ALTERNATION = "|".join(sorted((re.escape(name) for name in SENSITIVE_QUERY_KEYS), key=len, reverse=True))
_PAIR_PATTERN = re.compile(
    r"([?&;\s\"']|^)(" + _NAME_ALTERNATION + r")=[^&\s\"'<>]*",
    re.IGNORECASE,
)

#: A bare 64 hex character token is a signature or a key derived from one.
_BARE_HEX64 = re.compile(r"\b[0-9a-f]{64}\b", re.IGNORECASE)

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
    """Remove sensitive ``name=value`` pairs entirely, plus bare 64 hex tokens."""

    if not text:
        return text
    cleaned = _PAIR_PATTERN.sub(lambda match: match.group(1) + REDACTED, text)
    return _BARE_HEX64.sub(REDACTED, cleaned)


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


def install_log_redaction(logger_names: tuple[str, ...] = ("app", "app.core.storage", "app.api.storage")) -> None:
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
