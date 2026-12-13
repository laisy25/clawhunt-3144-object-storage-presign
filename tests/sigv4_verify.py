"""An independent AWS SigV4 implementation, used only by the test suite.

Why this file exists
--------------------
Acceptance criterion 2 says "the link must be refused after it expires" and the
review checklist says a signed link has to be validated by something other than
the SDK that produced it. If the only thing that ever checks a presigned URL is
boto3 - the same code that signed it - then a wrong ExpiresIn, a mis-encoded
canonical request or a silently dropped signature header would still "pass".

So this module re-derives the signature from the URL and the secret with nothing
but ``hashlib``/``hmac``: it never imports botocore. It can therefore

* verify a URL boto3 produced (two implementations agreeing on the bytes),
* prove that tampering with the key, the expiry or an extra query parameter
  invalidates the signature,
* mint a URL with a *backdated* timestamp (boto3 cannot), which is how the
  expired-link test avoids waiting a full minute on every run,
* report the signed header list, so a test can assert that ``Content-Type`` is
  really pinned by the upload link.

The algorithm is AWS "Signature Version 4" for query-string authentication
(S3 flavour): payload ``UNSIGNED-PAYLOAD``, canonical URI taken from the request
path unchanged (S3 does not normalise it), canonical query string sorted over the
already-encoded ``key=value`` pairs.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Mapping, Sequence
from urllib.parse import quote, unquote, urlsplit, urlunsplit

ALGORITHM = "AWS4-HMAC-SHA256"
SERVICE = "s3"
TERMINATOR = "aws4_request"
UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD"
SIGNATURE_PARAM = "X-Amz-Signature"
DEFAULT_MAX_EXPIRES = 3600


def _sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret_key: str, scope_date: str, region: str, service: str = SERVICE) -> bytes:
    """Derive the SigV4 signing key for one day/region/service."""

    key = _hmac(("AWS4" + secret_key).encode("utf-8"), scope_date)
    key = _hmac(key, region)
    key = _hmac(key, service)
    return _hmac(key, TERMINATOR)


def canonical_query_string(encoded_pairs: Sequence[tuple[str, str]]) -> str:
    """Sort the already percent-encoded ``key=value`` pairs, as AWS requires."""

    return "&".join(f"{key}={value}" for key, value in sorted(encoded_pairs))


def canonical_request(
    method: str,
    path: str,
    query: str,
    headers: Mapping[str, str],
    signed_headers: Sequence[str],
) -> str:
    """Build the canonical request exactly as S3 expects it for a presigned URL."""

    lowered = {name.lower(): value.strip() for name, value in headers.items()}
    canonical_headers = "".join(f"{name}:{lowered[name]}\n" for name in signed_headers)
    return "\n".join(
        [
            method.upper(),
            path,
            query,
            canonical_headers,
            ";".join(signed_headers),
            UNSIGNED_PAYLOAD,
        ]
    )


def signature_for(
    *,
    method: str,
    path: str,
    encoded_pairs: Sequence[tuple[str, str]],
    host: str,
    headers: Mapping[str, str],
    signed_headers: Sequence[str],
    secret_key: str,
    scope_date: str,
    amz_date: str,
    region: str,
    service: str = SERVICE,
) -> str:
    query = canonical_query_string(encoded_pairs)
    request = canonical_request(method, path, query, {**headers, "host": host}, signed_headers)
    scope = f"{scope_date}/{region}/{service}/{TERMINATOR}"
    string_to_sign = "\n".join(
        [ALGORITHM, amz_date, scope, _sha256_hex(request)]
    )
    return hmac.new(
        signing_key(secret_key, scope_date, region, service),
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


@dataclass(frozen=True)
class Verification:
    """Result of re-deriving a presigned URL's signature."""

    valid: bool
    reason: str
    signature: str | None = None
    computed_signature: str | None = None
    expires_in: int | None = None
    amz_date: datetime | None = None
    signed_headers: tuple[str, ...] = ()
    credential_scope: tuple[str, str, str, str] | None = None
    expired: bool = False
    problems: tuple[str, ...] = field(default=())

    def __bool__(self) -> bool:  # pragma: no cover - convenience only
        return self.valid


def _parse_pairs(query: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in query.split("&"):
        if not chunk:
            continue
        key, _, value = chunk.partition("=")
        pairs.append((key, value))
    return pairs


def _decoded(pairs: Sequence[tuple[str, str]]) -> dict[str, str]:
    """Interpret the parameters, while the raw (still encoded) pairs are signed."""

    return {unquote(key): unquote(value) for key, value in pairs}


def verify_presigned_url(
    url: str,
    *,
    secret_key: str,
    region: str = "us-east-1",
    headers: Mapping[str, str] | None = None,
    now: datetime | None = None,
    max_expires: int = DEFAULT_MAX_EXPIRES,
    method: str = "GET",
) -> Verification:
    """Recompute the signature of ``url`` from ``secret_key`` and check the window."""

    problems: list[str] = []
    parts = urlsplit(url)
    pairs = _parse_pairs(parts.query)
    params = _decoded(pairs)

    if params.get("X-Amz-Algorithm") != ALGORITHM:
        problems.append("unsupported algorithm")
    credential = params.get("X-Amz-Credential", "")
    credential_parts = credential.split("/")
    if len(credential_parts) != 5:
        problems.append("malformed credential scope")
        credential_parts = ["", "", "", "", ""]
    access_key, scope_date, credential_region, service, terminator = credential_parts
    if terminator != TERMINATOR or service != SERVICE:
        problems.append("unexpected credential scope")

    amz_date_raw = params.get("X-Amz-Date", "")
    try:
        amz_date = datetime.strptime(amz_date_raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        problems.append("malformed X-Amz-Date")
        amz_date = None
    if amz_date is not None and scope_date and amz_date.strftime("%Y%m%d") != scope_date:
        problems.append("credential scope date does not match X-Amz-Date")

    expires_in: int | None = None
    try:
        expires_in = int(params.get("X-Amz-Expires", ""))
    except ValueError:
        problems.append("malformed X-Amz-Expires")
    if expires_in is not None and expires_in > max_expires:
        problems.append("expires above the server cap")
    if expires_in is not None and expires_in <= 0:
        problems.append("expires must be positive")

    signed_headers = tuple(part for part in params.get("X-Amz-SignedHeaders", "").split(";") if part)
    if not signed_headers:
        problems.append("no signed headers")
    if "host" not in signed_headers:
        problems.append("host is not signed")

    supplied = {name.lower(): value for name, value in (headers or {}).items()}
    signing_headers: dict[str, str] = {}
    for name in signed_headers:
        if name == "host":
            signing_headers["host"] = parts.netloc
            continue
        if name in supplied:
            signing_headers[name] = supplied[name]
        else:
            problems.append("missing signed header: " + name)

    provided = params.get(SIGNATURE_PARAM, "")
    if not provided:
        problems.append("no signature in the URL")

    computed: str | None = None
    if not problems and amz_date is not None and expires_in is not None:
        remaining = [(key, value) for key, value in pairs if key != SIGNATURE_PARAM]
        computed = signature_for(
            method=method,
            path=parts.path or "/",
            encoded_pairs=remaining,
            host=parts.netloc,
            headers=signing_headers,
            signed_headers=signed_headers,
            secret_key=secret_key,
            scope_date=scope_date,
            amz_date=amz_date_raw,
            region=credential_region or region,
        )
        if not hmac.compare_digest(computed, provided):
            problems.append("signature does not match")

    moment = now or datetime.now(timezone.utc)
    expired = False
    if amz_date is not None and expires_in is not None:
        expired = moment > amz_date + timedelta(seconds=expires_in)
        if moment < amz_date - timedelta(minutes=15):
            problems.append("X-Amz-Date is in the future")

    return Verification(
        valid=not problems,
        reason="ok" if not problems else "; ".join(problems),
        signature=provided or None,
        computed_signature=computed,
        expires_in=expires_in,
        amz_date=amz_date,
        signed_headers=signed_headers,
        credential_scope=(access_key, scope_date, credential_region, service),
        expired=expired,
        problems=tuple(problems),
    )


def presign_url(
    endpoint: str,
    bucket: str,
    key: str,
    *,
    access_key_id: str,
    secret_key: str,
    region: str = "us-east-1",
    expires: int = 300,
    amz_date: datetime | None = None,
    extra_query: Mapping[str, str] | None = None,
    signed_headers: Mapping[str, str] | None = None,
    method: str = "GET",
) -> str:
    """Mint a presigned URL ourselves, with an arbitrary (e.g. backdated) timestamp.

    ``amz_date`` in the past produces a URL whose signature is perfectly valid but
    whose window has already closed - exactly what the expiry test needs.
    """

    moment = amz_date or datetime.now(timezone.utc)
    stamp = _iso(moment)
    scope_date = stamp[:8]
    host = urlsplit(endpoint).netloc
    path = "/" + quote(bucket, safe="") + "/" + quote(key, safe="/~")

    signed: list[str] = ["host"]
    header_values: dict[str, str] = {}
    for name, value in (signed_headers or {}).items():
        lowered = name.lower()
        signed.append(lowered)
        header_values[lowered] = value
    signed_list = sorted(signed)
    signed_header_names = ";".join(signed_list)

    pairs: list[tuple[str, str]] = [
        (quote(name, safe="-_.~"), quote(value, safe="-_.~")) for name, value in (extra_query or {}).items()
    ]
    auth_pairs = [
        ("X-Amz-Algorithm", ALGORITHM),
        ("X-Amz-Credential", quote(f"{access_key_id}/{scope_date}/{region}/{SERVICE}/{TERMINATOR}", safe="-_.~")),
        ("X-Amz-Date", stamp),
        ("X-Amz-Expires", str(int(expires))),
        ("X-Amz-SignedHeaders", quote(signed_header_names, safe="-_.~")),
    ]
    for name, value in auth_pairs:
        pairs.append((name, value))

    signature = signature_for(
        method=method,
        path=path,
        encoded_pairs=pairs,
        host=host,
        headers={**header_values},
        signed_headers=signed_list,
        secret_key=secret_key,
        scope_date=scope_date,
        amz_date=stamp,
        region=region,
    )
    query = canonical_query_string(pairs) + f"&{SIGNATURE_PARAM}={signature}"
    return urlunsplit((urlsplit(endpoint).scheme, host, path, query, ""))
