"""Environment-only configuration for the object storage client.

No credential, endpoint or bucket name is ever hard coded: everything is read
from ``os.environ`` at call time (never at import time), so a missing variable
fails loudly with :class:`StorageConfigError` instead of silently signing
requests with an empty key.

Recognised variables
--------------------
``OSS_ENDPOINT``                 S3-compatible endpoint, e.g. ``https://oss.example.internal``
``OSS_REGION``                   signature region, default ``us-east-1``
``OSS_BUCKET``                   default bucket used by the HTTP layer
``OSS_ACCESS_KEY_ID``            long lived access key
``OSS_ACCESS_KEY_SECRET``        long lived secret
``OSS_STS_ACCESS_KEY_ID``        temporary (STS) access key, takes precedence
``OSS_STS_ACCESS_KEY_SECRET``    temporary secret
``OSS_STS_SESSION_TOKEN``        session token for the temporary credentials
``OSS_PRESIGN_MAX_EXPIRES``      server-side ceiling for ``expires`` (60-3600, default 3600)
``OSS_FORCE_PATH_STYLE``         ``true`` (default) / ``false``
``OSS_CONNECT_TIMEOUT``          seconds, default 3
``OSS_READ_TIMEOUT``             seconds, default 5

The temporary credential triple wins over the long lived pair; a partial STS
triple is an error rather than a silent fallback, because a half configured
rotation is exactly the failure mode that produces 403s in production.

``OSS_PRESIGN_MAX_EXPIRES`` is a *ceiling that can only be lowered*: the toolkit
hard caps at 3600 seconds in code, and an operator can tighten that per
environment (for example 120 seconds on a public gateway). It can never raise the
ceiling above 3600, so the deployment config cannot widen the signed window.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

from app.core.storage.errors import StorageConfigError

DEFAULT_REGION = "us-east-1"
DEFAULT_CONNECT_TIMEOUT = 3.0
DEFAULT_READ_TIMEOUT = 5.0
DEFAULT_PRESIGN_MAX_EXPIRES = 3600
HARD_PRESIGN_MAX_EXPIRES = 3600
MIN_PRESIGN_EXPIRES = 60

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}

SECRET_ENV_NAMES = (
    "OSS_ACCESS_KEY_SECRET",
    "OSS_STS_ACCESS_KEY_SECRET",
    "OSS_STS_SESSION_TOKEN",
)


def _clean(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    return value.strip() if isinstance(value, str) else ""


def _parse_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = _clean(env, name).lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise StorageConfigError(f"{name} must be a boolean flag")


def _parse_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = _clean(env, name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:  # pragma: no cover - defensive
        raise StorageConfigError(f"{name} must be a number") from exc
    if value <= 0:
        raise StorageConfigError(f"{name} must be positive")
    return value


def _parse_presign_max_expires(env: Mapping[str, str]) -> int:
    raw = _clean(env, "OSS_PRESIGN_MAX_EXPIRES")
    if not raw:
        return DEFAULT_PRESIGN_MAX_EXPIRES
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise StorageConfigError("OSS_PRESIGN_MAX_EXPIRES must be an integer number of seconds") from exc
    if value < MIN_PRESIGN_EXPIRES or value > HARD_PRESIGN_MAX_EXPIRES:
        raise StorageConfigError(
            "OSS_PRESIGN_MAX_EXPIRES must be between "
            + str(MIN_PRESIGN_EXPIRES)
            + " and "
            + str(HARD_PRESIGN_MAX_EXPIRES)
            + " seconds"
        )
    return value


@dataclass(frozen=True)
class StorageCredentials:
    """A resolved credential triple; fields are excluded from ``repr`` on purpose."""

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)
    source: str = "static"

    def masked(self) -> dict[str, str]:
        """Log/telemetry friendly view: never contains a secret."""

        return {
            "source": self.source,
            "access_key_id": mask_value(self.access_key_id),
            "has_session_token": "yes" if self.session_token else "no",
        }


@dataclass(frozen=True)
class StorageSettings:
    endpoint: str
    bucket: str
    credentials: StorageCredentials
    region: str = DEFAULT_REGION
    force_path_style: bool = True
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    presign_max_expires: int = DEFAULT_PRESIGN_MAX_EXPIRES

    def as_log_fields(self) -> dict[str, object]:
        """Fields that are safe to log (endpoint/bucket/region, never the secret)."""

        return {
            "endpoint": self.endpoint,
            "bucket": self.bucket,
            "region": self.region,
            "force_path_style": self.force_path_style,
            "presign_max_expires": self.presign_max_expires,
            "credentials": self.credentials.masked(),
        }

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "StorageSettings":
        source = os.environ if env is None else env

        endpoint = _clean(source, "OSS_ENDPOINT")
        if not endpoint:
            raise StorageConfigError("OSS_ENDPOINT is not set")
        if not endpoint.startswith(("http://", "https://")):
            raise StorageConfigError("OSS_ENDPOINT must be an http(s) URL")

        credentials = _resolve_credentials(source)
        bucket = _clean(source, "OSS_BUCKET")
        region = _clean(source, "OSS_REGION") or DEFAULT_REGION

        return cls(
            endpoint=endpoint.rstrip("/"),
            bucket=bucket,
            credentials=credentials,
            region=region,
            force_path_style=_parse_bool(source, "OSS_FORCE_PATH_STYLE", True),
            connect_timeout=_parse_float(source, "OSS_CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT),
            read_timeout=_parse_float(source, "OSS_READ_TIMEOUT", DEFAULT_READ_TIMEOUT),
            presign_max_expires=_parse_presign_max_expires(source),
        )


def _resolve_credentials(env: Mapping[str, str]) -> StorageCredentials:
    sts_parts = {
        "id": _clean(env, "OSS_STS_ACCESS_KEY_ID"),
        "secret": _clean(env, "OSS_STS_ACCESS_KEY_SECRET"),
        "token": _clean(env, "OSS_STS_SESSION_TOKEN"),
    }
    sts_present = [name for name, value in sts_parts.items() if value]
    if sts_present and len(sts_present) != 3:
        missing = sorted({"id", "secret", "token"} - set(sts_present))
        raise StorageConfigError(
            "temporary credentials are partially configured, missing: "
            + ", ".join("OSS_STS_" + {"id": "ACCESS_KEY_ID", "secret": "ACCESS_KEY_SECRET", "token": "SESSION_TOKEN"}[m] for m in missing)
        )
    if sts_present:
        return StorageCredentials(
            access_key_id=sts_parts["id"],
            secret_access_key=sts_parts["secret"],
            session_token=sts_parts["token"],
            source="sts",
        )

    key_id = _clean(env, "OSS_ACCESS_KEY_ID")
    secret = _clean(env, "OSS_ACCESS_KEY_SECRET")
    if not key_id or not secret:
        raise StorageConfigError("neither temporary (OSS_STS_*) nor static (OSS_ACCESS_KEY_*) credentials are complete")
    return StorageCredentials(access_key_id=key_id, secret_access_key=secret, source="static")


def mask_value(value: str, keep: int = 4) -> str:
    """Mask a credential for logs: keep the last ``keep`` characters only."""

    if not value:
        return "<empty>"
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]
