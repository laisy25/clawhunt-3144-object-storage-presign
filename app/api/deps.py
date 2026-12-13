"""FastAPI dependencies.

``get_current_user`` is the **integration point with S2-IAM** (identity, roles and
data scope). Two modes are supported, selected by ``APP_AUTH_MODE``:

``stub``  (default, and the only mode this unit can ship on its own)
    Reads ``X-Debug-User-Id`` / ``X-Debug-Org-Id`` / ``X-Debug-Site-Id``. Missing,
    malformed or non canonical UUIDs are rejected, so the dependency fails closed:
    there is no "anonymous" fallback and no default org.

``iam``
    Answers 503 ``iam_not_wired`` until the adapter below is filled in. The seam
    is one function, and the storage endpoints never read an org id from the
    request body/query, so swapping the stub cannot widen anyone's scope::

        # S2-IAM adapter (to be implemented when S2-IAM lands)
        claims = await introspect(request.headers["authorization"])  # JWT -> claims
        return CurrentUser(user_id=claims.sub, org_id=claims.org_id,
                           site_id=claims.site_id, roles=tuple(claims.roles))

The stub is explicitly a development affordance: ``APP_AUTH_MODE=iam`` switches it
off entirely, so a production profile cannot accidentally trust the debug headers.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass

from fastapi import HTTPException, Request

HEADER_USER_ID = "X-Debug-User-Id"
HEADER_ORG_ID = "X-Debug-Org-Id"
HEADER_SITE_ID = "X-Debug-Site-Id"
HEADER_ROLES = "X-Debug-Roles"

AUTH_MODE_ENV = "APP_AUTH_MODE"
AUTH_MODE_STUB = "stub"
AUTH_MODE_IAM = "iam"
MAX_ROLES = 16


@dataclass(frozen=True)
class CurrentUser:
    """The authenticated caller plus the data scope S2-IAM will hand over."""

    user_id: str
    org_id: str
    site_id: str
    roles: tuple[str, ...] = ()

    def as_log_fields(self) -> dict[str, object]:
        return {
            "user_id": self.user_id,
            "org_id": self.org_id,
            "site_id": self.site_id,
            "roles": list(self.roles),
        }


def auth_mode(env: dict[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    raw = (source.get(AUTH_MODE_ENV) or "").strip().lower()
    if not raw:
        return AUTH_MODE_STUB
    if raw not in {AUTH_MODE_STUB, AUTH_MODE_IAM}:
        # Fail closed on a typo: an unknown mode is not "stub by another name".
        raise HTTPException(
            status_code=503,
            detail={"code": "auth_misconfigured", "message": AUTH_MODE_ENV + " must be 'stub' or 'iam'"},
        )
    return raw


def _canonical_uuid(value: str | None, header: str) -> str:
    if value is None or not value.strip():
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthenticated", "message": "missing " + header},
        )
    try:
        parsed = uuid.UUID(value.strip())
    except (ValueError, AttributeError, TypeError) as exc:
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthenticated", "message": header + " is not a UUID"},
        ) from exc
    return str(parsed)


def _parse_roles(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    parts = {part.strip()[:32] for part in raw.split(",") if part.strip()}
    return tuple(sorted(parts))[:MAX_ROLES]


async def get_current_user(request: Request) -> CurrentUser:
    """Resolve the caller, or fail closed.

    INTEGRATION POINT (S2-IAM): replace the stub branch with the real token
    introspection; nothing downstream needs anything but ``org_id`` / ``site_id``.
    """

    injected = getattr(request.state, "user", None)
    if isinstance(injected, CurrentUser):
        return injected

    mode = auth_mode()
    if mode == AUTH_MODE_IAM:
        raise HTTPException(
            status_code=503,
            detail={
                "code": "iam_not_wired",
                "message": "APP_AUTH_MODE=iam requires the S2-IAM adapter (see app/api/deps.py)",
            },
        )

    return CurrentUser(
        user_id=_canonical_uuid(request.headers.get(HEADER_USER_ID), HEADER_USER_ID),
        org_id=_canonical_uuid(request.headers.get(HEADER_ORG_ID), HEADER_ORG_ID),
        site_id=_canonical_uuid(request.headers.get(HEADER_SITE_ID), HEADER_SITE_ID),
        roles=_parse_roles(request.headers.get(HEADER_ROLES)),
    )


__all__ = [
    "AUTH_MODE_ENV",
    "AUTH_MODE_IAM",
    "AUTH_MODE_STUB",
    "CurrentUser",
    "auth_mode",
    "get_current_user",
]
