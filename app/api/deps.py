"""FastAPI dependencies.

``get_current_user`` is the **integration point with S2-IAM** (identity, roles
and data scope). Until that unit lands, the stub below accepts three headers:
``X-Debug-User-Id``, ``X-Debug-Org-Id`` and ``X-Debug-Site-Id``. The stub is
deliberately the only place that knows how a caller is identified, so swapping
it for the real JWT/session dependency is a one-function change:

    # before (stub)
    user = _user_from_debug_headers(request)
    # after (S2-IAM)
    user = await iam_client.introspect(request.headers["authorization"])
    return CurrentUser(
        user_id=claims.sub,
        org_id=claims.org_id,
        site_id=claims.site_id,
        roles=tuple(claims.roles),
    )

The stub never trusts a client supplied ``org_id`` on the storage endpoints
themselves: the org id only comes from this dependency, so a request cannot
widen its own scope.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import HTTPException, Request

HEADER_USER_ID = "X-Debug-User-Id"
HEADER_ORG_ID = "X-Debug-Org-Id"
HEADER_SITE_ID = "X-Debug-Site-Id"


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


def _canonical_uuid(value: str | None, header: str) -> str:
    if not value or not value.strip():
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthenticated", "message": "missing " + header},
        )
    try:
        parsed = uuid.UUID(value.strip())
    except (ValueError, AttributeError) as exc:
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthenticated", "message": header + " is not a UUID"},
        ) from exc
    return str(parsed)


async def get_current_user(request: Request) -> CurrentUser:
    """Resolve the caller.

    INTEGRATION POINT (S2-IAM): replace the header stub with the real token
    introspection; everything downstream only needs ``org_id``/``site_id``.
    """

    injected = getattr(request.state, "user", None)
    if isinstance(injected, CurrentUser):
        return injected

    role_header = request.headers.get("X-Debug-Roles", "")
    roles = tuple(sorted({part.strip() for part in role_header.split(",") if part.strip()}))
    return CurrentUser(
        user_id=_canonical_uuid(request.headers.get(HEADER_USER_ID), HEADER_USER_ID),
        org_id=_canonical_uuid(request.headers.get(HEADER_ORG_ID), HEADER_ORG_ID),
        site_id=_canonical_uuid(request.headers.get(HEADER_SITE_ID), HEADER_SITE_ID),
        roles=roles,
    )
