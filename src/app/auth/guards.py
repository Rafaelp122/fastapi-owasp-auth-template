from __future__ import annotations

import logging
from typing import Annotated

from fastapi import Depends, Request

from app.auth import sessions
from app.auth.models import Role, User
from app.config import SettingsDep
from app.db import SessionDep
from app.errors import ForbiddenError

logger = logging.getLogger(__name__)
_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


async def get_current_user(
    request: Request,
    db: SessionDep,
    valkey: sessions.ValkeyDep,
    settings: SettingsDep,
) -> User:
    """Resolve and validate the authenticated User from the session cookie."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    return await sessions.authenticate_session(
        db,
        valkey,
        raw_token=raw_token,
        ttl_seconds=settings.session_ttl_seconds,
        renew_threshold_seconds=settings.session_renew_seconds,
    )


CurrentUserDep = Annotated[User, Depends(get_current_user)]


async def require_admin(current_user: CurrentUserDep) -> User:
    """Guard enforcing ADMIN role (OWASP API5 BFLA protection)."""
    if current_user.role != Role.ADMIN:
        logger.warning(
            "Admin access denied",
            extra={
                "event": "authz.admin_forbidden",
                "user_id": str(current_user.id),
                "role": str(current_user.role),
            },
        )
        raise ForbiddenError(
            f"User {current_user.id} with role '{current_user.role}' "
            f"lacks required role '{Role.ADMIN}'."
        )
    return current_user


async def require_csrf(
    request: Request,
    current_user: CurrentUserDep,
    settings: SettingsDep,
) -> None:
    """Verify double-submit CSRF cookie and header on authenticated state-changing routes."""
    cookie_token = request.cookies.get(settings.csrf_cookie_name)
    header_token = request.headers.get(settings.csrf_header_name)
    if not sessions.verify_csrf_token(settings.secret_key, cookie_token, header_token):
        logger.warning(
            "CSRF verification failed",
            extra={
                "event": "authz.csrf_forbidden",
                "user_id": str(current_user.id),
            },
        )
        raise ForbiddenError(
            "Double-submit CSRF verification failed (missing or mismatched token).",
            public_detail="CSRF token missing or invalid.",
        )


async def require_csrf_on_unsafe_methods(
    request: Request,
    current_user: CurrentUserDep,
    settings: SettingsDep,
) -> None:
    """Enforce authenticated session on all requests and CSRF on state-changing HTTP methods."""
    if request.method.upper() in _SAFE_HTTP_METHODS:
        return
    await require_csrf(request, current_user, settings)
