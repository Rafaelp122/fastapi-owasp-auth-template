from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from typing import TYPE_CHECKING, Annotated, cast
from urllib.parse import urlparse

from fastapi import Depends, Request
from pydantic import ValidationError
from redis.asyncio import Redis

from app.auth.domain import (
    SessionPayload,
    evaluate_rate_limit,
    hash_session_token,
)
from app.auth.models import User
from app.errors import AuthError, RateLimitError

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

SESSION_KEY_PREFIX = "auth:sess:"

_INCR_WITH_EXPIRE_LUA = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
"""


def create_valkey_client(url: str) -> Redis:
    """Create an async Redis/Valkey client from a redis:// or valkeys:// URL."""
    parsed = urlparse(url)
    db_str = parsed.path.lstrip("/")
    return Redis(
        host=parsed.hostname or "localhost",
        port=parsed.port or 6379,
        db=int(db_str) if db_str else 0,
        username=parsed.username,
        password=parsed.password,
        ssl=parsed.scheme in {"rediss", "valkeys"},
        decode_responses=False,
    )


def get_valkey(request: Request) -> Redis:
    """Resolve the shared Valkey client from FastAPI app state."""
    return cast(Redis, request.app.state.valkey)


ValkeyDep = Annotated[Redis, Depends(get_valkey)]


def _session_key(token_hash: str) -> str:
    return f"{SESSION_KEY_PREFIX}{token_hash}"


async def record_counter_window(
    valkey: Redis,
    key: str,
    *,
    window_seconds: int,
) -> tuple[int, int]:
    """Atomically increment a fixed-window counter in Valkey and return (count, ttl)."""
    result = await valkey.eval(_INCR_WITH_EXPIRE_LUA, 1, key, str(window_seconds))  # type: ignore[misc]
    count_raw, ttl_raw = result  # type: ignore[misc]
    return int(count_raw), int(ttl_raw)


async def check_rate_limit(
    valkey: Redis,
    key: str,
    *,
    limit: int,
    window_seconds: int,
) -> None:
    """Enforce atomic fixed-window rate limiting in Valkey."""
    count, ttl_seconds = await record_counter_window(
        valkey,
        key,
        window_seconds=window_seconds,
    )
    decision = evaluate_rate_limit(
        count=count,
        ttl_seconds=ttl_seconds,
        limit=limit,
        window_seconds=window_seconds,
    )
    if not decision.allowed:
        logger.warning(
            "Rate limit exceeded",
            extra={
                "event": "auth.rate_limited",
                "rate_limit_key": key,
                "count": count,
                "limit": limit,
                "retry_after": decision.retry_after,
            },
        )
        msg = (
            f"Rate limit exceeded for key '{key}': count={count}, "
            f"limit={limit}, retry_after={decision.retry_after}s."
        )
        raise RateLimitError(msg, retry_after=decision.retry_after)


async def create_session(
    valkey: Redis,
    *,
    user: User,
    ttl_seconds: int,
) -> str:
    """Issue an opaque session token and persist only its SHA-256 digest in Valkey."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_session_token(raw_token)
    payload = SessionPayload(
        user_id=user.id,
        role=user.role,
        session_version=user.session_version,
        issued_at=int(time.time()),
    )
    await valkey.set(
        _session_key(token_hash),
        payload.model_dump_json().encode("utf-8"),
        ex=ttl_seconds,
    )
    return raw_token


async def authenticate_session(
    db: AsyncSession,
    valkey: Redis,
    *,
    raw_token: str | None,
    ttl_seconds: int,
    renew_threshold_seconds: int,
) -> User:
    """Resolve and validate an active user from an opaque session cookie."""
    if not raw_token:
        raise AuthError("Missing session cookie.", public_detail="Authentication required.")

    token_hash = hash_session_token(raw_token)
    sess_key = _session_key(token_hash)
    raw_payload = await valkey.get(sess_key)
    if raw_payload is None:
        raise AuthError(
            f"Session hash '{token_hash[:12]}...' not found or expired.",
            public_detail="Authentication required.",
        )

    try:
        payload = SessionPayload.model_validate_json(raw_payload)
    except ValidationError as exc:
        await valkey.delete(sess_key)
        logger.warning(
            "Corrupt session payload evicted",
            extra={"event": "auth.session.corrupt"},
        )
        raise AuthError(
            f"Corrupt session payload for hash '{token_hash[:12]}...'.",
            public_detail="Authentication required.",
        ) from exc

    if renew_threshold_seconds > 0:
        remaining_ttl = int(await valkey.ttl(sess_key))
        if 0 < remaining_ttl < renew_threshold_seconds:
            await valkey.expire(sess_key, ttl_seconds)

    user = await db.get(User, payload.user_id)
    if user is None or not user.is_active or user.session_version != payload.session_version:
        await valkey.delete(sess_key)
        actual_version = user.session_version if user is not None else None
        logger.warning(
            "Session invalidated due to missing user, inactive account, or version mismatch",
            extra={
                "event": "auth.session.invalidated",
                "user_id": str(payload.user_id),
            },
        )
        msg = (
            f"Session invalidated for user {payload.user_id}: "
            f"payload_version={payload.session_version}, expected={actual_version}."
        )
        raise AuthError(msg, public_detail="Authentication required.")

    return user


async def logout_session(valkey: Redis, *, raw_token: str | None) -> None:
    """Revoke the current session from Valkey."""
    if raw_token:
        await valkey.delete(_session_key(hash_session_token(raw_token)))
        logger.info("Session logged out", extra={"event": "auth.logout"})


async def logout_all_sessions(
    db: AsyncSession,
    valkey: Redis,
    *,
    user: User,
    raw_token: str | None,
) -> None:
    """Invalidate all sessions for a user by bumping session_version."""
    user.session_version += 1
    await db.commit()
    logger.info(
        "All user sessions invalidated",
        extra={
            "event": "auth.logout_all",
            "user_id": str(user.id),
            "session_version": user.session_version,
        },
    )
    await logout_session(valkey, raw_token=raw_token)


def _sign_csrf_nonce(secret_key: str, nonce: str) -> str:
    return hmac.new(
        secret_key.encode("utf-8"),
        nonce.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def generate_csrf_token(secret_key: str) -> str:
    """Generate an HMAC-signed double-submit CSRF token."""
    nonce = secrets.token_urlsafe(32)
    return f"{nonce}.{_sign_csrf_nonce(secret_key, nonce)}"


def verify_csrf_token(
    secret_key: str,
    cookie_token: str | None,
    header_token: str | None,
) -> bool:
    """Validate double-submit CSRF cookie and header using constant-time comparison."""
    if not cookie_token or not header_token:
        return False
    if not secrets.compare_digest(cookie_token, header_token):
        return False
    nonce, sep, signature = cookie_token.partition(".")
    if not sep or not nonce or not signature:
        return False
    expected = _sign_csrf_nonce(secret_key, nonce)
    return secrets.compare_digest(signature, expected)
