from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from typing import TYPE_CHECKING

import anyio
from pwdlib import PasswordHash
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.auth import sessions
from app.auth.domain import (
    MAX_PASSWORD_BYTES,
    evaluate_lockout,
    hash_identifier,
    normalize_email,
    validate_password_policy,
)
from app.auth.models import Role, User
from app.errors import AuthError, RateLimitError

if TYPE_CHECKING:
    from redis.asyncio import Redis
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.config import Settings

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _get_hasher_and_dummy() -> tuple[PasswordHash, str]:
    hasher = PasswordHash.recommended()
    return hasher, hasher.hash(secrets.token_urlsafe(24))


async def _hash_password(raw: str) -> str:
    hasher, _ = _get_hasher_and_dummy()
    return await anyio.to_thread.run_sync(hasher.hash, raw)


async def _verify_and_update_password(raw: str, stored_hash: str) -> tuple[bool, str | None]:
    hasher, _ = _get_hasher_and_dummy()
    return await anyio.to_thread.run_sync(hasher.verify_and_update, raw, stored_hash)


async def _verify_dummy_password(raw: str) -> None:
    hasher, dummy_digest = _get_hasher_and_dummy()
    await anyio.to_thread.run_sync(hasher.verify, raw, dummy_digest)


async def register_user(
    db: AsyncSession,
    valkey: Redis,
    *,
    email: str,
    password: str,
    client_ip: str,
    settings: Settings,
) -> None:
    """Register a user with IP rate limiting, Argon2id hashing, and strict anti-enumeration."""
    await sessions.check_rate_limit(
        valkey,
        f"auth:rl:register:{client_ip}",
        limit=settings.rate_limit_ip_max,
        window_seconds=settings.rate_limit_window_seconds,
    )
    normalized_email = normalize_email(email)
    email_hash = hash_identifier(normalized_email)
    validate_password_policy(password)
    # Hash before DB insert so duplicate-email attempts match new-account CPU timing.
    pw_hash = await _hash_password(password)

    user = User(
        email=normalized_email,
        password_hash=pw_hash,
        role=Role.USER,
    )
    db.add(user)
    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        logger.info(
            "User registration accepted (duplicate suppressed)",
            extra={"event": "auth.register.accepted", "email_hash": email_hash, "duplicate": True},
        )
        return
    logger.info(
        "User registration accepted",
        extra={"event": "auth.register.accepted", "email_hash": email_hash, "duplicate": False},
    )


async def login_user(
    db: AsyncSession,
    valkey: Redis,
    *,
    email: str,
    password: str,
    client_ip: str,
    existing_session_token: str | None,
    settings: Settings,
) -> tuple[User, str]:
    """Authenticate credentials with rate limiting, lockout, timing safety, and session rotation."""
    await sessions.check_rate_limit(
        valkey,
        f"auth:rl:login:ip:{client_ip}",
        limit=settings.rate_limit_ip_max,
        window_seconds=settings.rate_limit_window_seconds,
    )

    normalized_email = normalize_email(email)
    email_hash = hash_identifier(normalized_email)

    await sessions.check_rate_limit(
        valkey,
        f"auth:rl:login:{client_ip}:{email_hash}",
        limit=settings.rate_limit_login_max,
        window_seconds=settings.rate_limit_window_seconds,
    )

    lock_key = f"auth:lock:{email_hash}"
    lock_ttl = int(await valkey.ttl(lock_key))
    if lock_ttl > 0:
        logger.warning(
            "Login blocked by active account lockout",
            extra={
                "event": "auth.login.locked",
                "email_hash": email_hash,
                "retry_after": lock_ttl,
            },
        )
        msg = f"Account '{email_hash}' is temporarily locked for {lock_ttl}s."
        raise RateLimitError(
            msg,
            retry_after=lock_ttl,
            public_detail="Too many failed login attempts. Try again later.",
        )

    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        # Reject oversized passwords before Argon2id to prevent CPU DoS.
        logger.warning(
            "Login rejected due to oversized password",
            extra={"event": "auth.login.failed", "email_hash": email_hash},
        )
        msg = f"Login password exceeded {MAX_PASSWORD_BYTES} bytes for account '{email_hash}'."
        raise AuthError(msg)

    result = await db.execute(select(User).where(User.email == normalized_email))
    user = result.scalar_one_or_none()

    verified = False
    rehashed = False
    if user is None:
        await _verify_dummy_password(password)
    else:
        verified, updated_hash = await _verify_and_update_password(password, user.password_hash)
        if verified and updated_hash is not None:
            user.password_hash = updated_hash
            rehashed = True

    if user is None or not verified or not user.is_active:
        fail_key = f"auth:fail:{email_hash}"
        failures, fail_ttl = await sessions.record_counter_window(
            valkey,
            fail_key,
            window_seconds=settings.lockout_duration_seconds,
        )
        lockout = evaluate_lockout(
            failures=failures,
            ttl_seconds=fail_ttl,
            threshold=settings.lockout_threshold,
            duration_seconds=settings.lockout_duration_seconds,
        )
        if lockout.should_lock:
            await valkey.set(lock_key, b"1", ex=settings.lockout_duration_seconds)
            logger.warning(
                "Account temporarily locked after failed login attempts",
                extra={
                    "event": "auth.login.locked",
                    "email_hash": email_hash,
                    "failures": failures,
                    "retry_after": lockout.retry_after,
                },
            )
            msg = (
                f"Account '{email_hash}' locked after {failures} failed attempts "
                f"(threshold={settings.lockout_threshold})."
            )
            raise RateLimitError(
                msg,
                retry_after=lockout.retry_after,
                public_detail="Too many failed login attempts. Try again later.",
            )
        logger.warning(
            "Login failed",
            extra={
                "event": "auth.login.failed",
                "email_hash": email_hash,
                "failures": failures,
            },
        )
        msg = f"Invalid credentials for account '{email_hash}'."
        raise AuthError(msg)

    if rehashed:
        await db.commit()

    await valkey.delete(f"auth:fail:{email_hash}", lock_key)
    await sessions.logout_session(valkey, raw_token=existing_session_token)

    raw_token = await sessions.create_session(
        valkey,
        user=user,
        ttl_seconds=settings.session_ttl_seconds,
    )
    logger.info(
        "User login succeeded",
        extra={
            "event": "auth.login.succeeded",
            "user_id": str(user.id),
            "email_hash": email_hash,
        },
    )
    return user, raw_token


async def change_password(
    db: AsyncSession,
    valkey: Redis,
    *,
    user: User,
    current_password: str,
    new_password: str,
    current_token: str | None,
    client_ip: str,
    settings: Settings,
) -> str:
    """Rate-limit password checks, verify current password, and rotate all user sessions."""
    await sessions.check_rate_limit(
        valkey,
        f"auth:rl:pwd:{user.id}:{client_ip}",
        limit=settings.rate_limit_login_max,
        window_seconds=settings.rate_limit_window_seconds,
    )

    if len(current_password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        logger.warning(
            "Password change failed due to oversized current password",
            extra={"event": "auth.password_change.failed", "user_id": str(user.id)},
        )
        raise AuthError(
            f"Current password exceeded {MAX_PASSWORD_BYTES} bytes for user {user.id}.",
            public_detail="Current password is incorrect.",
        )

    verified, _ = await _verify_and_update_password(current_password, user.password_hash)
    if not verified:
        logger.warning(
            "Password change failed current password verification",
            extra={"event": "auth.password_change.failed", "user_id": str(user.id)},
        )
        raise AuthError(
            f"Incorrect current password for user {user.id}.",
            public_detail="Current password is incorrect.",
        )

    validate_password_policy(new_password)
    user.password_hash = await _hash_password(new_password)
    user.session_version += 1
    await db.commit()

    await sessions.logout_session(valkey, raw_token=current_token)
    new_token = await sessions.create_session(
        valkey,
        user=user,
        ttl_seconds=settings.session_ttl_seconds,
    )
    logger.info(
        "User password changed and sessions rotated",
        extra={
            "event": "auth.password_changed",
            "user_id": str(user.id),
            "session_version": user.session_version,
        },
    )
    return new_token


async def list_users(
    db: AsyncSession,
    *,
    limit: int = 20,
    offset: int = 0,
) -> list[User]:
    """List users with bounded pagination ordered by creation timestamp (admin only)."""
    stmt = select(User).order_by(User.created_at.asc()).limit(limit).offset(offset)
    result = await db.execute(stmt)
    return list(result.scalars().all())
