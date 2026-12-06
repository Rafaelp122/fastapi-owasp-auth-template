from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.auth.models import Role
from app.errors import ValidationDomainError

MIN_PASSWORD_CHARS = 12
MAX_PASSWORD_BYTES = 128
MAX_EMAIL_CHARS = 320

_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$")


class SessionPayload(BaseModel):
    """Serialized session state stored in Valkey under SHA-256 token key."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    role: Role
    session_version: int
    issued_at: int


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    """Pure rate-limit evaluation outcome."""

    allowed: bool
    retry_after: int


@dataclass(frozen=True, slots=True)
class LockoutDecision:
    """Pure account-lockout evaluation outcome."""

    locked: bool
    failures: int
    should_lock: bool
    retry_after: int


def normalize_email(raw: str) -> str:
    """Trim, lowercase, and validate an email address."""
    normalized = raw.strip().lower()
    if not normalized or len(normalized) > MAX_EMAIL_CHARS:
        msg = (
            f"Email length is {len(normalized)} chars for input {raw!r}; "
            f"expected 1..{MAX_EMAIL_CHARS} characters."
        )
        raise ValidationDomainError(msg, public_detail="Invalid email format.")
    if not _EMAIL_RE.fullmatch(normalized):
        msg = f"Email {normalized!r} does not match expected 'local@domain.tld' format."
        raise ValidationDomainError(msg, public_detail="Invalid email format.")
    return normalized


def validate_password_policy(raw: str) -> None:
    """Enforce OWASP password length bounds (12 chars min, 128 UTF-8 bytes max)."""
    if len(raw) < MIN_PASSWORD_CHARS:
        msg = (
            f"Password has {len(raw)} characters; "
            f"expected at least {MIN_PASSWORD_CHARS} characters."
        )
        raise ValidationDomainError(
            msg,
            public_detail=f"Password must be at least {MIN_PASSWORD_CHARS} characters long.",
        )
    byte_length = len(raw.encode("utf-8"))
    if byte_length > MAX_PASSWORD_BYTES:
        msg = (
            f"Password has {byte_length} UTF-8 bytes; expected at most {MAX_PASSWORD_BYTES} bytes."
        )
        raise ValidationDomainError(
            msg,
            public_detail=f"Password must not exceed {MAX_PASSWORD_BYTES} bytes.",
        )


def hash_session_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_identifier(value: str) -> str:
    """Compute SHA-256 hex digest for non-secret Valkey key identifiers."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def evaluate_rate_limit(
    count: int,
    ttl_seconds: int,
    limit: int,
    window_seconds: int,
) -> RateLimitDecision:
    """Decide whether a request falls within the rate-limit window."""
    if count <= limit:
        return RateLimitDecision(allowed=True, retry_after=0)
    retry_after = ttl_seconds if ttl_seconds > 0 else window_seconds
    return RateLimitDecision(allowed=False, retry_after=retry_after)


def evaluate_lockout(
    failures: int,
    ttl_seconds: int,
    threshold: int,
    duration_seconds: int,
) -> LockoutDecision:
    """Decide whether consecutive failed logins trigger temporary lockout."""
    should_lock = failures >= threshold
    retry_after = (ttl_seconds if ttl_seconds > 0 else duration_seconds) if should_lock else 0
    return LockoutDecision(
        locked=should_lock,
        failures=failures,
        should_lock=should_lock,
        retry_after=retry_after,
    )
