from __future__ import annotations

import pytest

from app.auth.domain import (
    evaluate_lockout,
    evaluate_rate_limit,
    hash_session_token,
    normalize_email,
    validate_password_policy,
)
from app.auth.sessions import generate_csrf_token, verify_csrf_token
from app.config import Settings
from app.errors import ValidationDomainError


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Alice@Example.COM", "alice@example.com"),
        ("  bob.smith+tag@sub.domain.org  ", "bob.smith+tag@sub.domain.org"),
    ],
)
def test_normalize_email_valid(raw: str, expected: str) -> None:
    assert normalize_email(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "not-an-email",
        "missing@tld",
        "a b@example.com",
        f"{'a' * 310}@example.com",
    ],
)
def test_normalize_email_invalid(raw: str) -> None:
    with pytest.raises(ValidationDomainError) as exc_info:
        normalize_email(raw)
    assert "expected" in exc_info.value.internal_message


@pytest.mark.parametrize(
    "password",
    [
        "short-11-ch",
        "12345678901",
        "a" * 129,
        "\U0001f600" * 33,  # 33 chars < 128 chars, but 132 UTF-8 bytes > 128 bytes
    ],
)
def test_validate_password_policy_rejects_out_of_bounds(password: str) -> None:
    with pytest.raises(ValidationDomainError) as exc_info:
        validate_password_policy(password)
    assert password not in exc_info.value.internal_message
    assert "expected" in exc_info.value.internal_message


@pytest.mark.parametrize(
    "password",
    [
        "123456789012",
        "correct-horse-battery-staple",
        "a" * 128,
    ],
)
def test_validate_password_policy_accepts_valid(password: str) -> None:
    validate_password_policy(password)


def test_hash_session_token_is_sha256_and_opaque() -> None:
    raw = "opaque-random-session-token-value"
    digest = hash_session_token(raw)
    assert digest != raw
    assert len(digest) == 64
    assert digest == hash_session_token(raw)


@pytest.mark.parametrize(
    ("count", "ttl", "limit", "window", "expected_allowed", "expected_retry"),
    [
        (1, 60, 5, 60, True, 0),
        (5, 42, 5, 60, True, 0),
        (6, 42, 5, 60, False, 42),
        (6, -1, 5, 60, False, 60),
    ],
)
def test_evaluate_rate_limit(
    count: int,
    ttl: int,
    limit: int,
    window: int,
    expected_allowed: bool,
    expected_retry: int,
) -> None:
    decision = evaluate_rate_limit(count, ttl, limit, window)
    assert decision.allowed is expected_allowed
    assert decision.retry_after == expected_retry


def test_evaluate_lockout_threshold() -> None:
    below = evaluate_lockout(failures=4, ttl_seconds=900, threshold=5, duration_seconds=900)
    assert below.locked is False
    assert below.should_lock is False

    at_threshold = evaluate_lockout(failures=5, ttl_seconds=850, threshold=5, duration_seconds=900)
    assert at_threshold.locked is True
    assert at_threshold.should_lock is True
    assert at_threshold.retry_after == 850


def test_settings_fail_fast_in_non_development() -> None:
    with pytest.raises(ValueError, match="SECRET_KEY"):
        Settings(environment="production", secret_key="too-short", cookie_secure=True)

    with pytest.raises(ValueError, match="COOKIE_SECURE"):
        Settings(environment="production", secret_key="x" * 32, cookie_secure=False)

    valid = Settings(environment="production", secret_key="x" * 32, cookie_secure=True)
    assert valid.cookie_secure is True


def test_csrf_token_sign_and_verify() -> None:
    secret = "test-secret-key-at-least-32-bytes-long"
    token = generate_csrf_token(secret)
    assert verify_csrf_token(secret, token, token) is True
    assert verify_csrf_token(secret, token, "wrong") is False
    assert verify_csrf_token(secret, None, token) is False
    assert verify_csrf_token(secret, "forged.token", "forged.token") is False
