from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from httpx import AsyncClient
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.auth.domain import hash_session_token
from app.auth.models import User
from app.config import Settings
from app.main import create_app

ClientFactory = Callable[..., AbstractAsyncContextManager[AsyncClient]]


async def _fetch_csrf_header(client: AsyncClient) -> dict[str, str]:
    me_resp = await client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    csrf_token = client.cookies.get("csrftoken")
    assert csrf_token is not None
    return {"x-csrftoken": csrf_token}


async def _register_and_login(
    client: AsyncClient,
    email: str,
    password: str,
) -> None:
    reg = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert reg.status_code == 202
    login = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200


async def test_register_hashes_argon2id_and_never_leaks_hash(
    async_client: AsyncClient,
    db_engine: AsyncEngine,
) -> None:
    reg_resp = await async_client.post(
        "/api/v1/auth/register",
        json={"email": "Alice@Example.com", "password": "strong-password-123"},
    )
    assert reg_resp.status_code == 202
    reg_body = reg_resp.json()
    assert reg_body == {"detail": "If the account can be created, it is ready to sign in."}
    assert "password_hash" not in reg_body

    session_factory = async_sessionmaker(db_engine, class_=AsyncSession)
    async with session_factory() as db:
        row = (await db.execute(select(User).where(User.email == "alice@example.com"))).scalar_one()
        assert row.password_hash.startswith("$argon2id$")
        assert "strong-password-123" not in row.password_hash

    login_resp = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "strong-password-123"},
    )
    assert login_resp.status_code == 200
    assert login_resp.headers.get("cache-control") == "no-store"
    assert login_resp.headers.get("x-content-type-options") == "nosniff"
    assert login_resp.headers.get("x-frame-options") == "DENY"
    assert login_resp.headers.get("referrer-policy") == "no-referrer"

    me_resp = await async_client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert "password_hash" not in me_resp.json()


async def test_cookie_flags_and_csrf_protection(
    async_client: AsyncClient,
) -> None:
    # Unauthenticated POST must return 401 problem+json before CSRF check.
    unauth = await async_client.post("/api/v1/items", json={"title": "unauth"})
    assert unauth.status_code == 401
    assert unauth.headers["content-type"].startswith("application/problem+json")

    await _register_and_login(async_client, "csrf@example.com", "strong-password-123")

    login_again = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "csrf@example.com", "password": "strong-password-123"},
    )
    set_cookie = login_again.headers.get("set-cookie", "")
    assert "session_id=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie
    assert "Path=/" in set_cookie

    # Authenticated POST without CSRF header must be blocked.
    blocked = await async_client.post("/api/v1/items", json={"title": "blocked"})
    assert blocked.status_code == 403
    assert blocked.headers["content-type"].startswith("application/problem+json")

    headers = await _fetch_csrf_header(async_client)

    # Mismatched CSRF header must also be blocked.
    mismatched = await async_client.post(
        "/api/v1/items",
        json={"title": "blocked"},
        headers={"x-csrftoken": "tampered.token"},
    )
    assert mismatched.status_code == 403

    allowed = await async_client.post("/api/v1/items", json={"title": "allowed"}, headers=headers)
    assert allowed.status_code == 201


async def test_production_cookie_sets_secure_flag(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    prod_settings = Settings(
        environment="production",
        secret_key="prod-secret-key-at-least-32-bytes-long",
        cookie_secure=True,
    )
    app = create_app(prod_settings)
    async with app_client(app, base_url="https://testserver.local") as client:
        reg = await client.post(
            "/api/v1/auth/register",
            json={"email": "sec@example.com", "password": "strong-password-123"},
        )
        assert reg.status_code == 202
        login = await client.post(
            "/api/v1/auth/login",
            json={"email": "sec@example.com", "password": "strong-password-123"},
        )
        assert login.status_code == 200
        set_cookie = login.headers.get("set-cookie", "")
        assert "Secure" in set_cookie
        assert "HttpOnly" in set_cookie


async def test_session_stored_as_sha256_and_rotated_on_relogin(
    async_client: AsyncClient,
    valkey_client: Redis,
) -> None:
    await _register_and_login(async_client, "rotate@example.com", "strong-password-123")
    first_token = async_client.cookies.get("session_id")
    assert first_token is not None

    # Raw token must NOT exist in Valkey; only SHA-256 digest under auth:sess namespace.
    assert await valkey_client.get(first_token) is None
    assert await valkey_client.get(f"auth:sess:{first_token}") is None
    first_digest = hash_session_token(first_token)
    assert await valkey_client.get(f"auth:sess:{first_digest}") is not None

    # Logging in again rotates the session token and revokes the previous one.
    relogin = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "rotate@example.com", "password": "strong-password-123"},
    )
    assert relogin.status_code == 200
    second_token = async_client.cookies.get("session_id")
    assert second_token is not None
    assert second_token != first_token
    assert await valkey_client.get(f"auth:sess:{first_digest}") is None

    # Replaying old session token is rejected.
    async_client.cookies.set("session_id", first_token)
    stale = await async_client.get("/api/v1/auth/me")
    assert stale.status_code == 401


async def test_logout_and_logout_all_invalidate_sessions(
    app_client: ClientFactory,
    test_settings: Settings,
    clean_state: None,
) -> None:
    _ = clean_state
    async with (
        app_client(create_app(test_settings)) as client1,
        app_client(create_app(test_settings)) as client2,
    ):
        await _register_and_login(client1, "multi@example.com", "strong-password-123")
        token1 = client1.cookies.get("session_id")
        assert token1 is not None

        login2 = await client2.post(
            "/api/v1/auth/login",
            json={"email": "multi@example.com", "password": "strong-password-123"},
        )
        assert login2.status_code == 200
        assert (await client2.get("/api/v1/auth/me")).status_code == 200

        # Logout on client1 requires CSRF and revokes only client1's session.
        assert (await client1.post("/api/v1/auth/logout")).status_code == 403
        csrf1 = await _fetch_csrf_header(client1)
        out1 = await client1.post("/api/v1/auth/logout", headers=csrf1)
        assert out1.status_code == 200
        client1.cookies.set("session_id", token1)
        assert (await client1.get("/api/v1/auth/me")).status_code == 401
        assert (await client2.get("/api/v1/auth/me")).status_code == 200
        client1.cookies.clear()

        # Login client1 again, then logout-all revokes BOTH client1 and client2.
        await client1.post(
            "/api/v1/auth/login",
            json={"email": "multi@example.com", "password": "strong-password-123"},
        )
        csrf1_new = await _fetch_csrf_header(client1)
        out_all = await client1.post("/api/v1/auth/logout-all", headers=csrf1_new)
        assert out_all.status_code == 200
        assert (await client1.get("/api/v1/auth/me")).status_code == 401
        assert (await client2.get("/api/v1/auth/me")).status_code == 401


async def test_change_password_bumps_session_version(
    app_client: ClientFactory,
    test_settings: Settings,
    clean_state: None,
) -> None:
    _ = clean_state
    async with (
        app_client(create_app(test_settings)) as client1,
        app_client(create_app(test_settings)) as client2,
    ):
        await _register_and_login(client1, "pw@example.com", "old-password-1234")
        await client2.post(
            "/api/v1/auth/login",
            json={"email": "pw@example.com", "password": "old-password-1234"},
        )

        csrf1 = await _fetch_csrf_header(client1)
        resp = await client1.post(
            "/api/v1/auth/password",
            json={
                "current_password": "old-password-1234",
                "new_password": "new-password-5678",
            },
            headers=csrf1,
        )
        assert resp.status_code == 200

        # Client 1 got a rotated valid cookie; Client 2's old session is invalidated.
        assert (await client1.get("/api/v1/auth/me")).status_code == 200
        assert (await client2.get("/api/v1/auth/me")).status_code == 401

        # Old password no longer logs in; new password succeeds.
        old_login = await client2.post(
            "/api/v1/auth/login",
            json={"email": "pw@example.com", "password": "old-password-1234"},
        )
        assert old_login.status_code == 401
        new_login = await client2.post(
            "/api/v1/auth/login",
            json={"email": "pw@example.com", "password": "new-password-5678"},
        )
        assert new_login.status_code == 200


async def test_anti_enumeration_identical_login_errors(
    async_client: AsyncClient,
) -> None:
    await async_client.post(
        "/api/v1/auth/register",
        json={"email": "real@example.com", "password": "strong-password-123"},
    )

    missing_email = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "wrong-password-123"},
    )
    wrong_pw = await async_client.post(
        "/api/v1/auth/login",
        json={"email": "real@example.com", "password": "wrong-password-123"},
    )
    assert missing_email.status_code == 401
    assert wrong_pw.status_code == 401
    assert missing_email.headers["content-type"] == wrong_pw.headers["content-type"]
    assert missing_email.json() == wrong_pw.json()
    assert missing_email.json()["detail"] == "Invalid credentials."


async def test_lockout_after_failed_attempts_and_reset_on_success(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_ip_max=50,
        rate_limit_login_max=50,
        lockout_threshold=5,
        lockout_duration_seconds=120,
    )
    async with app_client(create_app(settings)) as client:
        await client.post(
            "/api/v1/auth/register",
            json={"email": "lock@example.com", "password": "strong-password-123"},
        )

        # 2 failed attempts followed by valid login must reset failure counter.
        for _ in range(2):
            fail = await client.post(
                "/api/v1/auth/login",
                json={"email": "lock@example.com", "password": "wrong-password-123"},
            )
            assert fail.status_code == 401

        ok = await client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": "strong-password-123"},
        )
        assert ok.status_code == 200

        # Now 4 failed attempts stay 401; 5th triggers 429 lockout with Retry-After.
        for _ in range(4):
            fail = await client.post(
                "/api/v1/auth/login",
                json={"email": "lock@example.com", "password": "wrong-password-123"},
            )
            assert fail.status_code == 401

        locked = await client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": "wrong-password-123"},
        )
        assert locked.status_code == 429
        assert int(locked.headers["retry-after"]) > 0
        assert locked.headers["content-type"].startswith("application/problem+json")

        # Even correct password is blocked during active lockout.
        blocked_valid = await client.post(
            "/api/v1/auth/login",
            json={"email": "lock@example.com", "password": "strong-password-123"},
        )
        assert blocked_valid.status_code == 429


async def test_rate_limit_returns_429_and_retry_after(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=3,
        rate_limit_login_max=3,
        lockout_threshold=10,
    )
    async with app_client(create_app(settings)) as client:
        for _ in range(3):
            resp = await client.post(
                "/api/v1/auth/login",
                json={"email": "rl@example.com", "password": "wrong-password-123"},
            )
            assert resp.status_code == 401

        throttled = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl@example.com", "password": "wrong-password-123"},
        )
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) > 0
        assert throttled.headers["content-type"].startswith("application/problem+json")


async def test_register_anti_enumeration_and_rate_limit(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=3,
    )
    async with app_client(create_app(settings)) as client:
        first = await client.post(
            "/api/v1/auth/register",
            json={"email": "dup@example.com", "password": "original-password-123"},
        )
        duplicate = await client.post(
            "/api/v1/auth/register",
            json={"email": "DUP@example.com", "password": "attacker-password-123"},
        )
        assert first.status_code == 202
        assert duplicate.status_code == 202
        assert first.json() == duplicate.json()

        # Third request is still under ip limit=3; fourth is throttled with 429.
        third = await client.post(
            "/api/v1/auth/register",
            json={"email": "other@example.com", "password": "strong-password-123"},
        )
        assert third.status_code == 202

        throttled = await client.post(
            "/api/v1/auth/register",
            json={"email": "fourth@example.com", "password": "strong-password-123"},
        )
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) > 0
        assert throttled.headers["content-type"].startswith("application/problem+json")

        # Existing account must keep original password (not overwritten by duplicate signup).
        attacker_login = await client.post(
            "/api/v1/auth/login",
            json={"email": "dup@example.com", "password": "attacker-password-123"},
        )
        assert attacker_login.status_code == 401
        owner_login = await client.post(
            "/api/v1/auth/login",
            json={"email": "dup@example.com", "password": "original-password-123"},
        )
        assert owner_login.status_code == 200


async def test_change_password_is_rate_limited(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=50,
        rate_limit_login_max=2,
    )
    async with app_client(create_app(settings)) as client:
        await _register_and_login(client, "pwrl@example.com", "strong-password-123")
        headers = await _fetch_csrf_header(client)

        for _ in range(2):
            bad = await client.post(
                "/api/v1/auth/password",
                json={
                    "current_password": "wrong-password-123",
                    "new_password": "new-password-5678",
                },
                headers=headers,
            )
            assert bad.status_code == 401

        throttled = await client.post(
            "/api/v1/auth/password",
            json={"current_password": "strong-password-123", "new_password": "new-password-5678"},
            headers=headers,
        )
        assert throttled.status_code == 429
        assert int(throttled.headers["retry-after"]) > 0
        assert throttled.headers["content-type"].startswith("application/problem+json")


async def test_trust_proxy_headers_opt_in(
    app_client: ClientFactory,
    clean_state: None,
) -> None:
    _ = clean_state
    settings = Settings(
        environment="development",
        cookie_secure=False,
        trust_proxy_headers=True,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=1,
    )
    async with app_client(create_app(settings)) as client:
        r1 = await client.post(
            "/api/v1/auth/register",
            json={"email": "ip1@example.com", "password": "strong-password-123"},
            headers={"x-forwarded-for": "198.51.100.10, 10.0.0.1"},
        )
        assert r1.status_code == 202

        # Same spoofed client IP hits limit=1, while another IP succeeds.
        r1_limited = await client.post(
            "/api/v1/auth/register",
            json={"email": "ip1b@example.com", "password": "strong-password-123"},
            headers={"x-forwarded-for": "198.51.100.10"},
        )
        assert r1_limited.status_code == 429

        r2 = await client.post(
            "/api/v1/auth/register",
            json={"email": "ip2@example.com", "password": "strong-password-123"},
            headers={"x-forwarded-for": "198.51.100.11"},
        )
        assert r2.status_code == 202
