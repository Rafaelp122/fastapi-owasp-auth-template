from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.auth.models import Role, User
from app.config import Settings
from app.main import create_app

ClientFactory = Callable[..., AbstractAsyncContextManager[AsyncClient]]


async def _register_login_and_csrf(
    client: AsyncClient,
    email: str,
    password: str,
) -> dict[str, str]:
    reg = await client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert reg.status_code == 202
    login = await client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    csrf = client.cookies.get("csrftoken")
    assert csrf is not None
    return {"x-csrftoken": csrf}


async def test_bola_idor_item_isolation_between_users(
    app_client: ClientFactory,
    test_settings: Settings,
    clean_state: None,
) -> None:
    _ = clean_state
    async with (
        app_client(create_app(test_settings)) as anon_client,
        app_client(create_app(test_settings)) as client_a,
        app_client(create_app(test_settings)) as client_b,
    ):
        assert (await anon_client.get("/api/v1/items")).status_code == 401
        assert (await anon_client.get("/api/v1/admin/users")).status_code == 401

        headers_a = await _register_login_and_csrf(
            client_a, "usera@example.com", "strong-password-123"
        )
        headers_b = await _register_login_and_csrf(
            client_b, "userb@example.com", "strong-password-123"
        )

        # Protected root enforces CSRF on state-changing routes even without per-route Depends.
        no_csrf = await client_a.post("/api/v1/items", json={"title": "blocked"})
        assert no_csrf.status_code == 403

        created = await client_a.post(
            "/api/v1/items",
            json={"title": "User A secret note"},
            headers=headers_a,
        )
        assert created.status_code == 201
        item_id = created.json()["id"]

        # User B cannot see User A's item in list, retrieve, or delete (OWASP API1 BOLA/IDOR).
        assert (await client_b.get("/api/v1/items")).json() == []

        read_other = await client_b.get(f"/api/v1/items/{item_id}")
        assert read_other.status_code == 404
        assert read_other.headers["content-type"].startswith("application/problem+json")

        del_other = await client_b.delete(f"/api/v1/items/{item_id}", headers=headers_b)
        assert del_other.status_code == 404

        # Item remains intact for User A and can be read and deleted by owner.
        read_own = await client_a.get(f"/api/v1/items/{item_id}")
        assert read_own.status_code == 200
        assert read_own.json()["title"] == "User A secret note"

        del_own = await client_a.delete(f"/api/v1/items/{item_id}", headers=headers_a)
        assert del_own.status_code == 204


async def test_bfla_admin_endpoint_requires_admin_role(
    app_client: ClientFactory,
    test_settings: Settings,
    db_engine: AsyncEngine,
    clean_state: None,
) -> None:
    _ = clean_state
    async with (
        app_client(create_app(test_settings)) as user_client,
        app_client(create_app(test_settings)) as admin_client,
    ):
        await _register_login_and_csrf(user_client, "regular@example.com", "strong-password-123")
        await _register_login_and_csrf(admin_client, "admin@example.com", "strong-password-123")

        # Promote admin@example.com directly in Postgres.
        session_factory = async_sessionmaker(db_engine, class_=AsyncSession)
        async with session_factory() as db:
            await db.execute(
                update(User).where(User.email == "admin@example.com").values(role=Role.ADMIN)
            )
            await db.commit()

        # Regular USER receives 403 Forbidden (OWASP API5 BFLA).
        forbidden = await user_client.get("/api/v1/admin/users")
        assert forbidden.status_code == 403
        assert forbidden.headers["content-type"].startswith("application/problem+json")

        # ADMIN receives 200 and user list without password_hash.
        allowed = await admin_client.get("/api/v1/admin/users")
        assert allowed.status_code == 200
        users = allowed.json()
        assert len(users) == 2
        assert all("password_hash" not in u for u in users)

        # Bounded pagination is enforced on both admin users and items lists (OWASP API4).
        paged_users = await admin_client.get("/api/v1/admin/users?limit=1&offset=1")
        assert paged_users.status_code == 200
        assert len(paged_users.json()) == 1

        bad_users_limit = await admin_client.get("/api/v1/admin/users?limit=101")
        assert bad_users_limit.status_code == 422
        assert bad_users_limit.headers["content-type"].startswith("application/problem+json")

        csrf_user = user_client.cookies.get("csrftoken")
        assert csrf_user is not None
        for idx in range(3):
            created = await user_client.post(
                "/api/v1/items",
                json={"title": f"Item {idx}"},
                headers={"x-csrftoken": csrf_user},
            )
            assert created.status_code == 201

        paged_items = await user_client.get("/api/v1/items?limit=2&offset=1")
        assert paged_items.status_code == 200
        assert [item["title"] for item in paged_items.json()] == ["Item 1", "Item 2"]

        bad_items_limit = await user_client.get("/api/v1/items?limit=0")
        assert bad_items_limit.status_code == 422
        assert bad_items_limit.headers["content-type"].startswith("application/problem+json")

        for invalid_title in ("", "   ", "x" * 201):
            bad_item = await user_client.post(
                "/api/v1/items",
                json={"title": invalid_title},
                headers={"x-csrftoken": csrf_user},
            )
            assert bad_item.status_code == 422
            assert bad_item.headers["content-type"].startswith("application/problem+json")
