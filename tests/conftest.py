from __future__ import annotations

from collections.abc import AsyncGenerator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from redis.asyncio import Redis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.auth.sessions import create_valkey_client
from app.config import Settings
from app.main import create_app


@asynccontextmanager
async def _open_test_client(
    app: FastAPI,
    *,
    base_url: str = "http://testserver.local",
) -> AsyncGenerator[AsyncClient]:
    """Run FastAPI lifespan and yield an AsyncClient bound to the ASGI app."""
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url=base_url) as client,
    ):
        yield client


@pytest.fixture
def app_client() -> Callable[..., AbstractAsyncContextManager[AsyncClient]]:
    """Provide a factory context manager that boots FastAPI lifespan for an AsyncClient."""
    return _open_test_client


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=50,
        rate_limit_login_max=20,
        lockout_threshold=5,
        lockout_duration_seconds=300,
    )


@pytest.fixture
async def db_engine(test_settings: Settings) -> AsyncGenerator[AsyncEngine]:
    engine = create_async_engine(test_settings.database_url)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def valkey_client(test_settings: Settings) -> AsyncGenerator[Redis]:
    client = create_valkey_client(test_settings.valkey_url)
    try:
        yield client
    finally:
        await client.aclose()


@pytest.fixture
async def clean_state(db_engine: AsyncEngine, valkey_client: Redis) -> None:
    """Reset Postgres tables and Valkey keys before an integration test."""
    async with db_engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE items, users CASCADE"))
    await valkey_client.flushdb()  # pyright: ignore[reportUnknownMemberType]


@pytest.fixture
async def async_client(
    test_settings: Settings,
    clean_state: None,
) -> AsyncGenerator[AsyncClient]:
    _ = clean_state
    app = create_app(test_settings)
    async with _open_test_client(app) as client:
        yield client
