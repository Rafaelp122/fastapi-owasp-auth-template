from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from pydantic import BaseModel, ConfigDict
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.auth import sessions
from app.auth.routes import admin_router, auth_router
from app.config import Settings
from app.db import create_db_engine, create_session_maker
from app.errors import register_exception_handlers
from app.items.routes import items_router
from app.logging import configure_logging, reset_request_id, set_request_id

logger = logging.getLogger(__name__)

_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_REQUEST_ID_LEN = 128


def _resolve_request_id(request: Request) -> str:
    candidate = request.headers.get("x-request-id", "").strip()
    if (
        candidate
        and len(candidate) <= _MAX_REQUEST_ID_LEN
        and all(32 < ord(ch) < 127 for ch in candidate)
    ):
        return candidate
    return uuid.uuid4().hex


class HealthResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    status: str


class SecurityAndCsrfMiddleware:
    """Attach OWASP security headers, X-Request-ID correlation, access logs, and CSRF cookie."""

    def __init__(self, app: ASGIApp, *, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request = Request(scope)
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        request_id = _resolve_request_id(request)
        scope.setdefault("state", {})["request_id"] = request_id
        should_issue_csrf = (
            method in _SAFE_HTTP_METHODS and self.settings.csrf_cookie_name not in request.cookies
        )
        status_code = 500
        start = time.perf_counter()

        async def send_with_headers(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                if path.startswith("/api/v1/auth"):
                    headers["Cache-Control"] = "no-store"
                if should_issue_csrf:
                    token = sessions.generate_csrf_token(self.settings.secret_key)
                    parts = [
                        f"{self.settings.csrf_cookie_name}={token}",
                        "Path=/",
                        "SameSite=lax",
                    ]
                    if self.settings.cookie_secure:
                        parts.append("Secure")
                    headers.append("Set-Cookie", "; ".join(parts))
            await send(message)

        token = set_request_id(request_id)
        try:
            await self.app(scope, receive, send_with_headers)
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.info(
                "HTTP request completed",
                extra={
                    "event": "http.request",
                    "method": method,
                    "path": path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            reset_request_id(token)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the configured FastAPI application using native batteries."""
    active_settings = settings or Settings()
    configure_logging(active_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
        engine = create_db_engine(active_settings.database_url)
        session_maker = create_session_maker(engine)
        valkey = sessions.create_valkey_client(active_settings.valkey_url)
        app.state.settings = active_settings
        app.state.engine = engine
        app.state.session_maker = session_maker
        app.state.valkey = valkey
        try:
            yield
        finally:
            await valkey.aclose()
            await engine.dispose()

    application = FastAPI(
        title="FastAPI OWASP Auth Template",
        version="0.1.0",
        lifespan=lifespan,
    )
    application.state.settings = active_settings
    register_exception_handlers(application)
    application.add_middleware(SecurityAndCsrfMiddleware, settings=active_settings)

    @application.get("/api/v1/health", tags=["health"])
    async def health() -> HealthResponse:
        return HealthResponse(status="ok")

    application.include_router(auth_router)
    application.include_router(admin_router)
    application.include_router(items_router)
    return application


app = create_app()
