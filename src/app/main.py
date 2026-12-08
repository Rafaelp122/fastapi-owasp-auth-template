from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, Request, Response
from pydantic import BaseModel, ConfigDict

from app.auth import sessions
from app.auth.guards import require_csrf_on_unsafe_methods
from app.auth.routes import admin_router, protected_auth_router, public_auth_router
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

    @application.middleware("http")
    async def security_and_csrf_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        request_id = _resolve_request_id(request)
        request.state.request_id = request_id
        should_issue_csrf = (
            request.method.upper() in _SAFE_HTTP_METHODS
            and active_settings.csrf_cookie_name not in request.cookies
        )
        start = time.perf_counter()
        status_code = 500
        token = set_request_id(request_id)
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"
            if request.url.path.startswith("/api/v1/auth"):
                response.headers["Cache-Control"] = "no-store"
            if should_issue_csrf:
                response.set_cookie(
                    key=active_settings.csrf_cookie_name,
                    value=sessions.generate_csrf_token(active_settings.secret_key),
                    path="/",
                    httponly=False,
                    samesite="lax",
                    secure=active_settings.cookie_secure,
                )
            return response
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            logger.info(
                "HTTP request completed",
                extra={
                    "event": "http.request",
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )
            reset_request_id(token)

    @application.get("/api/v1/health", tags=["health"])
    async def health() -> HealthResponse:
        return HealthResponse(status="ok")

    protected_router = APIRouter(dependencies=[Depends(require_csrf_on_unsafe_methods)])
    protected_router.include_router(protected_auth_router)
    protected_router.include_router(admin_router)
    protected_router.include_router(items_router)

    application.include_router(public_auth_router)
    application.include_router(protected_router)
    return application


app = create_app()
