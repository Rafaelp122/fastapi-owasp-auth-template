from __future__ import annotations

import io
import json
import logging
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import Settings
from app.logging import JsonFormatter, reset_request_id, set_request_id
from app.main import create_app

ClientFactory = Callable[..., AbstractAsyncContextManager[AsyncClient]]

_FORBIDDEN_LEAK_SUBSTRINGS = (
    "postgres",
    "valkey",
    "auth:rl:",
    "auth:lock:",
    "session_version",
    "token_hash",
    "RuntimeError",
)


def _format_records_as_json(records: list[logging.LogRecord]) -> list[dict[str, Any]]:
    formatter = JsonFormatter()
    return [json.loads(formatter.format(record)) for record in records]


def test_json_formatter_emits_structured_fields_and_redacts_secrets() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonFormatter())

    test_logger = logging.getLogger("test.json.redaction")
    test_logger.setLevel(logging.INFO)
    test_logger.propagate = False
    test_logger.handlers = [handler]

    token = set_request_id("req-unit-123")
    try:
        test_logger.info(
            "Security audit test",
            extra={
                "event": "auth.test",
                "method": "POST",
                "path": "/api/v1/auth/login",
                "status_code": 200,
                "duration_ms": 4.2,
                "error_type": "None",
                "password": "raw-password-secret",
                "token": "raw-token-secret",
                "secret": "raw-hmac-secret",
                "cookie": "session_id=raw-cookie-val",
                "authorization": "Bearer raw-bearer",
                "csrf": "csrf-raw-val",
                "session_id": "sid-raw-val",
                "nested": {"api_token": "nested-secret", "safe_key": "safe_value"},
            },
        )
    finally:
        reset_request_id(token)
        test_logger.handlers.clear()

    raw_line = stream.getvalue().strip()
    parsed = json.loads(raw_line)
    assert parsed["level"] == "INFO"
    assert parsed["logger"] == "test.json.redaction"
    assert parsed["message"] == "Security audit test"
    assert parsed["request_id"] == "req-unit-123"
    assert parsed["event"] == "auth.test"
    assert parsed["method"] == "POST"
    assert parsed["path"] == "/api/v1/auth/login"
    assert parsed["status_code"] == 200
    assert parsed["duration_ms"] == 4.2
    assert parsed["error_type"] == "None"
    assert "timestamp" in parsed

    for sensitive_key in (
        "password",
        "token",
        "secret",
        "cookie",
        "authorization",
        "csrf",
        "session_id",
    ):
        assert parsed[sensitive_key] == "[REDACTED]"

    assert parsed["nested"] == {"api_token": "[REDACTED]", "safe_key": "safe_value"}

    for raw_secret in (
        "raw-password-secret",
        "raw-token-secret",
        "raw-hmac-secret",
        "raw-cookie-val",
        "Bearer raw-bearer",
        "csrf-raw-val",
        "sid-raw-val",
        "nested-secret",
    ):
        assert raw_secret not in raw_line


async def test_request_id_propagation_and_http_access_log(
    async_client: AsyncClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO)

    resp_auto = await async_client.get("/api/v1/health")
    assert resp_auto.status_code == 200
    generated_id = resp_auto.headers.get("x-request-id")
    assert generated_id is not None
    assert len(generated_id) > 0

    caplog.clear()
    resp_prop = await async_client.get(
        "/api/v1/health",
        headers={"x-request-id": "trace-abc-123"},
    )
    assert resp_prop.status_code == 200
    assert resp_prop.headers.get("x-request-id") == "trace-abc-123"

    json_logs = _format_records_as_json(caplog.records)
    access_logs = [entry for entry in json_logs if entry.get("event") == "http.request"]
    assert len(access_logs) == 1
    access = access_logs[0]
    assert access["request_id"] == "trace-abc-123"
    assert access["method"] == "GET"
    assert access["path"] == "/api/v1/health"
    assert access["status_code"] == 200
    assert isinstance(access["duration_ms"], float)

    # Invalid client request ID (whitespace / oversized) must be replaced.
    resp_invalid = await async_client.get(
        "/api/v1/health",
        headers={"x-request-id": "bad request id with spaces"},
    )
    assert resp_invalid.status_code == 200
    assert resp_invalid.headers.get("x-request-id") != "bad request id with spaces"


async def test_security_events_logged_without_sensitive_data(
    app_client: ClientFactory,
    test_settings: Settings,
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    caplog.set_level(logging.INFO)
    raw_password = "super-secret-password-123"
    new_password = "new-secret-password-456"

    async with app_client(create_app(test_settings)) as client:
        reg = await client.post(
            "/api/v1/auth/register",
            json={"email": "events@example.com", "password": raw_password},
        )
        assert reg.status_code == 202

        bad_login = await client.post(
            "/api/v1/auth/login",
            json={"email": "events@example.com", "password": "wrong-password-123"},
        )
        assert bad_login.status_code == 401

        ok_login = await client.post(
            "/api/v1/auth/login",
            json={"email": "events@example.com", "password": raw_password},
        )
        assert ok_login.status_code == 200
        session_cookie = client.cookies.get("session_id")
        assert session_cookie is not None

        me = await client.get("/api/v1/auth/me")
        assert me.status_code == 200
        csrf_cookie = client.cookies.get("csrftoken")
        assert csrf_cookie is not None
        csrf_headers = {"x-csrftoken": csrf_cookie}

        forbidden = await client.get("/api/v1/admin/users")
        assert forbidden.status_code == 403

        created = await client.post(
            "/api/v1/items",
            json={"title": "Audit log item"},
            headers=csrf_headers,
        )
        assert created.status_code == 201

        missing_item = await client.get(f"/api/v1/items/{uuid.uuid4()}")
        assert missing_item.status_code == 404

        pw_resp = await client.post(
            "/api/v1/auth/password",
            json={"current_password": raw_password, "new_password": new_password},
            headers=csrf_headers,
        )
        assert pw_resp.status_code == 200
        rotated_cookie = client.cookies.get("session_id")
        assert rotated_cookie is not None

        logout_resp = await client.post("/api/v1/auth/logout", headers=csrf_headers)
        assert logout_resp.status_code == 200

        relogin = await client.post(
            "/api/v1/auth/login",
            json={"email": "events@example.com", "password": new_password},
        )
        assert relogin.status_code == 200
        logout_all_resp = await client.post("/api/v1/auth/logout-all", headers=csrf_headers)
        assert logout_all_resp.status_code == 200

    json_entries = _format_records_as_json(caplog.records)
    events = {entry.get("event") for entry in json_entries}
    for expected_event in (
        "auth.register.accepted",
        "auth.login.failed",
        "auth.login.succeeded",
        "authz.admin_forbidden",
        "items.created",
        "authz.idor_not_found",
        "auth.password_changed",
        "auth.logout",
        "auth.logout_all",
    ):
        assert expected_event in events

    for entry in json_entries:
        if str(entry.get("logger", "")).startswith("app"):
            assert entry["request_id"] is not None

    serialized = "\n".join(json.dumps(entry) for entry in json_entries)
    for secret_val in (
        raw_password,
        new_password,
        "wrong-password-123",
        session_cookie,
        rotated_cookie,
        csrf_cookie,
    ):
        assert secret_val not in serialized


async def test_error_responses_sanitized_and_internal_details_logged(
    app_client: ClientFactory,
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    caplog.set_level(logging.WARNING)
    settings = Settings(
        environment="development",
        cookie_secure=False,
        rate_limit_window_seconds=60,
        rate_limit_ip_max=20,
        rate_limit_login_max=2,
        lockout_threshold=2,
        lockout_duration_seconds=120,
    )

    async with app_client(create_app(settings)) as client:
        # 401 unauthenticated -> safe detail, internal_message logged on server
        r401 = await client.get("/api/v1/auth/me")
        assert r401.status_code == 401
        assert r401.headers["content-type"].startswith("application/problem+json")
        assert r401.json()["detail"] == "Authentication required."

        # 422 validation error -> only sanitized loc, no Pydantic raw msg/type/ctx/input
        r422 = await client.post("/api/v1/auth/register", json={"email": "a@b.com"})
        assert r422.status_code == 422
        assert r422.headers["content-type"].startswith("application/problem+json")
        body_422 = r422.json()
        assert body_422["detail"] == "Request validation failed."
        assert body_422["errors"] == [{"loc": ["body", "password"]}]
        assert "msg" not in body_422["errors"][0]
        assert "type" not in body_422["errors"][0]
        assert "ctx" not in body_422["errors"][0]

        # 404 unknown route (Starlette HTTPException) -> safe HTTP phrase
        r404 = await client.get("/api/v1/does-not-exist")
        assert r404.status_code == 404
        assert r404.headers["content-type"].startswith("application/problem+json")
        assert r404.json()["detail"] == "Not Found"

        # 429 lockout / rate limit -> Retry-After + safe detail, never leaks valkey/auth:rl:
        await client.post(
            "/api/v1/auth/register",
            json={"email": "rl-err@example.com", "password": "strong-password-123"},
        )
        await client.post(
            "/api/v1/auth/login",
            json={"email": "rl-err@example.com", "password": "wrong-password-123"},
        )
        r429_lock = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl-err@example.com", "password": "wrong-password-123"},
        )
        assert r429_lock.status_code == 429
        assert r429_lock.headers["content-type"].startswith("application/problem+json")
        assert int(r429_lock.headers["retry-after"]) > 0

        # Trigger Lua check_rate_limit 429 as well
        r429_rl = await client.post(
            "/api/v1/auth/login",
            json={"email": "rl-err@example.com", "password": "wrong-password-123"},
        )
        assert r429_rl.status_code == 429

        for resp in (r401, r422, r404, r429_lock, r429_rl):
            text_body = resp.text
            for forbidden_str in _FORBIDDEN_LEAK_SUBSTRINGS:
                assert forbidden_str not in text_body

    json_entries = _format_records_as_json(caplog.records)
    domain_logs = [e for e in json_entries if e.get("event") == "domain.error"]
    assert any(e.get("error_type") == "AuthError" for e in domain_logs)
    assert any(
        e.get("error_type") == "RateLimitError" and "auth:rl:" in str(e.get("message", ""))
        for e in domain_logs
    )
    val_logs = [e for e in json_entries if e.get("event") == "http.validation_error"]
    assert len(val_logs) == 1
    assert val_logs[0]["error_type"] == "RequestValidationError"


async def test_http_exception_and_unhandled_500_sanitized_and_logged(
    test_settings: Settings,
    clean_state: None,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _ = clean_state
    caplog.set_level(logging.WARNING)
    app = create_app(test_settings)

    @app.get("/_test/http-400")
    async def raise_http_400() -> dict[str, str]:
        raise StarletteHTTPException(
            status_code=400,
            detail="postgres host=10.0.0.1 auth:rl: leaked",
        )

    @app.get("/_test/http-503")
    async def raise_http_503() -> dict[str, str]:
        raise StarletteHTTPException(
            status_code=503,
            detail="valkey cluster internal token_hash=secret",
        )

    @app.get("/_test/crash")
    async def raise_crash() -> dict[str, str]:
        raise RuntimeError("postgres auth:rl: session_version=9 token_hash=supersecret")

    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver.local",
        ) as client,
    ):
        r400 = await client.get("/_test/http-400", headers={"x-request-id": "req-400-id"})
        assert r400.status_code == 400
        assert r400.headers["content-type"].startswith("application/problem+json")
        assert r400.json()["detail"] == "Bad Request"

        r503 = await client.get("/_test/http-503", headers={"x-request-id": "req-503-id"})
        assert r503.status_code == 503
        assert r503.headers["content-type"].startswith("application/problem+json")
        assert r503.json()["detail"] == "An unexpected error occurred."

        r500 = await client.get("/_test/crash", headers={"x-request-id": "req-500-id"})
        assert r500.status_code == 500
        assert r500.headers["content-type"].startswith("application/problem+json")
        assert r500.headers.get("x-request-id") == "req-500-id"
        assert r500.json()["detail"] == "An unexpected error occurred."

        for resp in (r400, r503, r500):
            for forbidden_str in (*_FORBIDDEN_LEAK_SUBSTRINGS, "supersecret"):
                assert forbidden_str not in resp.text

    json_entries = _format_records_as_json(caplog.records)
    assert any(
        e.get("event") == "http.error"
        and e.get("level") == "WARNING"
        and e.get("request_id") == "req-400-id"
        and "postgres host=10.0.0.1" in str(e.get("message", ""))
        for e in json_entries
    )
    assert any(
        e.get("event") == "http.error"
        and e.get("level") == "ERROR"
        and e.get("request_id") == "req-503-id"
        and "valkey cluster internal" in str(e.get("message", ""))
        for e in json_entries
    )
    assert any(
        e.get("event") == "http.unhandled_error"
        and e.get("level") == "ERROR"
        and e.get("error_type") == "RuntimeError"
        and e.get("request_id") == "req-500-id"
        for e in json_entries
    )
