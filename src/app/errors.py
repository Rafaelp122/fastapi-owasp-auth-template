from __future__ import annotations

import logging
from collections.abc import Sequence
from http import HTTPStatus
from typing import Any, cast

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.logging import get_request_id

logger = logging.getLogger(__name__)


class DomainError(Exception):
    """Base domain exception separating internal context from safe client messages."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    problem_type: str = "urn:problem:domain-error"
    title: str = "Internal Server Error"
    default_public_detail: str = "An unexpected error occurred."

    def __init__(
        self,
        internal_message: str,
        *,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message)
        self.internal_message = internal_message
        self.public_detail = public_detail or self.default_public_detail


class ValidationDomainError(DomainError):
    """Raised when domain input validation fails."""

    status_code = status.HTTP_400_BAD_REQUEST
    problem_type = "urn:problem:validation-error"
    title = "Bad Request"
    default_public_detail = "Invalid input."


class AuthError(DomainError):
    """Raised on authentication failure without leaking account existence."""

    status_code = status.HTTP_401_UNAUTHORIZED
    problem_type = "urn:problem:authentication-error"
    title = "Unauthorized"
    default_public_detail = "Invalid credentials."


class ForbiddenError(DomainError):
    """Raised when an authenticated caller lacks permission or CSRF validation fails."""

    status_code = status.HTTP_403_FORBIDDEN
    problem_type = "urn:problem:forbidden"
    title = "Forbidden"
    default_public_detail = "You do not have permission to perform this action."


class NotFoundError(DomainError):
    """Raised when a requested resource does not exist or is not visible to the caller."""

    status_code = status.HTTP_404_NOT_FOUND
    problem_type = "urn:problem:not-found"
    title = "Not Found"
    default_public_detail = "Resource not found."


class ConflictError(DomainError):
    """Raised on uniqueness or state conflicts."""

    status_code = status.HTTP_409_CONFLICT
    problem_type = "urn:problem:conflict"
    title = "Conflict"
    default_public_detail = "Resource conflict."


class RateLimitError(DomainError):
    """Raised when rate limit or temporary account lockout is triggered."""

    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    problem_type = "urn:problem:rate-limit"
    title = "Too Many Requests"
    default_public_detail = "Too many requests. Try again later."

    def __init__(
        self,
        internal_message: str,
        *,
        retry_after: int,
        public_detail: str | None = None,
    ) -> None:
        super().__init__(internal_message, public_detail=public_detail)
        self.retry_after = max(1, retry_after)


def _problem_response(
    *,
    status_code: int,
    problem_type: str,
    title: str,
    detail: str,
    headers: dict[str, str] | None = None,
    extra: dict[str, Any] | None = None,
) -> JSONResponse:
    content: dict[str, Any] = {
        "type": problem_type,
        "title": title,
        "status": status_code,
        "detail": detail,
    }
    if extra:
        content.update(extra)
    return JSONResponse(
        status_code=status_code,
        content=content,
        media_type="application/problem+json",
        headers=headers,
    )


def _sanitize_loc(loc: object) -> list[str | int]:
    if not isinstance(loc, (list, tuple)):
        return []
    return [part if isinstance(part, int) else str(part) for part in cast(Sequence[object], loc)]


async def _handle_domain_error(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, DomainError):
        raise TypeError(f"Expected DomainError, got {type(exc).__name__}")
    extra: dict[str, object] = {
        "event": "domain.error",
        "error_type": type(exc).__name__,
        "problem_type": exc.problem_type,
        "status_code": exc.status_code,
    }
    if exc.status_code >= status.HTTP_500_INTERNAL_SERVER_ERROR:
        logger.error("Domain error (%s): %s", exc.problem_type, exc.internal_message, extra=extra)
    else:
        logger.warning("Domain error (%s): %s", exc.problem_type, exc.internal_message, extra=extra)
    headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
    return _problem_response(
        status_code=exc.status_code,
        problem_type=exc.problem_type,
        title=exc.title,
        detail=exc.public_detail,
        headers=headers,
    )


async def _handle_validation_error(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):
        raise TypeError(f"Expected RequestValidationError, got {type(exc).__name__}")
    raw_errors = exc.errors()
    server_errors = [
        {
            "loc": _sanitize_loc(err.get("loc")),
            "type": str(err.get("type", "validation_error")),
            "msg": str(err.get("msg", "Invalid value")),
        }
        for err in raw_errors
    ]
    logger.warning(
        "Request validation failed (%d error(s))",
        len(server_errors),
        extra={
            "event": "http.validation_error",
            "error_type": type(exc).__name__,
            "validation_errors": server_errors,
        },
    )
    sanitized_errors = [{"loc": _sanitize_loc(err.get("loc"))} for err in raw_errors]
    return _problem_response(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        problem_type="urn:problem:validation-error",
        title="Unprocessable Content",
        detail="Request validation failed.",
        extra={"errors": sanitized_errors},
    )


async def _handle_http_exception(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):
        raise TypeError(f"Expected StarletteHTTPException, got {type(exc).__name__}")
    try:
        title = HTTPStatus(exc.status_code).phrase
    except ValueError:
        title = "HTTP Error"
    extra: dict[str, object] = {
        "event": "http.error",
        "status_code": exc.status_code,
        "error_type": type(exc).__name__,
    }
    if exc.status_code >= status.HTTP_500_INTERNAL_SERVER_ERROR:
        logger.error("HTTP exception %d: %s", exc.status_code, exc.detail, extra=extra)
        public_detail = "An unexpected error occurred."
    else:
        logger.warning("HTTP exception %d: %s", exc.status_code, exc.detail, extra=extra)
        public_detail = title
    headers = dict(exc.headers) if exc.headers else None
    return _problem_response(
        status_code=exc.status_code,
        problem_type="urn:problem:http-error",
        title=title,
        detail=public_detail,
        headers=headers,
    )


async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    req_id = get_request_id() or cast(str | None, getattr(request.state, "request_id", None))
    logger.exception(
        "Unhandled server error",
        exc_info=exc,
        extra={
            "event": "http.unhandled_error",
            "error_type": type(exc).__name__,
            "request_id": req_id,
        },
    )
    headers = {"X-Request-ID": req_id} if req_id else None
    return _problem_response(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        problem_type="urn:problem:internal-server-error",
        title="Internal Server Error",
        detail="An unexpected error occurred.",
        headers=headers,
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register RFC 7807 Problem Details handlers for domain, validation, and HTTP errors."""
    app.add_exception_handler(DomainError, _handle_domain_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_exception)
    app.add_exception_handler(Exception, _handle_unexpected_error)
