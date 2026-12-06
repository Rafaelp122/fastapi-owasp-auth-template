from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict

from app.auth import service, sessions
from app.auth.guards import CurrentUserDep, require_admin, require_csrf
from app.auth.models import Role
from app.auth.sessions import ValkeyDep
from app.config import Settings, SettingsDep
from app.db import SessionDep


class RegisterRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    email: str
    password: str


class LoginRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    email: str
    password: str


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    current_password: str
    new_password: str


class UserResponse(BaseModel):
    model_config = ConfigDict(frozen=True, from_attributes=True)

    id: UUID
    email: str
    role: Role
    is_active: bool


class MessageResponse(BaseModel):
    model_config = ConfigDict(frozen=True)

    detail: str


def _extract_client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy_headers:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        first_hop = forwarded_for.split(",", 1)[0].strip()
        if first_hop:
            return first_hop
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
    if request.client and request.client.host:
        return request.client.host
    return "unidentified"


def _set_session_cookie(response: Response, settings: Settings, raw_token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_seconds,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def _clear_session_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


auth_router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
admin_router = APIRouter(
    prefix="/api/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_admin)],
)


@auth_router.post("/register", status_code=status.HTTP_202_ACCEPTED)
async def register(
    data: RegisterRequest,
    request: Request,
    db_session: SessionDep,
    valkey: ValkeyDep,
    settings: SettingsDep,
) -> MessageResponse:
    client_ip = _extract_client_ip(request, settings)
    await service.register_user(
        db_session,
        valkey,
        email=data.email,
        password=data.password,
        client_ip=client_ip,
        settings=settings,
    )
    return MessageResponse(detail="If the account can be created, it is ready to sign in.")


@auth_router.post("/login", status_code=status.HTTP_200_OK)
async def login(
    data: LoginRequest,
    request: Request,
    response: Response,
    db_session: SessionDep,
    valkey: ValkeyDep,
    settings: SettingsDep,
) -> UserResponse:
    client_ip = _extract_client_ip(request, settings)
    existing_token = request.cookies.get(settings.session_cookie_name)
    user, raw_token = await service.login_user(
        db_session,
        valkey,
        email=data.email,
        password=data.password,
        client_ip=client_ip,
        existing_session_token=existing_token,
        settings=settings,
    )
    _set_session_cookie(response, settings, raw_token)
    return UserResponse.model_validate(user)


@auth_router.post(
    "/logout",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf)],
)
async def logout(
    request: Request,
    response: Response,
    valkey: ValkeyDep,
    settings: SettingsDep,
) -> MessageResponse:
    raw_token = request.cookies.get(settings.session_cookie_name)
    await sessions.logout_session(valkey, raw_token=raw_token)
    _clear_session_cookie(response, settings)
    return MessageResponse(detail="Logged out.")


@auth_router.post(
    "/logout-all",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf)],
)
async def logout_all(
    request: Request,
    response: Response,
    current_user: CurrentUserDep,
    db_session: SessionDep,
    valkey: ValkeyDep,
    settings: SettingsDep,
) -> MessageResponse:
    raw_token = request.cookies.get(settings.session_cookie_name)
    await sessions.logout_all_sessions(
        db_session,
        valkey,
        user=current_user,
        raw_token=raw_token,
    )
    _clear_session_cookie(response, settings)
    return MessageResponse(detail="All sessions revoked.")


@auth_router.post(
    "/password",
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf)],
)
async def change_password(
    data: ChangePasswordRequest,
    request: Request,
    response: Response,
    current_user: CurrentUserDep,
    db_session: SessionDep,
    valkey: ValkeyDep,
    settings: SettingsDep,
) -> MessageResponse:
    client_ip = _extract_client_ip(request, settings)
    current_token = request.cookies.get(settings.session_cookie_name)
    new_token = await service.change_password(
        db_session,
        valkey,
        user=current_user,
        current_password=data.current_password,
        new_password=data.new_password,
        current_token=current_token,
        client_ip=client_ip,
        settings=settings,
    )
    _set_session_cookie(response, settings, new_token)
    return MessageResponse(detail="Password updated.")


@auth_router.get("/me")
async def me(current_user: CurrentUserDep) -> UserResponse:
    return UserResponse.model_validate(current_user)


@admin_router.get("/users")
async def get_users(
    db_session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[UserResponse]:
    users = await service.list_users(db_session, limit=limit, offset=offset)
    return [UserResponse.model_validate(user) for user in users]
