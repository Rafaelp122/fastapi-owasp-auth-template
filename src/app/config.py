from __future__ import annotations

import secrets
from typing import Annotated, Literal, cast

from fastapi import Depends, Request
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_MIN_SECRET_KEY_BYTES = 32


class Settings(BaseSettings):
    """Application settings with fail-fast production security validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: Literal["development", "staging", "production", "test"] = "development"
    log_level: str = "INFO"
    database_url: str = "postgresql+asyncpg://auth_user:auth_pass@localhost:5434/auth_db"
    valkey_url: str = "redis://localhost:6381/0"
    secret_key: str = ""
    cookie_secure: bool = False
    trust_proxy_headers: bool = False

    session_cookie_name: str = "session_id"
    csrf_cookie_name: str = "csrftoken"
    csrf_header_name: str = "x-csrftoken"
    session_ttl_seconds: int = 3600 * 12
    session_renew_seconds: int = 3600 * 4

    rate_limit_window_seconds: int = 60
    rate_limit_ip_max: int = 30
    rate_limit_login_max: int = 10
    lockout_threshold: int = 5
    lockout_duration_seconds: int = 900

    @model_validator(mode="after")
    def _validate_non_dev_security(self) -> Settings:
        if self.environment != "development":
            secret_bytes = len(self.secret_key.encode("utf-8"))
            if secret_bytes < _MIN_SECRET_KEY_BYTES:
                msg = (
                    f"SECRET_KEY length is {secret_bytes} bytes in environment "
                    f"'{self.environment}'; expected at least {_MIN_SECRET_KEY_BYTES} bytes."
                )
                raise ValueError(msg)
            if not self.cookie_secure:
                msg = (
                    f"COOKIE_SECURE={self.cookie_secure} is invalid in environment "
                    f"'{self.environment}'; expected True."
                )
                raise ValueError(msg)
        elif not self.secret_key:
            self.secret_key = secrets.token_urlsafe(32)
        return self


def get_settings(request: Request) -> Settings:
    """Resolve active application Settings from FastAPI app state."""
    return cast(Settings, request.app.state.settings)


SettingsDep = Annotated[Settings, Depends(get_settings)]
