"""FastAPI dependencies for auth, settings, DB sessions, and rule registry."""

from __future__ import annotations

from functools import lru_cache

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import TokenError, decode_access_token
from app.db.session import get_db
from app.engine.registry import RuleRegistry, build_default_registry
from app.models.entities import User
from app.services.auth_service import is_token_revoked


@lru_cache
def get_rule_registry() -> RuleRegistry:
    return build_default_registry()


@lru_cache
def _get_login_limiter(max_attempts: int, window_seconds: int) -> SlidingWindowRateLimiter:
    return SlidingWindowRateLimiter(max_attempts=max_attempts, window_seconds=window_seconds)


def get_login_rate_limiter(
    settings: Settings = Depends(get_settings),
) -> SlidingWindowRateLimiter:
    return _get_login_limiter(settings.login_max_attempts, settings.login_window_seconds)


def extract_token(request: Request, settings: Settings) -> tuple[str | None, str]:
    """Extract JWT from Authorization Bearer header or HttpOnly session cookie."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        if token:
            return token, "header"
    cookie_token = request.cookies.get(settings.cookie_name)
    if cookie_token:
        return cookie_token, "cookie"
    return None, "none"


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Validate bearer/cookie JWT and return the active authenticated User."""
    token, _ = extract_token(request, settings)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please sign in.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(token, settings.effective_jwt_secret)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if is_token_revoked(db, str(payload["jti"])):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been signed out. Please sign in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = db.get(User, str(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is no longer active.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user
