"""Authentication routes: register, login, logout, me, password change, demo status."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import extract_token, get_current_user, get_login_rate_limiter
from app.core.config import Settings, get_settings
from app.core.rate_limit import SlidingWindowRateLimiter
from app.core.security import (
    TokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.db.session import get_db
from app.models.entities import User
from app.schemas.auth import (
    AuthResponse,
    ChangePasswordRequest,
    DemoStatusResponse,
    LoginRequest,
    RegisterRequest,
    UserResponse,
)
from app.services.auth_service import authenticate_user, revoke_token

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _set_auth_cookie(response: Response, token: str, settings: Settings, remember_me: bool) -> None:
    max_age = (
        60 * 60 * 24 * 7 if remember_me else settings.jwt_access_token_expire_minutes * 60
    )
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,  # type: ignore[arg-type]
        path="/",
    )


@router.get("/demo-status", response_model=DemoStatusResponse)
def demo_status(settings: Settings = Depends(get_settings)) -> DemoStatusResponse:
    """Report whether local demo credentials are enabled (never enabled in production)."""
    if settings.demo_mode and not settings.is_production:
        return DemoStatusResponse(
            demo_mode=True,
            demo_email=settings.demo_user_email,
            demo_password_hint=settings.demo_user_password,
            notice="Local evaluation mode is active. Disable DEMO_MODE before deploying publicly.",
        )
    return DemoStatusResponse(demo_mode=False)


@router.post("/register", response_model=AuthResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthResponse:
    """Register a new analyst account with strict password policy validation."""
    if payload.password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Password and confirmation password do not match.",
        )
    pw_errors = validate_password_strength(payload.password)
    if pw_errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=" ".join(pw_errors),
        )

    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    user = User(
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role="analyst",
        is_active=True,
        is_demo=False,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token, _, exp = create_access_token(
        subject=user.id,
        email=user.email,
        role=user.role,
        secret_key=settings.effective_jwt_secret,
        expires_minutes=settings.jwt_access_token_expire_minutes,
    )
    _set_auth_cookie(response, token, settings, remember_me=False)

    return AuthResponse(
        access_token=token,
        expires_at=exp,
        user=UserResponse.model_validate(user),
    )


@router.post("/login", response_model=AuthResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    limiter: SlidingWindowRateLimiter = Depends(get_login_rate_limiter),
) -> AuthResponse:
    """Authenticate an existing user with brute-force rate limiting."""
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"{client_ip}:{payload.email}"

    blocked, retry_after = limiter.is_blocked(rate_key)
    if blocked:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed sign-in attempts. Please wait {retry_after} seconds and try again.",
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate_user(db, payload.email, payload.password)
    if user is None:
        limiter.record_failure(rate_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email address or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    limiter.reset(rate_key)
    expire_minutes = (
        60 * 24 * 7 if payload.remember_me else settings.jwt_access_token_expire_minutes
    )
    token, _, exp = create_access_token(
        subject=user.id,
        email=user.email,
        role=user.role,
        secret_key=settings.effective_jwt_secret,
        expires_minutes=expire_minutes,
    )
    _set_auth_cookie(response, token, settings, remember_me=payload.remember_me)

    return AuthResponse(
        access_token=token,
        expires_at=exp,
        user=UserResponse.model_validate(user),
    )


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Revoke the active JWT and clear the session cookie."""
    token, _ = extract_token(request, settings)
    if token:
        try:
            payload = decode_access_token(token, settings.effective_jwt_secret)
            revoke_token(db, str(payload["jti"]), int(payload["exp"]))
        except TokenError:
            pass
    response.delete_cookie(key=settings.cookie_name, path="/")
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserResponse)
def me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the authenticated user's profile."""
    return UserResponse.model_validate(current_user)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Update the authenticated user's password after verifying current credentials."""
    if not verify_password(payload.current_password, current_user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    if payload.new_password != payload.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="New password and confirmation do not match.",
        )
    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="New password must be different from the current password.",
        )
    pw_errors = validate_password_strength(payload.new_password)
    if pw_errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=" ".join(pw_errors),
        )
    current_user.password_hash = hash_password(payload.new_password)
    db.commit()
    return {"message": "Password updated successfully."}
