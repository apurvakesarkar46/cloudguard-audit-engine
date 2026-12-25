"""Authentication and demo-user bootstrap services."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import hash_password, verify_password
from app.models.entities import RevokedToken, User

logger = logging.getLogger(__name__)


def seed_demo_user_if_enabled(db: Session, settings: Settings) -> None:
    """Create a clearly labeled local demo user only when DEMO_MODE=true."""
    if not settings.demo_mode:
        return
    email = settings.demo_user_email.strip().lower()
    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        return
    demo_user = User(
        email=email,
        full_name=settings.demo_user_name,
        password_hash=hash_password(settings.demo_user_password),
        role="analyst",
        is_active=True,
        is_demo=True,
    )
    db.add(demo_user)
    db.commit()
    logger.info("Local demo user account initialized for email '%s' (DEMO_MODE=true).", email)


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    """Verify user credentials without leaking whether the email exists."""
    normalized = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized))
    if user is None or not user.is_active:
        # Constant-ish work on missing user to reduce timing side-channel.
        verify_password(password, hash_password("dummy-timing-password-guard!"))
        return None
    if not verify_password(password, user.password_hash):
        return None
    user.last_login_at = datetime.now(UTC)
    db.commit()
    db.refresh(user)
    return user


def revoke_token(db: Session, jti: str, exp_unix: int) -> None:
    """Persist a revoked JWT identifier so logged-out tokens cannot be reused."""
    if db.get(RevokedToken, jti) is not None:
        return
    db.add(
        RevokedToken(
            jti=jti,
            expires_at=datetime.fromtimestamp(exp_unix, tz=UTC),
        )
    )
    db.commit()


def is_token_revoked(db: Session, jti: str) -> bool:
    return db.get(RevokedToken, jti) is not None
