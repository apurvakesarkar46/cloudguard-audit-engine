"""Pydantic schemas for authentication and user profile endpoints."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    """User registration request payload."""

    full_name: str = Field(min_length=2, max_length=120, examples=["Apurva Kesarkar"])
    email: EmailStr = Field(examples=["analyst@example.com"])
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        cleaned = " ".join(value.strip().split())
        if len(cleaned) < 2:
            raise ValueError("Full name must contain at least 2 characters.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class LoginRequest(BaseModel):
    """User login request payload."""

    email: EmailStr = Field(examples=["analyst@cloudguard.dev"])
    password: str = Field(min_length=1, max_length=128)
    remember_me: bool = False

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class ChangePasswordRequest(BaseModel):
    """Password change request for authenticated users."""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)


class UserResponse(BaseModel):
    """Public representation of a user account (never exposes password_hash)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    full_name: str
    role: str
    is_demo: bool
    created_at: datetime
    last_login_at: datetime | None = None


class AuthResponse(BaseModel):
    """Response returned on successful login or registration."""

    access_token: str
    token_type: str = "bearer"
    expires_at: int
    user: UserResponse


class DemoStatusResponse(BaseModel):
    """Indicates whether local demo mode is enabled for the login screen."""

    demo_mode: bool
    demo_email: str | None = None
    demo_password_hint: str | None = None
    notice: str | None = None
