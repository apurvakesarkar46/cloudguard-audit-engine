"""Password hashing, password policy validation, and HS256 JWT helpers.

Uses Python standard library primitives (`hashlib.scrypt`, `hmac`, `secrets`)
to avoid fragile native C-extension mismatches while maintaining strong
cryptographic properties:
- Passwords hashed with scrypt (N=16384, r=8, p=1) and per-user random salt.
- Constant-time comparisons (`hmac.compare_digest`).
- Standards-compliant HS256 JWT tokens with `sub`, `email`, `role`, `iat`, `exp`, `jti`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

# Password policy constants
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"\d")
_SPECIAL_RE = re.compile(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?`~]")


class TokenError(Exception):
    """Raised when a JWT token is invalid, malformed, or expired."""


def validate_password_strength(password: str) -> list[str]:
    """Return a list of violated password policy requirements (empty if strong)."""
    errors: list[str] = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.")
    if len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must not exceed {MAX_PASSWORD_LENGTH} characters.")
    if not _UPPER_RE.search(password):
        errors.append("Password must include at least one uppercase letter.")
    if not _LOWER_RE.search(password):
        errors.append("Password must include at least one lowercase letter.")
    if not _DIGIT_RE.search(password):
        errors.append("Password must include at least one digit.")
    if not _SPECIAL_RE.search(password):
        errors.append("Password must include at least one special character.")
    if any(ch.isspace() for ch in password):
        errors.append("Password must not contain whitespace.")
    return errors


def hash_password(password: str) -> str:
    """Hash a plaintext password using scrypt with a 16-byte random salt."""
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=64,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        scheme, n_str, r_str, p_str, salt_b64, dk_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n_str), int(r_str), int(p_str)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def create_access_token(
    *,
    subject: str,
    email: str,
    role: str,
    secret_key: str,
    expires_minutes: int = 60,
) -> tuple[str, str, int]:
    """Create a signed HS256 JWT.

    Returns (token, jti, expires_at_unix).
    """
    now = int(time.time())
    exp = now + int(expires_minutes * 60)
    jti = secrets.token_urlsafe(18)

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "email": email,
        "role": role,
        "iat": now,
        "exp": exp,
        "jti": jti,
    }

    header_seg = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_seg = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_seg}.{payload_seg}.{_b64url_encode(sig)}"
    return token, jti, exp


def decode_access_token(token: str, secret_key: str) -> dict[str, Any]:
    """Verify and decode an HS256 JWT token."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("Malformed authentication token.")

    header_seg, payload_seg, sig_seg = parts
    try:
        header = json.loads(_b64url_decode(header_seg).decode("utf-8"))
    except Exception as exc:
        raise TokenError("Invalid token header.") from exc

    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise TokenError("Unsupported token algorithm.")

    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_seg)
    except Exception as exc:
        raise TokenError("Invalid token signature encoding.") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise TokenError("Invalid token signature.")

    try:
        payload = json.loads(_b64url_decode(payload_seg).decode("utf-8"))
    except Exception as exc:
        raise TokenError("Invalid token payload.") from exc

    exp = payload.get("exp")
    if not isinstance(exp, int) or int(time.time()) >= exp:
        raise TokenError("Authentication token has expired.")

    for field in ("sub", "jti", "email", "role"):
        if not payload.get(field):
            raise TokenError("Token is missing required claims.")

    return payload


def stable_fingerprint(rule_id: str, provider: str, resource_id: str) -> str:
    """Compute a deterministic fingerprint for cross-scan finding comparison."""
    raw = f"{rule_id.strip().upper()}:{provider.strip().lower()}:{resource_id.strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
