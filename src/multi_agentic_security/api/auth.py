"""Local authentication, password hashing, validation, and session token helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from typing import Optional

SESSION_COOKIE_NAME = "mas_session"
SESSION_TTL_SECONDS = 24 * 60 * 60          # 24 hours
REMEMBER_ME_TTL_SECONDS = 30 * 24 * 60 * 60  # 30 days

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 32 * 1024 * 1024


class AuthValidationError(ValueError):
    """Raised when signup, login, or profile inputs fail validation."""


class AuthenticationError(Exception):
    """Raised when credentials or sessions are missing, expired, or invalid."""


class ForbiddenError(Exception):
    """Raised when an authenticated user attempts to access another user's resource."""


class ConflictError(Exception):
    """Raised when creating an account with an already registered email."""


def normalize_email(raw: str) -> str:
    if not isinstance(raw, str):
        raise AuthValidationError("Email address is required.")
    email = raw.strip().lower()
    if not email or len(email) > 254 or not _EMAIL_RE.fullmatch(email):
        raise AuthValidationError("Enter a valid email address.")
    return email


def validate_full_name(raw: str) -> str:
    if not isinstance(raw, str):
        raise AuthValidationError("Full name is required.")
    name = " ".join(raw.strip().split())
    if len(name) < 2 or len(name) > 80:
        raise AuthValidationError("Full name must be between 2 and 80 characters.")
    return name


def validate_password_strength(password: str, confirm_password: Optional[str] = None) -> str:
    if not isinstance(password, str) or not password:
        raise AuthValidationError("Password is required.")
    if len(password) < 8 or len(password) > 128:
        raise AuthValidationError("Password must be between 8 and 128 characters.")
    if not any(c.islower() for c in password):
        raise AuthValidationError("Password must include at least one lowercase letter.")
    if not any(c.isupper() for c in password):
        raise AuthValidationError("Password must include at least one uppercase letter.")
    if not any(c.isdigit() for c in password):
        raise AuthValidationError("Password must include at least one number.")
    if confirm_password is not None and password != confirm_password:
        raise AuthValidationError("Passwords do not match.")
    return password


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )
    return (
        f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, encoded: str) -> bool:
    if not password or not isinstance(encoded, str):
        return False
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"))
        expected = base64.b64decode(parts[5].encode("ascii"))
        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
    except Exception:
        return False
    return hmac.compare_digest(candidate, expected)


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
