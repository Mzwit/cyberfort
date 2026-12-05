"""Password hashing, secret generation and JWT handling."""
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

# OWASP-recommended argon2id parameters (m=19 MiB, t=2, p=1) as a floor; we use 64 MiB / t=3.
_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=1)
# Pre-computed hash used to equalise timing when the user does not exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

TokenKind = Literal["user_access", "device_access"]


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def new_secret(nbytes: int = 32) -> str:
    """URL-safe random secret (256-bit by default) for refresh tokens, device credentials, enrolment tokens."""
    return secrets.token_urlsafe(nbytes)


def hash_secret(secret: str) -> str:
    """High-entropy secrets need no slow KDF; SHA-256 lets us index and look them up in constant time."""
    return hashlib.sha256(secret.encode()).hexdigest()


def secrets_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def create_access_token(*, subject: str, kind: TokenKind, org_id: str, extra: dict[str, Any] | None = None) -> tuple[str, int]:
    s = get_settings()
    minutes = s.user_access_token_minutes if kind == "user_access" else s.device_access_token_minutes
    now = datetime.now(UTC)
    payload = {
        "iss": s.jwt_issuer,
        "sub": subject,
        "typ": kind,
        "org": org_id,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
        "jti": uuid.uuid4().hex,
        **(extra or {}),
    }
    token = jwt.encode(payload, s.jwt_secret, algorithm="HS256", headers={"kid": s.jwt_key_id})
    return token, minutes * 60


class TokenError(Exception):
    pass


def decode_access_token(token: str, expected_kind: TokenKind) -> dict[str, Any]:
    s = get_settings()
    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.PyJWTError as e:
        raise TokenError("malformed token") from e
    keys = {s.jwt_key_id: s.jwt_secret, **s.jwt_previous_secrets}
    key = keys.get(kid)
    if key is None:
        raise TokenError("unknown signing key")
    try:
        claims = jwt.decode(
            token, key, algorithms=["HS256"], issuer=s.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "typ", "org", "iss"]},
        )
    except jwt.PyJWTError as e:
        raise TokenError(str(e)) from e
    if claims.get("typ") != expected_kind:
        raise TokenError("wrong token type")
    return claims
