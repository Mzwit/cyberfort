import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import get_db
from app.core.rbac import Perm, has_perm
from app.core.security import TokenError, decode_access_token
from app.models import Device, User
from app.services.auth import credential_epoch

bearer = HTTPBearer(auto_error=False)
DB = Annotated[Session, Depends(get_db)]

_UNAUTH = HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})


def client_ip(request: Request) -> str | None:
    if get_settings().trust_forwarded_for:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            # The trusted proxy appends the address it saw; earlier entries are client-supplied and spoofable.
            return fwd.split(",")[-1].strip()[:64]
    return request.client.host if request.client else None


def get_current_user(
    db: DB, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> User:
    if creds is None:
        raise _UNAUTH
    try:
        claims = decode_access_token(creds.credentials, "user_access")
        user_id = uuid.UUID(claims["sub"])
    except (TokenError, ValueError):
        raise _UNAUTH from None
    user = db.get(User, user_id)
    if user is None or not user.is_active or str(user.organisation_id) != claims["org"]:
        raise _UNAUTH
    # Tokens issued before a password change carry a stale credential epoch.
    if claims.get("pwc") != credential_epoch(user.password_changed_at):
        raise _UNAUTH
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require(perm: Perm):
    def _dep(user: CurrentUser) -> User:
        if not has_perm(user.role, perm):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Missing permission: {perm.value}")
        return user

    return Depends(_dep)


def get_current_device(
    db: DB, request: Request, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> Device:
    if creds is None:
        raise _UNAUTH
    try:
        claims = decode_access_token(creds.credentials, "device_access")
        device_id = uuid.UUID(claims["sub"])
    except (TokenError, ValueError):
        raise _UNAUTH from None
    device = db.get(Device, device_id)
    if device is None or device.status != "active" or str(device.organisation_id) != claims["org"]:
        raise _UNAUTH
    # A credential rotation invalidates outstanding device tokens.
    if claims.get("crt") != credential_epoch(device.credential_rotated_at):
        raise _UNAUTH
    return device


CurrentDevice = Annotated[Device, Depends(get_current_device)]


def rate_limit(scope: str, spec_attr: str):
    def _dep(request: Request) -> None:
        ip = client_ip(request) or "unknown"
        allowed, retry = ratelimit.check(scope, ip, getattr(get_settings(), spec_attr))
        if not allowed:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests", headers={"Retry-After": str(retry)}
            )

    return Depends(_dep)
