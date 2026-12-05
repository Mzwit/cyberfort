from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from app.api.deps import DB, CurrentUser, client_ip, rate_limit
from app.core.config import get_settings
from app.core.security import hash_password, password_needs_rehash, verify_password
from app.models import Organisation, User
from app.schemas.common import (
    ChangePasswordRequest,
    LoginRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPair,
    UserOut,
)
from app.services import audit
from app.services.auth import (
    issue_tokens,
    revoke_all_for_user,
    rotate_refresh,
    slugify,
    validate_password_strength,
)

router = APIRouter(prefix="/auth", tags=["auth"])

_BAD_LOGIN = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")


@router.post("/register", response_model=TokenPair, status_code=201,
             dependencies=[rate_limit("register", "rate_limit_login")])
def register(body: RegisterRequest, db: DB, request: Request):
    """Self-service sign-up: creates a new organisation with the caller as its owner."""
    email = body.email.lower()
    validate_password_strength(body.password, email)
    if db.execute(select(User.id).where(User.email == email)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")
    org = Organisation(name=body.organisation_name, slug=slugify(body.organisation_name))
    db.add(org)
    db.flush()
    user = User(organisation_id=org.id, email=email, password_hash=hash_password(body.password),
                full_name=body.full_name, role="owner")
    db.add(user)
    db.flush()
    ip = client_ip(request)
    audit.record(db, action="auth.register", actor_type="user", actor_id=user.id, organisation_id=org.id,
                 target_type="organisation", target_id=org.id, ip=ip)
    tokens = issue_tokens(db, user, ip)
    db.commit()
    return tokens


@router.post("/login", response_model=TokenPair, dependencies=[rate_limit("login", "rate_limit_login")])
def login(body: LoginRequest, db: DB, request: Request):
    s = get_settings()
    email = body.email.lower()
    ip = client_ip(request)
    now = datetime.now(UTC)
    user = db.execute(select(User).where(User.email == email).with_for_update()).scalar_one_or_none()

    if user is not None and user.locked_until and user.locked_until > now:
        verify_password(body.password, None)  # keep timing uniform
        audit.record(db, action="auth.login", actor_type="user", actor_id=user.id,
                     organisation_id=user.organisation_id, outcome="failure", ip=ip, details={"reason": "locked"})
        db.commit()
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked after repeated failed sign-ins")

    ok = verify_password(body.password, user.password_hash if user else None)
    if user is None or not ok or not user.is_active:
        if user is not None:
            user.failed_login_count += 1
            details = {"reason": "bad_password" if not ok else "inactive"}
            if user.failed_login_count >= s.max_failed_logins:
                user.locked_until = now + timedelta(minutes=s.lockout_minutes)
                user.failed_login_count = 0
                details["locked"] = True
            audit.record(db, action="auth.login", actor_type="user", actor_id=user.id,
                         organisation_id=user.organisation_id, outcome="failure", ip=ip, details=details)
            db.commit()
        raise _BAD_LOGIN

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    audit.record(db, action="auth.login", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, ip=ip)
    tokens = issue_tokens(db, user, ip)
    db.commit()
    return tokens


@router.post("/refresh", response_model=TokenPair, dependencies=[rate_limit("refresh", "rate_limit_login")])
def refresh(body: RefreshRequest, db: DB, request: Request):
    ip = client_ip(request)
    user, result = rotate_refresh(db, body.refresh_token, ip)
    if user is None:
        if result == "reuse":
            audit.record(db, action="auth.refresh_reuse_detected", actor_type="system", outcome="failure", ip=ip)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    db.commit()
    return result


@router.post("/logout", status_code=204)
def logout(user: CurrentUser, db: DB, request: Request):
    """Revokes every refresh token of the user (all sessions)."""
    revoke_all_for_user(db, user.id)
    audit.record(db, action="auth.logout", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, ip=client_ip(request))
    db.commit()


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser):
    return user


@router.post("/change-password", status_code=204)
def change_password(body: ChangePasswordRequest, user: CurrentUser, db: DB, request: Request):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    validate_password_strength(body.new_password, user.email)
    user.password_hash = hash_password(body.new_password)
    user.password_changed_at = datetime.now(UTC)  # invalidates outstanding access tokens (see deps.py)
    revoke_all_for_user(db, user.id)
    audit.record(db, action="auth.change_password", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, ip=client_ip(request))
    db.commit()
