from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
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

# Browser session mode. A client that sends `X-Cyberfort-Session: cookie` gets its refresh token only
# as an httpOnly, SameSite=Strict cookie scoped to /api/v1/auth, so page scripts (and an XSS bug)
# can never read it. Cookie-based refresh also requires that header: a cross-site form or image
# cannot set custom headers, which together with SameSite=Strict blocks CSRF on /auth/refresh.
SESSION_HEADER = "x-cyberfort-session"
REFRESH_COOKIE = "cf_refresh"
COOKIE_PATH = "/api/v1/auth"


def _cookie_mode(request: Request) -> bool:
    return request.headers.get(SESSION_HEADER, "").lower() == "cookie"


def _deliver(tokens: dict, request: Request, response: Response) -> dict:
    if not _cookie_mode(request):
        return tokens
    s = get_settings()
    response.set_cookie(
        REFRESH_COOKIE, tokens["refresh_token"], max_age=s.refresh_token_days * 86400, path=COOKIE_PATH,
        httponly=True, samesite="strict", secure=s.environment != "development",
    )
    response.headers["Cache-Control"] = "no-store"
    return {**tokens, "refresh_token": None}


def _clear_cookie(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(REFRESH_COOKIE, path=COOKIE_PATH, httponly=True, samesite="strict",
                           secure=s.environment != "development")


@router.post("/register", response_model=TokenPair, status_code=201,
             dependencies=[rate_limit("register", "rate_limit_login")])
def register(body: RegisterRequest, db: DB, request: Request, response: Response):
    """Self-service sign-up: creates a new organisation with the caller as its owner.
    Disabled in production unless CYBERFORT_ALLOW_SELF_REGISTRATION=true."""
    s = get_settings()
    allowed = s.allow_self_registration if s.allow_self_registration is not None else s.environment != "production"
    if not allowed:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Self-service registration is disabled on this server")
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
    return _deliver(tokens, request, response)


@router.post("/login", response_model=TokenPair, dependencies=[rate_limit("login", "rate_limit_login")])
def login(body: LoginRequest, db: DB, request: Request, response: Response):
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
    return _deliver(tokens, request, response)


@router.post("/refresh", response_model=TokenPair, dependencies=[rate_limit("refresh", "rate_limit_login")])
def refresh(request: Request, response: Response, db: DB, body: RefreshRequest | None = None):
    ip = client_ip(request)
    presented = body.refresh_token if body else None
    if presented is None and _cookie_mode(request):
        presented = request.cookies.get(REFRESH_COOKIE)
    if not presented:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    user, result = rotate_refresh(db, presented, ip)
    if user is None:
        if result == "reuse":
            audit.record(db, action="auth.refresh_reuse_detected", actor_type="system", outcome="failure", ip=ip)
        db.commit()
        if _cookie_mode(request):
            _clear_cookie(response)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token",
                                headers={"set-cookie": response.headers["set-cookie"]})
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    db.commit()
    return _deliver(result, request, response)


@router.post("/logout", status_code=204)
def logout(user: CurrentUser, db: DB, request: Request, response: Response):
    """Revokes every refresh token of the user (all sessions)."""
    revoke_all_for_user(db, user.id)
    _clear_cookie(response)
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
