import re
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import create_access_token, hash_secret, new_secret
from app.models import RefreshToken, User


def credential_epoch(ts: datetime | None) -> int:
    """Microsecond epoch of the last credential change; embedded in tokens and compared on every request."""
    return int(ts.timestamp() * 1_000_000) if ts else 0


def validate_password_strength(password: str, email: str | None = None) -> None:
    """NIST SP 800-63B style: length over composition rules, reject obvious choices."""
    s = get_settings()
    problems = []
    if len(password) < s.password_min_length:
        problems.append(f"must be at least {s.password_min_length} characters")
    if len(set(password)) < 5:
        problems.append("is too repetitive")
    if email and email.split("@")[0].lower() in password.lower() and len(email.split("@")[0]) >= 4:
        problems.append("must not contain your email name")
    if password.lower() in {"password1234", "123456789012", "qwertyuiopas", "cyberfort1234"}:
        problems.append("is too common")
    if problems:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Password " + "; ".join(problems))


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:60] or "org"
    return f"{slug}-{uuid.uuid4().hex[:8]}"


def issue_tokens(db: Session, user: User, ip: str | None, family_id: uuid.UUID | None = None) -> dict:
    s = get_settings()
    access, ttl = create_access_token(
        subject=str(user.id), kind="user_access", org_id=str(user.organisation_id), extra={"role": user.role, "pwc": credential_epoch(user.password_changed_at)}
    )
    refresh = new_secret()
    db.add(RefreshToken(
        user_id=user.id,
        token_hash=hash_secret(refresh),
        family_id=family_id or uuid.uuid4(),
        expires_at=datetime.now(UTC) + timedelta(days=s.refresh_token_days),
        created_ip=ip,
    ))
    return {"access_token": access, "refresh_token": refresh, "token_type": "bearer", "expires_in": ttl}


def rotate_refresh(db: Session, presented: str, ip: str | None) -> tuple[User, dict] | tuple[None, str]:
    """Single-use refresh tokens. Presenting an already-used token revokes its whole family (theft signal)."""
    now = datetime.now(UTC)
    row = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == hash_secret(presented)).with_for_update()
    ).scalar_one_or_none()
    if row is None:
        return None, "unknown"
    if row.used_at is not None or row.revoked_at is not None:
        db.execute(
            update(RefreshToken).where(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        return None, "reuse"
    if row.expires_at <= now:
        return None, "expired"
    user = db.get(User, row.user_id)
    if user is None or not user.is_active:
        return None, "inactive"
    row.used_at = now
    return user, issue_tokens(db, user, ip, family_id=row.family_id)


def revoke_all_for_user(db: Session, user_id: uuid.UUID) -> None:
    db.execute(
        update(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
