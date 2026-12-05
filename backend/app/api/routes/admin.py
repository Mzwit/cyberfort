"""Management API used by the administration portal (user JWT + RBAC)."""
import base64
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func, select

from app.api.deps import DB, CurrentUser, client_ip, require
from app.core.config import get_settings
from app.core.rbac import Perm, can_assign_role
from app.core.security import hash_password, hash_secret, new_secret
from app.models import (
    AuditLog,
    DetectedThreat,
    Device,
    DeviceGroup,
    DevicePolicy,
    EnrollmentToken,
    InstalledSoftware,
    Notification,
    Organisation,
    ScanSession,
    SecurityEvent,
    User,
)
from app.schemas.common import (
    AuditOut,
    AuditVerifyOut,
    DeviceOut,
    DeviceUpdate,
    EnrollmentTokenCreate,
    EnrollmentTokenCreated,
    EnrollmentTokenOut,
    GroupCreate,
    GroupOut,
    NotificationOut,
    OrganisationOut,
    Page,
    PolicyCreate,
    PolicyOut,
    ScanSessionOut,
    SecurityEventOut,
    Severity,
    SoftwareOut,
    ThreatOut,
    ThreatStatusUpdate,
    UserCreate,
    UserOut,
    UserUpdate,
)
from app.services import audit
from app.services.auth import revoke_all_for_user, validate_password_strength

router = APIRouter(tags=["admin"])
Limit = Annotated[int, Query(ge=1, le=500)]
_SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _audit(db, user: User, request: Request, action: str, target_type: str | None = None, target_id=None, **details):
    audit.record(db, action=action, actor_type="user", actor_id=user.id, organisation_id=user.organisation_id,
                 target_type=target_type, target_id=target_id, ip=client_ip(request), details=details or None)


def _org_device(db, user: User, device_id: uuid.UUID) -> Device:
    d = db.get(Device, device_id)
    if d is None or d.organisation_id != user.organisation_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Device not found")
    return d


def _org_obj(db, model, obj_id, user: User):
    obj = db.get(model, obj_id) if obj_id else None
    if obj_id and (obj is None or obj.organisation_id != user.organisation_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{model.__name__} not found")
    return obj


def _cursor_encode(ts: datetime, id_) -> str:
    return base64.urlsafe_b64encode(json.dumps([ts.isoformat(), str(id_)]).encode()).decode()


def _cursor_decode(c: str) -> tuple[datetime, str]:
    try:
        ts, id_ = json.loads(base64.urlsafe_b64decode(c.encode()))
        return datetime.fromisoformat(ts), id_
    except (ValueError, TypeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid cursor") from None


# ---------------- organisation ----------------
@router.get("/organisation", response_model=OrganisationOut)
def get_org(user: CurrentUser, db: DB):
    return db.get(Organisation, user.organisation_id)


# ---------------- users ----------------
@router.get("/users", response_model=list[UserOut])
def list_users(db: DB, user: User = require(Perm.USERS_READ)):
    return db.execute(select(User).where(User.organisation_id == user.organisation_id).order_by(User.created_at)).scalars().all()


@router.post("/users", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, db: DB, request: Request, user: User = require(Perm.USERS_MANAGE)):
    if not can_assign_role(user.role, body.role):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot grant this role")
    email = body.email.lower()
    validate_password_strength(body.password, email)
    if db.execute(select(User.id).where(User.email == email)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")
    new = User(organisation_id=user.organisation_id, email=email, password_hash=hash_password(body.password),
               full_name=body.full_name, role=body.role)
    db.add(new)
    db.flush()
    _audit(db, user, request, "user.create", "user", new.id, role=body.role)
    db.commit()
    return new


@router.patch("/users/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, db: DB, request: Request,
                user: User = require(Perm.USERS_MANAGE)):
    target = _org_obj(db, User, user_id, user)
    if target.role == "owner" and user.role != "owner":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can modify owners")
    changes = body.model_dump(exclude_unset=True)
    if "role" in changes:
        if not can_assign_role(user.role, body.role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You cannot grant this role")
        if target.role == "owner" and body.role != "owner":
            owners = db.execute(select(func.count()).select_from(User).where(
                User.organisation_id == user.organisation_id, User.role == "owner", User.is_active)).scalar()
            if owners <= 1:
                raise HTTPException(status.HTTP_409_CONFLICT, "Organisation must keep at least one owner")
    if changes.get("is_active") is False and target.id == user.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot deactivate yourself")
    for k, v in changes.items():
        setattr(target, k, v)
    if changes.get("is_active") is False or "role" in changes:
        revoke_all_for_user(db, target.id)
        target.password_changed_at = datetime.now(UTC)  # also invalidates live access tokens
    _audit(db, user, request, "user.update", "user", target.id, changes=changes)
    db.commit()
    return target


# ---------------- enrolment tokens ----------------
@router.post("/enrollment-tokens", response_model=EnrollmentTokenCreated, status_code=201)
def create_enrollment_token(body: EnrollmentTokenCreate, db: DB, request: Request,
                            user: User = require(Perm.DEVICES_ENROLL)):
    if body.expires_in_hours > get_settings().enrollment_token_max_hours:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "expires_in_hours exceeds the allowed maximum")
    _org_obj(db, DeviceGroup, body.group_id, user)
    secret = "cfe_" + new_secret()
    tok = EnrollmentToken(organisation_id=user.organisation_id, token_hash=hash_secret(secret), label=body.label,
                          group_id=body.group_id, max_uses=body.max_uses, created_by=user.id,
                          expires_at=datetime.now(UTC) + timedelta(hours=body.expires_in_hours))
    db.add(tok)
    db.flush()
    _audit(db, user, request, "enrollment_token.create", "enrollment_token", tok.id, max_uses=body.max_uses)
    db.commit()
    return EnrollmentTokenCreated.model_validate({**EnrollmentTokenOut.model_validate(tok).model_dump(), "token": secret})


@router.get("/enrollment-tokens", response_model=list[EnrollmentTokenOut])
def list_enrollment_tokens(db: DB, user: User = require(Perm.DEVICES_ENROLL)):
    return db.execute(select(EnrollmentToken).where(EnrollmentToken.organisation_id == user.organisation_id)
                      .order_by(EnrollmentToken.created_at.desc())).scalars().all()


@router.delete("/enrollment-tokens/{token_id}", status_code=204)
def revoke_enrollment_token(token_id: uuid.UUID, db: DB, request: Request, user: User = require(Perm.DEVICES_ENROLL)):
    tok = _org_obj(db, EnrollmentToken, token_id, user)
    tok.revoked_at = tok.revoked_at or datetime.now(UTC)
    _audit(db, user, request, "enrollment_token.revoke", "enrollment_token", tok.id)
    db.commit()


# ---------------- devices ----------------
@router.get("/devices", response_model=list[DeviceOut])
def list_devices(db: DB, user: User = require(Perm.DEVICES_READ),
                 status_: Annotated[str | None, Query(alias="status")] = None,
                 group_id: uuid.UUID | None = None, limit: Limit = 100, offset: Annotated[int, Query(ge=0)] = 0):
    q = select(Device).where(Device.organisation_id == user.organisation_id)
    if status_:
        q = q.where(Device.status == status_)
    if group_id:
        q = q.where(Device.group_id == group_id)
    return db.execute(q.order_by(Device.enrolled_at.desc()).limit(limit).offset(offset)).scalars().all()


@router.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(device_id: uuid.UUID, db: DB, user: User = require(Perm.DEVICES_READ)):
    return _org_device(db, user, device_id)


@router.patch("/devices/{device_id}", response_model=DeviceOut)
def update_device(device_id: uuid.UUID, body: DeviceUpdate, db: DB, request: Request,
                  user: User = require(Perm.DEVICES_MANAGE)):
    d = _org_device(db, user, device_id)
    changes = body.model_dump(exclude_unset=True)
    if "group_id" in changes:
        _org_obj(db, DeviceGroup, body.group_id, user)
    if "policy_id" in changes:
        _org_obj(db, DevicePolicy, body.policy_id, user)
    for k, v in changes.items():
        setattr(d, k, v)
    _audit(db, user, request, "device.update", "device", d.id, changes={k: str(v) for k, v in changes.items()})
    db.commit()
    return d


@router.post("/devices/{device_id}/revoke", response_model=DeviceOut)
def revoke_device(device_id: uuid.UUID, db: DB, request: Request, user: User = require(Perm.DEVICES_MANAGE)):
    """Blocks the device's credential immediately; its history is kept for investigation."""
    d = _org_device(db, user, device_id)
    d.status = "revoked"
    d.revoked_at = datetime.now(UTC)
    _audit(db, user, request, "device.revoke", "device", d.id)
    db.commit()
    return d


@router.delete("/devices/{device_id}", status_code=204)
def delete_device(device_id: uuid.UUID, db: DB, request: Request, user: User = require(Perm.DEVICES_MANAGE),
                  confirm: Annotated[bool, Query(description="Must be true: deletes all of the device's data")] = False):
    d = _org_device(db, user, device_id)
    if not confirm:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Pass confirm=true to permanently delete this device and its data")
    _audit(db, user, request, "device.delete", "device", d.id, hostname=d.hostname)
    db.delete(d)
    db.commit()


@router.get("/devices/{device_id}/software", response_model=list[SoftwareOut])
def device_software(device_id: uuid.UUID, db: DB, user: User = require(Perm.DEVICES_READ)):
    _org_device(db, user, device_id)
    return db.execute(select(InstalledSoftware).where(InstalledSoftware.device_id == device_id)
                      .order_by(InstalledSoftware.name)).scalars().all()


@router.get("/devices/{device_id}/scans", response_model=list[ScanSessionOut])
def device_scans(device_id: uuid.UUID, db: DB, user: User = require(Perm.DEVICES_READ), limit: Limit = 50):
    _org_device(db, user, device_id)
    return db.execute(select(ScanSession).where(ScanSession.device_id == device_id)
                      .order_by(ScanSession.started_at.desc()).limit(limit)).scalars().all()


# ---------------- groups & policies ----------------
@router.post("/groups", response_model=GroupOut, status_code=201)
def create_group(body: GroupCreate, db: DB, request: Request, user: User = require(Perm.DEVICES_MANAGE)):
    _org_obj(db, DevicePolicy, body.policy_id, user)
    if db.execute(select(DeviceGroup.id).where(DeviceGroup.organisation_id == user.organisation_id,
                                               DeviceGroup.name == body.name)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Group name already exists")
    g = DeviceGroup(organisation_id=user.organisation_id, name=body.name, policy_id=body.policy_id)
    db.add(g)
    db.flush()
    _audit(db, user, request, "group.create", "device_group", g.id, name=body.name)
    db.commit()
    return g


@router.get("/groups", response_model=list[GroupOut])
def list_groups(db: DB, user: User = require(Perm.DEVICES_READ)):
    return db.execute(select(DeviceGroup).where(DeviceGroup.organisation_id == user.organisation_id)
                      .order_by(DeviceGroup.name)).scalars().all()


@router.post("/policies", response_model=PolicyOut, status_code=201)
def create_policy(body: PolicyCreate, db: DB, request: Request, user: User = require(Perm.POLICIES_MANAGE)):
    """Creates version N+1 of the named policy. Existing versions are never modified."""
    current = db.execute(select(func.max(DevicePolicy.version)).where(
        DevicePolicy.organisation_id == user.organisation_id, DevicePolicy.name == body.name)).scalar()
    p = DevicePolicy(organisation_id=user.organisation_id, name=body.name, version=(current or 0) + 1,
                     settings=body.settings.model_dump(mode="json"), created_by=user.id)
    db.add(p)
    db.flush()
    _audit(db, user, request, "policy.create", "device_policy", p.id, name=p.name, version=p.version)
    db.commit()
    return p


@router.get("/policies", response_model=list[PolicyOut])
def list_policies(db: DB, user: User = require(Perm.DEVICES_READ)):
    return db.execute(select(DevicePolicy).where(DevicePolicy.organisation_id == user.organisation_id)
                      .order_by(DevicePolicy.name, DevicePolicy.version.desc())).scalars().all()


# ---------------- threats & events ----------------
@router.get("/threats", response_model=list[ThreatOut])
def list_threats(db: DB, user: User = require(Perm.EVENTS_READ), device_id: uuid.UUID | None = None,
                 status_: Annotated[str | None, Query(alias="status")] = None, limit: Limit = 100):
    q = (select(DetectedThreat).join(Device, Device.id == DetectedThreat.device_id)
         .where(Device.organisation_id == user.organisation_id))
    if device_id:
        q = q.where(DetectedThreat.device_id == device_id)
    if status_:
        q = q.where(DetectedThreat.status == status_)
    return db.execute(q.order_by(DetectedThreat.detected_at.desc()).limit(limit)).scalars().all()


@router.patch("/threats/{threat_id}", response_model=ThreatOut)
def update_threat(threat_id: uuid.UUID, body: ThreatStatusUpdate, db: DB, request: Request,
                  user: User = require(Perm.THREATS_MANAGE)):
    """Analyst triage (e.g. mark a false positive as allowed). Device-side actions are delivered in Phase 3/4."""
    t = db.get(DetectedThreat, threat_id)
    if t is None or db.get(Device, t.device_id).organisation_id != user.organisation_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Threat not found")
    old = t.status
    t.status = body.status
    t.resolved_at = None if body.status == "active" else datetime.now(UTC)
    _audit(db, user, request, "threat.update_status", "detected_threat", t.id, old=old, new=body.status, note=body.note)
    db.commit()
    return t


@router.get("/events", response_model=Page[SecurityEventOut])
def list_events(db: DB, user: User = require(Perm.EVENTS_READ), device_id: uuid.UUID | None = None,
                min_severity: Severity | None = None, event_type: str | None = None,
                since: datetime | None = None, cursor: str | None = None, limit: Limit = 100):
    """Keyset-paginated (occurred_at DESC, id DESC) so deep pages stay fast on large tables."""
    q = select(SecurityEvent).where(SecurityEvent.organisation_id == user.organisation_id)
    if device_id:
        q = q.where(SecurityEvent.device_id == device_id)
    if min_severity:
        q = q.where(SecurityEvent.severity.in_(_SEV_ORDER[_SEV_ORDER.index(min_severity):]))
    if event_type:
        q = q.where(SecurityEvent.event_type == event_type)
    if since:
        q = q.where(SecurityEvent.occurred_at >= since)
    if cursor:
        ts, id_ = _cursor_decode(cursor)
        q = q.where((SecurityEvent.occurred_at < ts) | ((SecurityEvent.occurred_at == ts) & (SecurityEvent.id < int(id_))))
    rows = db.execute(q.order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.id.desc()).limit(limit + 1)).scalars().all()
    nxt = _cursor_encode(rows[limit - 1].occurred_at, rows[limit - 1].id) if len(rows) > limit else None
    return Page[SecurityEventOut](items=rows[:limit], next_cursor=nxt)


# ---------------- notifications ----------------
@router.get("/notifications", response_model=list[NotificationOut])
def list_notifications(db: DB, user: User = require(Perm.NOTIFICATIONS_READ), unread: bool = False, limit: Limit = 100):
    q = select(Notification).where(Notification.organisation_id == user.organisation_id,
                                   (Notification.user_id.is_(None)) | (Notification.user_id == user.id))
    if unread:
        q = q.where(Notification.read_at.is_(None))
    return db.execute(q.order_by(Notification.created_at.desc()).limit(limit)).scalars().all()


@router.post("/notifications/{notification_id}/read", response_model=NotificationOut)
def mark_read(notification_id: uuid.UUID, db: DB, user: User = require(Perm.NOTIFICATIONS_READ)):
    n = _org_obj(db, Notification, notification_id, user)
    if n.user_id not in (None, user.id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Notification not found")
    n.read_at = n.read_at or datetime.now(UTC)
    db.commit()
    return n


# ---------------- audit ----------------
@router.get("/audit-logs", response_model=list[AuditOut])
def list_audit(db: DB, user: User = require(Perm.AUDIT_READ), action: str | None = None,
               before_id: int | None = None, limit: Limit = 100):
    q = select(AuditLog).where(AuditLog.organisation_id == user.organisation_id)
    if action:
        q = q.where(AuditLog.action == action)
    if before_id:
        q = q.where(AuditLog.id < before_id)
    return db.execute(q.order_by(AuditLog.id.desc()).limit(limit)).scalars().all()


@router.get("/audit-logs/verify", response_model=AuditVerifyOut)
def verify_audit(db: DB, user: User = require(Perm.ORG_MANAGE)):
    """Verifies the platform-wide hash chain (owners only; result contains no other tenant's data)."""
    return audit.verify_chain(db)
