"""Admin management of consumer licence keys (manual sales, support, refunds)."""
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from sqlalchemy import func, select

from app.api.deps import DB, client_ip, require
from app.core.rbac import Perm
from app.models import Device, Licence, User
from app.schemas.common import LicenceCreate, LicenceKeyOut, LicenceOut
from app.services import audit, licensing, mailer

router = APIRouter(prefix="/licences", tags=["licences"])


def _out(db, lic: Licence) -> LicenceOut:
    used = db.scalar(select(func.count()).select_from(Device).where(Device.licence_id == lic.id,
                                                                     Device.status == "active")) or 0
    return LicenceOut.model_validate(lic).model_copy(update={"devices_in_use": used})


def _get(db, user: User, licence_id: uuid.UUID) -> Licence:
    lic = db.get(Licence, licence_id)
    if lic is None or lic.organisation_id != user.organisation_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Licence not found")
    return lic


@router.get("", response_model=list[LicenceOut])
def list_licences(db: DB, user: User = require(Perm.LICENCES_MANAGE), email: str | None = None):
    q = select(Licence).where(Licence.organisation_id == user.organisation_id)
    if email:
        q = q.where(Licence.customer_email == email.lower())
    return [_out(db, lic) for lic in db.scalars(q.order_by(Licence.created_at.desc()).limit(500))]


def _email_key(background: BackgroundTasks, lic: Licence, key: str) -> bool:
    if not (lic.customer_email and mailer.configured()):
        return False
    from app.api.routes.billing import send_licence_email
    background.add_task(send_licence_email, lic.id, lic.customer_email, key)
    return True


@router.post("", response_model=LicenceKeyOut, status_code=201)
def create_licence(body: LicenceCreate, db: DB, request: Request, background: BackgroundTasks,
                   user: User = require(Perm.LICENCES_MANAGE)):
    expires = datetime.now(UTC) + timedelta(days=body.valid_days) if body.valid_days else None
    lic, key = licensing.create_licence(db, organisation_id=user.organisation_id, seats=body.seats,
                                        expires_at=expires, customer_email=body.customer_email)
    audit.record(db, action="licence.create", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, target_type="licence", target_id=lic.id, ip=client_ip(request),
                 details={"seats": body.seats, "valid_days": body.valid_days})
    db.commit()
    emailed = _email_key(background, lic, key) if body.send_email else False
    return LicenceKeyOut(licence=_out(db, lic), licence_key=key, emailed=emailed)


@router.post("/{licence_id}/reissue", response_model=LicenceKeyOut)
def reissue(licence_id: uuid.UUID, db: DB, request: Request, background: BackgroundTasks,
            send_email: bool = False, user: User = require(Perm.LICENCES_MANAGE)):
    """New key for a customer who lost theirs (the old key stops working for new activations)."""
    lic = _get(db, user, licence_id)
    key = licensing.reissue_key(db, lic)
    audit.record(db, action="licence.reissue", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, target_type="licence", target_id=lic.id, ip=client_ip(request))
    db.commit()
    emailed = _email_key(background, lic, key) if send_email else False
    return LicenceKeyOut(licence=_out(db, lic), licence_key=key, emailed=emailed)


@router.post("/{licence_id}/release-devices", response_model=LicenceOut)
def release_devices(licence_id: uuid.UUID, db: DB, request: Request, user: User = require(Perm.LICENCES_MANAGE)):
    lic = _get(db, user, licence_id)
    n = licensing.release_devices(db, lic)
    audit.record(db, action="licence.release_devices", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, target_type="licence", target_id=lic.id,
                 ip=client_ip(request), details={"released": n})
    db.commit()
    return _out(db, lic)


@router.post("/{licence_id}/revoke", response_model=LicenceOut)
def revoke(licence_id: uuid.UUID, db: DB, request: Request, user: User = require(Perm.LICENCES_MANAGE)):
    lic = _get(db, user, licence_id)
    if lic.status != "revoked":
        lic.status, lic.revoked_at = "revoked", datetime.now(UTC)
        licensing.release_devices(db, lic)
        audit.record(db, action="licence.revoke", actor_type="user", actor_id=user.id,
                     organisation_id=user.organisation_id, target_type="licence", target_id=lic.id,
                     ip=client_ip(request))
        db.commit()
    return _out(db, lic)
