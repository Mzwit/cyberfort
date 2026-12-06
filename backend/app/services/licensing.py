"""Consumer licensing: licence keys, free trials and what a device is entitled to.

Entitlement states:
- managed:  enrolled with an enrolment token (organisation deployment); not subject to licensing.
- licensed: holds an active, unexpired licence.
- trial:    self-enrolled, trial not over.
- expired:  self-enrolled, trial over and no valid licence. Protection pauses and no content updates
            are served until a licence key is activated.
"""
from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import Device, Licence, Organisation

# Crockford base32 without I, L, O, U: unambiguous when read aloud or typed from an email.
_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_TRANSLATE = str.maketrans({"O": "0", "I": "1", "L": "1"})
KEY_GROUPS, GROUP_LEN = 5, 5  # 25 symbols = 125 bits


class LicenceError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


def generate_key() -> str:
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(KEY_GROUPS * GROUP_LEN))
    return "CF-" + "-".join(raw[i:i + GROUP_LEN] for i in range(0, len(raw), GROUP_LEN))


def normalise_key(key: str) -> str | None:
    """Uppercases, drops spaces/dashes and the CF prefix, maps look-alikes; None if it cannot be a key."""
    s = "".join(ch for ch in key.upper() if ch.isalnum())
    if s.startswith("CF") and len(s) == KEY_GROUPS * GROUP_LEN + 2:
        s = s[2:]
    s = s.translate(_TRANSLATE)
    if len(s) != KEY_GROUPS * GROUP_LEN or any(ch not in _ALPHABET for ch in s):
        return None
    return s


def key_hash(key: str) -> str:
    norm = normalise_key(key)
    if norm is None:
        raise LicenceError("malformed", "That is not a valid licence key")
    return hashlib.sha256(norm.encode()).hexdigest()


def consumer_org(db: Session) -> Organisation | None:
    slug = get_settings().consumer_org_slug
    if not slug:
        return None
    return db.scalar(select(Organisation).where(Organisation.slug == slug))


def create_licence(db: Session, *, organisation_id: uuid.UUID, seats: int = 1, plan: str = "personal",
                   expires_at: datetime | None, customer_email: str | None, provider: str = "manual",
                   provider_ref: str | None = None, provider_customer_id: str | None = None) -> tuple[Licence, str]:
    key = generate_key()
    lic = Licence(organisation_id=organisation_id, key_hash=key_hash(key), key_hint=key[-4:], plan=plan,
                  seats=seats, status="active", expires_at=expires_at,
                  customer_email=customer_email.lower() if customer_email else None, provider=provider,
                  provider_ref=provider_ref, provider_customer_id=provider_customer_id)
    db.add(lic)
    db.flush()
    return lic, key


def reissue_key(db: Session, lic: Licence) -> str:
    """Replaces the key (the old one stops working for new activations); devices already on it stay."""
    key = generate_key()
    lic.key_hash, lic.key_hint = key_hash(key), key[-4:]
    db.flush()
    return key


def licence_valid(lic: Licence | None, now: datetime) -> bool:
    return lic is not None and lic.status == "active" and (lic.expires_at is None or lic.expires_at > now)


@dataclass
class Entitlement:
    state: str
    trial_ends_at: datetime | None = None
    licence_expires_at: datetime | None = None
    licence_hint: str | None = None
    seats: int | None = None

    @property
    def protected(self) -> bool:
        return self.state != "expired"

    def as_dict(self) -> dict:
        return {"state": self.state, "protected": self.protected, "trial_ends_at": self.trial_ends_at,
                "licence_expires_at": self.licence_expires_at, "licence_hint": self.licence_hint,
                "seats": self.seats}


def entitlement(db: Session, device: Device, now: datetime | None = None) -> Entitlement:
    now = now or datetime.now(UTC)
    lic = db.get(Licence, device.licence_id) if device.licence_id else None
    if licence_valid(lic, now):
        return Entitlement("licensed", device.trial_ends_at, lic.expires_at, lic.key_hint, lic.seats)
    if device.trial_ends_at is None and lic is None:
        return Entitlement("managed")
    if device.trial_ends_at is not None and device.trial_ends_at > now:
        return Entitlement("trial", device.trial_ends_at)
    return Entitlement("expired", device.trial_ends_at, lic.expires_at if lic else None,
                       lic.key_hint if lic else None, lic.seats if lic else None)


def trial_end_for(db: Session, org_id: uuid.UUID, fingerprint: str, now: datetime) -> tuple[datetime, Licence | None]:
    """A reinstall on the same hardware keeps the original trial end (no fresh trial) and its licence."""
    prior = db.execute(select(Device.trial_ends_at, Device.licence_id).where(
        Device.organisation_id == org_id, Device.hardware_fingerprint == fingerprint,
        Device.trial_ends_at.is_not(None)).order_by(Device.enrolled_at)).all()
    if not prior:
        return now + timedelta(days=get_settings().trial_days), None
    trial_end = min(p.trial_ends_at for p in prior)
    lic = None
    for p in reversed(prior):
        if p.licence_id:
            cand = db.get(Licence, p.licence_id)
            if licence_valid(cand, now):
                lic = cand
                break
    return trial_end, lic


def activate(db: Session, device: Device, key: str, now: datetime | None = None) -> Licence:
    now = now or datetime.now(UTC)
    lic = db.scalar(select(Licence).where(Licence.key_hash == key_hash(key)).with_for_update())
    if lic is None or lic.organisation_id != device.organisation_id:
        raise LicenceError("unknown", "This licence key was not recognised")
    if lic.status != "active":
        raise LicenceError("revoked", "This licence key has been revoked")
    if lic.expires_at is not None and lic.expires_at <= now:
        raise LicenceError("expired", "This licence has expired")
    if device.licence_id == lic.id:
        return lic
    holders = db.scalars(select(Device).where(Device.licence_id == lic.id, Device.status == "active",
                                              Device.id != device.id).order_by(Device.last_seen_at)).all()
    # The same computer reinstalled: the old device record gives its seat to the new one.
    if device.hardware_fingerprint:
        for h in [h for h in holders if h.hardware_fingerprint == device.hardware_fingerprint]:
            h.licence_id = None
            holders.remove(h)
    stale_before = now - timedelta(days=get_settings().licence_stale_seat_days)
    while len(holders) >= lic.seats:
        oldest = holders[0]
        if oldest.last_seen_at is not None and oldest.last_seen_at > stale_before:
            raise LicenceError("seats_full", f"All {lic.seats} seat(s) of this licence are in use on other computers")
        oldest.licence_id = None
        holders.pop(0)
    device.licence_id = lic.id
    db.flush()
    return lic


def release_devices(db: Session, lic: Licence) -> int:
    res = db.execute(update(Device).where(Device.licence_id == lic.id).values(licence_id=None))
    return res.rowcount or 0
