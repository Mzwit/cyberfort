"""Software inventory normalisation and snapshot replacement."""
import hashlib
import re
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models import InstalledSoftware
from app.schemas.common import SoftwareItem

_VENDOR_SUFFIX = re.compile(r"[,.]?\s+(inc|incorporated|corp|corporation|ltd|limited|llc|gmbh|co|company|s\.?a\.?)\.?$")
_PAREN = re.compile(r"\s*\([^)]*\)")
_TRAILING_VERSION = re.compile(r"\s+v?\d+(\.\d+)+.*$")


def normalize_vendor(vendor: str | None) -> str | None:
    if not vendor:
        return None
    v = vendor.strip().lower()
    for _ in range(2):
        v = _VENDOR_SUFFIX.sub("", v).strip()
    return re.sub(r"\s+", " ", v) or None


def normalize_product(name: str) -> str:
    p = _PAREN.sub("", name.strip().lower())
    p = _TRAILING_VERSION.sub("", p)
    return re.sub(r"\s+", " ", p).strip() or name.strip().lower()


def software_key(item: SoftwareItem) -> str:
    raw = "\x1f".join([(item.vendor or "").lower(), item.name.lower(), item.version or "", item.package_id or ""])
    return hashlib.sha256(raw.encode()).hexdigest()


def replace_snapshot(db: Session, device_id, items: list[SoftwareItem]) -> dict[str, int]:
    now = datetime.now(UTC)
    incoming: dict[str, SoftwareItem] = {}
    for it in items:
        incoming[software_key(it)] = it  # de-duplicate within upload
    existing = {
        row.software_key: row
        for row in db.execute(select(InstalledSoftware).where(InstalledSoftware.device_id == device_id)).scalars()
    }
    added = updated = 0
    for key, it in incoming.items():
        row = existing.get(key)
        if row is None:
            db.add(InstalledSoftware(
                device_id=device_id, software_key=key, name=it.name, vendor=it.vendor, version=it.version,
                package_id=it.package_id, install_source=it.install_source, cpe23=it.cpe23,
                normalized_vendor=normalize_vendor(it.vendor), normalized_product=normalize_product(it.name),
                first_seen_at=now, last_seen_at=now,
            ))
            added += 1
        else:
            row.last_seen_at = now
            row.install_source = it.install_source
            row.cpe23 = it.cpe23
            updated += 1
    gone = [k for k in existing if k not in incoming]
    if gone:
        db.execute(delete(InstalledSoftware).where(
            InstalledSoftware.device_id == device_id, InstalledSoftware.software_key.in_(gone)
        ))
    return {"total": len(incoming), "added": added, "updated": updated, "removed": len(gone)}
