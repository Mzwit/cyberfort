"""Verification and publishing of signed content packages (format of engines/scan-core/src/signed.rs).

The backend never signs: packages are produced by the offline pipeline (`cfscan sign`, key in an
HSM/KMS). Publishing verifies the envelope against the configured public keys and enforces
monotonic versions per (component, channel) before an agent can ever see it.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import UpdatePackage

DOMAIN = b"CYBERFORT-PKG-v1\x00"


class PackageRejected(Exception):
    pass


@dataclass
class VerifiedPackage:
    key_id: str
    manifest: dict
    content: str
    sha256: str
    size: int
    signature: str


def verify(data: bytes, public_keys: dict[str, str], now: datetime | None = None) -> VerifiedPackage:
    try:
        env = json.loads(data)
        payload = base64.b64decode(env["payload"], validate=True)
        sig = base64.b64decode(env["signature"], validate=True)
    except (ValueError, KeyError, TypeError) as e:
        raise PackageRejected(f"malformed envelope: {e}") from e
    if env.get("format") != 1:
        raise PackageRejected("unsupported envelope format")
    key_hex = public_keys.get(env.get("key_id", ""))
    if key_hex is None:
        raise PackageRejected(f"unknown signing key {env.get('key_id')!r}")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex)).verify(sig, DOMAIN + payload)
    except (InvalidSignature, ValueError) as e:
        raise PackageRejected("signature does not match") from e
    p = json.loads(payload)
    m, content = p["manifest"], p["content"]
    if hashlib.sha256(content.encode()).hexdigest() != m["content_sha256"]:
        raise PackageRejected("content hash does not match manifest")
    expires = datetime.fromisoformat(m["expires_at"].replace("Z", "+00:00"))
    if expires <= (now or datetime.now(UTC)):
        raise PackageRejected("package has already expired")
    return VerifiedPackage(env["key_id"], m, content, hashlib.sha256(data).hexdigest(), len(data), env["signature"])


def register(db: Session, pkg: VerifiedPackage, artifact_url: str, platform: str | None, rollout_percent: int) -> UpdatePackage:
    m = pkg.manifest
    latest = db.scalar(select(func.max(UpdatePackage.version)).where(
        UpdatePackage.component == m["component"], UpdatePackage.channel == m["channel"]))
    if latest is not None and m["version"] <= latest:
        raise PackageRejected(f"version {m['version']} is not newer than published {latest} (anti-rollback)")
    if not artifact_url.startswith("https://"):
        raise PackageRejected("artifact URL must be https")
    model = None
    if m["component"] == "ml_model":
        from app.services.model_registry import ModelRegistryError, require_approved_for_release
        try:
            model = require_approved_for_release(db, m["content_sha256"])
        except ModelRegistryError as e:
            raise PackageRejected(str(e)) from e
    row = UpdatePackage(component=m["component"], channel=m["channel"], platform=platform, version=m["version"],
                        artifact_url=artifact_url, sha256=pkg.sha256, size_bytes=pkg.size,
                        manifest_signature=pkg.signature, signing_key_id=pkg.key_id,
                        rollout_percent=rollout_percent, status="released" if rollout_percent > 0 else "staged",
                        released_at=datetime.now(UTC) if rollout_percent > 0 else None)
    db.add(row)
    db.flush()
    if model is not None:
        model.status = "released"
        model.update_package_id = row.id
        db.flush()
    return row


def in_rollout(device_id, package: UpdatePackage) -> bool:
    """Deterministic staged rollout: a device is in the first N percent of a stable hash bucket."""
    bucket = int(hashlib.sha256(f"{package.id}:{device_id}".encode()).hexdigest()[:8], 16) % 100
    return bucket < package.rollout_percent


def android_rules_content(db: Session) -> str:
    """Content for the Android `cve_rules` package (parsed by io.cyberfort.core.device.BulletinMatcher)."""
    from app.models import CveAffectedProduct, CveRecord
    rows = db.execute(select(CveAffectedProduct, CveRecord.severity).join(CveRecord)
                      .where(CveAffectedProduct.ecosystem == "Android").order_by(CveAffectedProduct.cve_id)).all()
    merged: dict[tuple, dict] = {}
    for r, sev in rows:
        key = (r.cve_id, r.version_end_excluding, None if r.vendor == "android" else r.vendor, r.product)
        e = merged.setdefault(key, {"cve": r.cve_id, "severity": (r.config_node or {}).get("severity") or sev or "unknown",
                                    "patch_level": r.version_end_excluding, "affected_versions": [],
                                    "vendor": None if r.vendor == "android" else r.vendor, "component": r.product})
        if r.version_exact:
            e["affected_versions"].append(r.version_exact)
    return json.dumps({"format": 1, "entries": sorted(merged.values(), key=lambda e: (e["patch_level"], e["cve"]))},
                      separators=(",", ":"))
