"""Endpoints called by CYBERFORT agents (Windows service / Android app) using device credentials."""
import logging
import time
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.dialects.postgresql import insert

from app.api.deps import DB, CurrentDevice, client_ip, rate_limit
from app.intel import matcher
from app.core.config import get_settings
from app.core.security import create_access_token, hash_secret, new_secret, secrets_equal
from app.models import (
    DetectedThreat,
    Device,
    DeviceGroup,
    DevicePlatform,
    DevicePolicy,
    EnrollmentToken,
    NetworkEvent,
    Notification,
    ScanResult,
    ScanSession,
    SecurityEvent,
)
from app.schemas.common import (
    ConsumerEnrollRequest,
    DeviceBindKeyRequest,
    DeviceBindKeyResponse,
    DeviceEnrollRequest,
    DeviceEnrollResponse,
    DeviceTokenRequest,
    DeviceTokenResponse,
    EntitlementOut,
    EventBatch,
    HeartbeatRequest,
    HeartbeatResponse,
    IngestResult,
    IntegrityChallengeOut,
    IntegrityVerdictIn,
    IntegrityVerdictOut,
    InventoryResult,
    InventoryUpload,
    LicenceActivateRequest,
    NetworkEventBatch,
    PolicyOut,
    ScanReport,
    ScanSessionOut,
)
from app.services import audit, device_binding, licensing
from app.services.auth import credential_epoch
from app.services.inventory import replace_snapshot

log = logging.getLogger(__name__)
router = APIRouter(prefix="/agent", tags=["agent"])
_NOTIFY_SEVERITIES = {"high", "critical"}


def _device_token(device: Device) -> dict:
    token, ttl = create_access_token(
        subject=str(device.id), kind="device_access", org_id=str(device.organisation_id),
        extra={"crt": credential_epoch(device.credential_rotated_at)},
    )
    return {"access_token": token, "token_type": "bearer", "expires_in": ttl}


@router.post("/enroll", response_model=DeviceEnrollResponse, status_code=201,
             dependencies=[rate_limit("enroll", "rate_limit_enroll")])
def enroll(body: DeviceEnrollRequest, db: DB, request: Request):
    ip = client_ip(request)
    now = datetime.now(UTC)
    tok = db.execute(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == hash_secret(body.enrollment_token))
        .with_for_update()
    ).scalar_one_or_none()
    if tok is None or tok.revoked_at or tok.expires_at <= now or tok.use_count >= tok.max_uses:
        if tok is not None:
            audit.record(db, action="device.enroll", actor_type="system", organisation_id=tok.organisation_id,
                         target_type="enrollment_token", target_id=tok.id, outcome="failure", ip=ip,
                         details={"reason": "token_unusable"})
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Enrolment token is invalid, expired or used up")
    settings = get_settings()
    binding_key = None
    if body.device_public_key is not None:
        try:
            binding_key = device_binding.normalise_public_key(body.device_public_key)
        except device_binding.BindingError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"device_public_key rejected: {exc.reason}") from exc
    elif settings.device_binding_required:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            "This deployment requires a device-bound key (device_public_key)")
    platform = db.execute(select(DevicePlatform).where(DevicePlatform.code == body.platform)).scalar_one()
    secret = new_secret()
    device = Device(
        organisation_id=tok.organisation_id, platform_id=platform.id, group_id=tok.group_id,
        hostname=body.hostname, os_name=body.os_name, os_version=body.os_version, os_build=body.os_build,
        architecture=body.architecture, agent_version=body.agent_version,
        hardware_fingerprint=body.hardware_fingerprint, credential_hash=hash_secret(secret), status="active",
        last_seen_at=now, last_ip=ip, binding_public_key=binding_key,
    )
    db.add(device)
    tok.use_count += 1
    db.flush()
    audit.record(db, action="device.enroll", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, target_type="device", target_id=device.id, ip=ip,
                 details={"platform": body.platform, "hostname": body.hostname, "enrollment_token_id": str(tok.id),
                          "key_bound": binding_key is not None})
    db.commit()
    return DeviceEnrollResponse(device_id=device.id, device_secret=secret, organisation_id=device.organisation_id)


@router.post("/enroll-consumer", response_model=DeviceEnrollResponse, status_code=201,
             dependencies=[rate_limit("consumer_enroll", "rate_limit_consumer_enroll")])
def enroll_consumer(body: ConsumerEnrollRequest, db: DB, request: Request):
    """Self-enrolment for the public download: no enrolment token, starts the free trial. Enabled only
    when CYBERFORT_CONSUMER_ORG_SLUG names an organisation."""
    org = licensing.consumer_org(db)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Self-enrolment is not enabled on this server")
    binding_key = None
    if body.device_public_key is not None:
        try:
            binding_key = device_binding.normalise_public_key(body.device_public_key)
        except device_binding.BindingError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"device_public_key rejected: {exc.reason}") from exc
    elif get_settings().device_binding_required:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            "This deployment requires a device-bound key (device_public_key)")
    now = datetime.now(UTC)
    ip = client_ip(request)
    trial_end, lic = licensing.trial_end_for(db, org.id, body.hardware_fingerprint, now)
    platform = db.execute(select(DevicePlatform).where(DevicePlatform.code == body.platform)).scalar_one()
    secret = new_secret()
    device = Device(
        organisation_id=org.id, platform_id=platform.id, hostname=body.hostname, os_name=body.os_name,
        os_version=body.os_version, os_build=body.os_build, architecture=body.architecture,
        agent_version=body.agent_version, hardware_fingerprint=body.hardware_fingerprint,
        credential_hash=hash_secret(secret), status="active", last_seen_at=now, last_ip=ip,
        binding_public_key=binding_key, trial_ends_at=trial_end,
    )
    db.add(device)
    db.flush()
    if lic is not None:
        # Reinstall on a computer that already had a licence: move it to this device record.
        for old in db.scalars(select(Device).where(Device.licence_id == lic.id,
                                                   Device.hardware_fingerprint == body.hardware_fingerprint)):
            old.licence_id = None
        device.licence_id = lic.id
    audit.record(db, action="device.enroll_consumer", actor_type="device", actor_id=device.id,
                 organisation_id=org.id, target_type="device", target_id=device.id, ip=ip,
                 details={"platform": body.platform, "hostname": body.hostname, "trial_ends_at": trial_end.isoformat(),
                          "licence_carried": lic is not None, "key_bound": binding_key is not None})
    db.commit()
    return DeviceEnrollResponse(device_id=device.id, device_secret=secret, organisation_id=org.id)


@router.get("/entitlement", response_model=EntitlementOut)
def get_entitlement(device: CurrentDevice, db: DB):
    return EntitlementOut(**licensing.entitlement(db, device).as_dict())


@router.post("/licence", response_model=EntitlementOut,
             dependencies=[rate_limit("licence_activate", "rate_limit_licence_activate")])
def activate_licence(body: LicenceActivateRequest, device: CurrentDevice, db: DB, request: Request):
    try:
        lic = licensing.activate(db, device, body.licence_key)
    except licensing.LicenceError as exc:
        db.rollback()
        audit.record(db, action="licence.activate", actor_type="device", actor_id=device.id,
                     organisation_id=device.organisation_id, target_type="device", target_id=device.id,
                     outcome="failure", ip=client_ip(request), details={"reason": exc.code})
        db.commit()
        code = status.HTTP_409_CONFLICT if exc.code == "seats_full" else status.HTTP_422_UNPROCESSABLE_CONTENT
        raise HTTPException(code, exc.message) from None
    audit.record(db, action="licence.activate", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, target_type="licence", target_id=lic.id,
                 ip=client_ip(request), details={"device_id": str(device.id)})
    db.commit()
    return EntitlementOut(**licensing.entitlement(db, device).as_dict())


@router.post("/token", response_model=DeviceTokenResponse,
             dependencies=[rate_limit("device_token", "rate_limit_device_token")])
def device_token(body: DeviceTokenRequest, db: DB, request: Request):
    device = db.get(Device, body.device_id)
    presented = hash_secret(body.device_secret)
    if device is None or not secrets_equal(presented, device.credential_hash) or device.status != "active":
        if device is not None:
            audit.record(db, action="device.token", actor_type="device", actor_id=device.id,
                         organisation_id=device.organisation_id, outcome="failure", ip=client_ip(request),
                         details={"reason": "bad_secret" if device.status == "active" else device.status})
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid device credentials")
    if device.binding_public_key is None and get_settings().device_binding_required:
        _token_failure(db, device, request, "key_binding_required")
    if device.binding_public_key is not None:
        if body.proof is None:
            _token_failure(db, device, request, "proof_missing")
        try:
            _check_proof(device, device.binding_public_key, body.proof)
        except device_binding.BindingError as exc:
            _token_failure(db, device, request, exc.reason)
        db.commit()
    return _device_token(device)


def _check_proof(device: Device, spki_b64: str, proof) -> None:
    device_binding.verify_proof(
        spki_b64=spki_b64, device_id=str(device.id), timestamp_ms=proof.timestamp_ms,
        signature_b64=proof.signature, now_ms=int(time.time() * 1000), last_ms=device.binding_last_proof_ms,
        max_skew_s=get_settings().device_proof_max_skew_seconds,
    )
    device.binding_last_proof_ms = proof.timestamp_ms


def _token_failure(db, device: Device, request: Request, reason: str):
    audit.record(db, action="device.token", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, outcome="failure", ip=client_ip(request),
                 details={"reason": reason})
    db.commit()
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid device credentials")


@router.post("/bind-key", response_model=DeviceBindKeyResponse)
def bind_key(body: DeviceBindKeyRequest, device: CurrentDevice, db: DB, request: Request):
    """Bind an existing (unbound) device to a hardware key. A bound key cannot be replaced by the agent;
    an administrator revokes the device and it re-enrols."""
    if device.binding_public_key is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Device already has a bound key")
    try:
        key = device_binding.normalise_public_key(body.device_public_key)
        _check_proof(device, key, body.proof)
    except device_binding.BindingError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Key binding rejected: {exc.reason}") from exc
    device.binding_public_key = key
    audit.record(db, action="device.bind_key", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, target_type="device", target_id=device.id,
                 ip=client_ip(request))
    db.commit()
    return DeviceBindKeyResponse(bound=True)


@router.post("/rotate-credential", response_model=DeviceEnrollResponse)
def rotate_credential(device: CurrentDevice, db: DB, request: Request):
    """Issue a new device secret; the old secret and all outstanding device tokens stop working."""
    secret = new_secret()
    device.credential_hash = hash_secret(secret)
    device.credential_rotated_at = datetime.now(UTC)
    audit.record(db, action="device.rotate_credential", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, target_type="device", target_id=device.id,
                 ip=client_ip(request))
    db.commit()
    return DeviceEnrollResponse(device_id=device.id, device_secret=secret, organisation_id=device.organisation_id)


def _effective_policy(db, device: Device) -> DevicePolicy | None:
    policy_id = device.policy_id
    if policy_id is None and device.group_id:
        group = db.get(DeviceGroup, device.group_id)
        policy_id = group.policy_id if group else None
    return db.get(DevicePolicy, policy_id) if policy_id else None


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(body: HeartbeatRequest, device: CurrentDevice, db: DB, request: Request):
    device.last_seen_at = datetime.now(UTC)
    device.last_ip = client_ip(request)
    device.agent_version = body.agent_version
    if body.os_version:
        device.os_version = body.os_version
    if body.os_build:
        device.os_build = body.os_build
    if body.protection is not None:
        state = body.protection.model_dump(mode="json", exclude_none=True)
        verified = (device.security_state or {}).get("play_integrity")
        if verified:
            # A server-verified Play Integrity verdict outranks what the agent says about itself.
            state["play_integrity"] = verified
            state["device_integrity"] = verified["device_integrity"]
        device.security_state = state
    policy = _effective_policy(db, device)
    ent = licensing.entitlement(db, device)
    db.commit()
    return HeartbeatResponse(server_time=datetime.now(UTC), policy_id=policy.id if policy else None,
                             policy_version=policy.version if policy else None,
                             entitlement=EntitlementOut(**ent.as_dict()))


@router.get("/policy", response_model=PolicyOut | None)
def get_policy(device: CurrentDevice, db: DB):
    return _effective_policy(db, device)


@router.put("/inventory", response_model=InventoryResult)
def upload_inventory(body: InventoryUpload, device: CurrentDevice, db: DB):
    if len(body.items) > get_settings().max_inventory_items:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Too many inventory items")
    result = replace_snapshot(db, device.id, body.items)
    db.commit()
    # Vulnerability scan: match the new inventory (and OS build) against the CVE database straight away,
    # so the app can show results without waiting for the scheduled re-match. A failure here must not
    # lose the inventory, which is already stored; the scheduled match retries.
    try:
        matcher.assess_device(db, device)
        db.commit()
    except SQLAlchemyError:
        db.rollback()
        log.exception("vulnerability matching after inventory upload failed for device %s", device.id)
    return result


@router.post("/events", response_model=IngestResult)
def ingest_events(body: EventBatch, device: CurrentDevice, db: DB):
    """Idempotent batch ingest: re-sending the same client_event_id is counted as a duplicate, not stored twice."""
    if len(body.events) > get_settings().max_events_per_batch:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Batch too large")
    rows = [{**e.model_dump(), "organisation_id": device.organisation_id, "device_id": device.id}
            for e in body.events]
    stmt = insert(SecurityEvent).values(rows).on_conflict_do_nothing(
        index_elements=["device_id", "client_event_id"]
    ).returning(SecurityEvent.severity, SecurityEvent.summary, SecurityEvent.event_type)
    inserted = db.execute(stmt).all()
    for sev, summary, etype in inserted:
        if sev in _NOTIFY_SEVERITIES:
            db.add(Notification(organisation_id=device.organisation_id, device_id=device.id, severity=sev,
                                title=f"{device.hostname}: {etype}", body=summary))
    db.commit()
    return IngestResult(accepted=len(inserted), duplicates=len(rows) - len(inserted))


@router.post("/network-events", response_model=IngestResult)
def ingest_network_events(body: NetworkEventBatch, device: CurrentDevice, db: DB):
    if len(body.events) > get_settings().max_events_per_batch:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Batch too large")
    rows = [{**e.model_dump(), "device_id": device.id} for e in body.events]
    stmt = insert(NetworkEvent).values(rows).on_conflict_do_nothing(
        index_elements=["device_id", "client_event_id"]
    ).returning(NetworkEvent.id)
    inserted = db.execute(stmt).all()
    db.commit()
    return IngestResult(accepted=len(inserted), duplicates=len(rows) - len(inserted))


@router.post("/scans", response_model=ScanSessionOut, status_code=201)
def report_scan(body: ScanReport, device: CurrentDevice, db: DB):
    """Store a completed scan reported by the agent's local engine. The server never invents results."""
    if body.finished_at < body.started_at:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "finished_at is before started_at")
    existing = db.execute(select(ScanSession).where(
        ScanSession.device_id == device.id, ScanSession.client_scan_id == body.client_scan_id
    )).scalar_one_or_none()
    if existing is not None:
        return existing  # idempotent retry
    threats = [r for r in body.results if r.threat is not None]
    session = ScanSession(
        device_id=device.id, client_scan_id=body.client_scan_id, scan_type=body.scan_type, status=body.status,
        started_at=body.started_at, finished_at=body.finished_at, objects_scanned=body.objects_scanned,
        threats_found=len(threats), engine_version=body.engine_version,
        signature_version=body.signature_version, error=body.error,
    )
    db.add(session)
    db.flush()
    for r in body.results:
        res = ScanResult(scan_session_id=session.id, object_path=r.object_path, sha256=r.sha256, verdict=r.verdict,
                         detection_method=r.detection_method, threat_name=r.threat_name, confidence=r.confidence,
                         explanation=r.explanation, details=r.details)
        db.add(res)
        if r.threat is not None:
            db.flush()
            t = r.threat
            status_map = {"quarantined": "quarantined", "removed": "removed", "blocked": "active", "none": "active"}
            db.add(DetectedThreat(
                device_id=device.id, scan_result_id=res.id, threat_name=t.threat_name, family=t.family,
                category=t.category, severity=t.severity, detection_method=t.detection_method,
                confidence=t.confidence, explanation=t.explanation, sha256=r.sha256, object_path=r.object_path,
                status=status_map[t.action_taken], detected_at=body.finished_at,
            ))
            if t.severity in _NOTIFY_SEVERITIES:
                db.add(Notification(
                    organisation_id=device.organisation_id, device_id=device.id, severity=t.severity,
                    title=f"{device.hostname}: {t.threat_name} detected",
                    body=f"{t.detection_method} detection ({t.confidence:.0%} confidence) in {r.object_path}. "
                         f"Action taken: {t.action_taken}.",
                ))
    db.commit()
    return session


# ---------------- Play Integrity (Android) ----------------
_MAX_OPEN_CHALLENGES = 5


@router.post("/integrity/challenge", response_model=IntegrityChallengeOut, status_code=201)
def integrity_challenge(device: CurrentDevice, db: DB):
    from datetime import timedelta

    from sqlalchemy import delete, func

    from app.models import IntegrityChallenge
    from app.services import play_integrity

    s = get_settings()
    if device.platform.code != "android":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Play Integrity applies to Android devices only")
    try:
        play_integrity.client(s)
    except play_integrity.IntegrityNotConfigured as e:
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, str(e)) from None
    now = datetime.now(UTC)
    db.execute(delete(IntegrityChallenge).where(IntegrityChallenge.device_id == device.id,
                                                IntegrityChallenge.expires_at < now))
    open_ = db.scalar(select(func.count()).select_from(IntegrityChallenge).where(
        IntegrityChallenge.device_id == device.id, IntegrityChallenge.used_at.is_(None)))
    if open_ >= _MAX_OPEN_CHALLENGES:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many open integrity challenges")
    nonce = new_secret(32)  # URL-safe base64, as the Play Integrity API expects
    expires = now + timedelta(seconds=s.play_integrity_max_age_seconds)
    db.add(IntegrityChallenge(device_id=device.id, nonce_hash=hash_secret(nonce), expires_at=expires))
    db.commit()
    return IntegrityChallengeOut(nonce=nonce, expires_at=expires)


@router.post("/integrity/verdict", response_model=IntegrityVerdictOut)
def integrity_verdict(body: IntegrityVerdictIn, device: CurrentDevice, db: DB, request: Request):
    from app.models import IntegrityChallenge
    from app.services import play_integrity

    s = get_settings()
    try:
        g = play_integrity.client(s)
    except play_integrity.IntegrityNotConfigured as e:
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, str(e)) from None
    ip = client_ip(request)

    def reject(reason: str):
        audit.record(db, action="device.integrity_rejected", actor_type="device", actor_id=device.id,
                     organisation_id=device.organisation_id, target_type="device", target_id=device.id,
                     outcome="failure", ip=ip, details={"reason": reason})
        db.commit()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Integrity verdict rejected: {reason}")

    try:
        payload = g.decode(s.play_integrity_package_name, body.integrity_token)
    except play_integrity.IntegrityRejected as e:
        reject(str(e))
    nonce = (payload.get("requestDetails") or {}).get("nonce", "")
    ch = db.scalar(select(IntegrityChallenge).where(IntegrityChallenge.nonce_hash == hash_secret(nonce))
                   .with_for_update())
    now = datetime.now(UTC)
    if ch is None or ch.device_id != device.id:
        reject("unknown challenge")
    if ch.used_at is not None:
        reject("challenge already used")
    if ch.expires_at <= now:
        reject("challenge expired")
    ch.used_at = now
    try:
        v = play_integrity.evaluate(payload, nonce=nonce, package=s.play_integrity_package_name,
                                    cert_digests=s.play_integrity_cert_digests,
                                    max_age_s=s.play_integrity_max_age_seconds, now=now)
    except play_integrity.IntegrityRejected as e:
        reject(str(e))
    state = dict(device.security_state or {})
    state["play_integrity"] = v.as_state()
    state["device_integrity"] = v.device_integrity
    device.security_state = state
    audit.record(db, action="device.integrity_verified", actor_type="device", actor_id=device.id,
                 organisation_id=device.organisation_id, target_type="device", target_id=device.id, ip=ip,
                 details={"device_integrity": v.device_integrity, "labels": v.device_labels, "app": v.app_verdict})
    db.commit()
    return IntegrityVerdictOut(device_integrity=v.device_integrity, device_labels=v.device_labels,
                               app_verdict=v.app_verdict, licensing=v.licensing)
