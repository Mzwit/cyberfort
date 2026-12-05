"""Device key binding: a stolen device secret must not yield a token without the device's private key."""
import base64
import time
import uuid

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.core.config import get_settings
from app.models import AuditLog
from app.services.device_binding import proof_message
from tests.conftest import bearer, enroll_device


def _keypair(curve=None):
    k = ec.generate_private_key(curve or ec.SECP256R1())
    spki = k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return k, base64.b64encode(spki).decode()


def _proof(key, device_id, ts_ms=None):
    ts_ms = ts_ms if ts_ms is not None else int(time.time() * 1000)
    sig = key.sign(proof_message(device_id, ts_ms), ec.ECDSA(hashes.SHA256()))
    return {"timestamp_ms": ts_ms, "signature": base64.b64encode(sig).decode()}


def _enroll_body(client, owner, spki=None):
    r = client.post("/api/v1/enrollment-tokens", headers=owner["h"], json={"label": "bind"})
    body = {"enrollment_token": r.json()["token"], "platform": "android", "hostname": "pixel-9",
            "os_name": "Android", "os_version": "16", "agent_version": "0.4.0"}
    if spki is not None:
        body["device_public_key"] = spki
    return body


def _token(client, dev, proof=None):
    body = {"device_id": dev["device_id"], "device_secret": dev["device_secret"]}
    if proof is not None:
        body["proof"] = proof
    return client.post("/api/v1/agent/token", json=body)


def test_bound_enrolment_requires_valid_fresh_proof(client, owner, db):
    key, spki = _keypair()
    r = client.post("/api/v1/agent/enroll", json=_enroll_body(client, owner, spki))
    assert r.status_code == 201, r.text
    dev = r.json()

    assert _token(client, dev).status_code == 401  # secret alone is not enough
    other, _ = _keypair()
    assert _token(client, dev, _proof(other, dev["device_id"])).status_code == 401  # wrong key
    assert _token(client, dev, _proof(key, str(uuid.uuid4()))).status_code == 401  # signed for another device
    stale = int(time.time() * 1000) - 3_600_000
    assert _token(client, dev, _proof(key, dev["device_id"], stale)).status_code == 401  # outside skew

    good = _proof(key, dev["device_id"])
    r = _token(client, dev, good)
    assert r.status_code == 200, r.text
    assert _token(client, dev, good).status_code == 401  # exact replay
    assert _token(client, dev, _proof(key, dev["device_id"], good["timestamp_ms"] + 1)).status_code == 200

    reasons = [a.details["reason"] for a in db.query(AuditLog).filter(
        AuditLog.action == "device.token", AuditLog.outcome == "failure",
        AuditLog.actor_id == dev["device_id"]).all()]
    assert {"proof_missing", "proof_invalid", "proof_clock_skew", "proof_replayed"} <= set(reasons)

    r = client.get(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"])
    assert r.status_code == 200 and r.json()["key_bound"] is True


@pytest.mark.parametrize("spki", [
    "not base64!!", base64.b64encode(b"garbage").decode(), _keypair(ec.SECP384R1())[1],
])
def test_enrolment_rejects_bad_keys(client, owner, spki):
    r = client.post("/api/v1/agent/enroll", json=_enroll_body(client, owner, spki))
    assert r.status_code == 422, r.text


def test_binding_required_policy(client, owner, monkeypatch):
    legacy = enroll_device(client, owner["h"])  # enrolled before the policy was switched on
    monkeypatch.setattr(get_settings(), "device_binding_required", True)
    r = client.post("/api/v1/agent/enroll", json=_enroll_body(client, owner))
    assert r.status_code == 422
    assert "device-bound key" in r.text
    assert _token(client, legacy).status_code == 401


def test_existing_device_can_bind_once(client, owner):
    dev = enroll_device(client, owner["h"])
    key, spki = _keypair()
    r = client.post("/api/v1/agent/bind-key", headers=dev["h"],
                    json={"device_public_key": spki, "proof": _proof(_keypair()[0], dev["device_id"])})
    assert r.status_code == 422  # proof not made with the presented key
    r = client.post("/api/v1/agent/bind-key", headers=dev["h"],
                    json={"device_public_key": spki, "proof": _proof(key, dev["device_id"])})
    assert r.status_code == 200, r.text
    assert _token(client, dev).status_code == 401
    r = _token(client, dev, _proof(key, dev["device_id"]))
    assert r.status_code == 200
    h = bearer(r.json()["access_token"])
    _, spki2 = _keypair()
    r = client.post("/api/v1/agent/bind-key", headers=h, json={"device_public_key": spki2,
                                                              "proof": _proof(key, dev["device_id"])})
    assert r.status_code == 409  # an agent cannot swap its key
