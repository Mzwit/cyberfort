import json
import time
from datetime import UTC, datetime, timedelta

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import get_settings
from app.models import Device
from app.services import play_integrity as pi
from tests.conftest import enroll_device

PKG = "io.cyberfort.android"
CERT = "pM2Hn0x7Hq4n0lBC2F_x-0yyy7Y6Qd0Z4oX8b3b2a1c"


def _payload(nonce: str, labels=("MEETS_DEVICE_INTEGRITY",), app="PLAY_RECOGNIZED", ts=None, pkg=PKG, cert=CERT):
    return {
        "requestDetails": {"requestPackageName": pkg, "nonce": nonce,
                           "timestampMillis": str(int((ts or time.time()) * 1000))},
        "appIntegrity": {"appRecognitionVerdict": app, "packageName": pkg, "certificateSha256Digest": [cert],
                         "versionCode": "1"},
        "deviceIntegrity": {"deviceRecognitionVerdict": list(labels)},
        "accountDetails": {"appLicensingVerdict": "LICENSED"},
    }


@pytest.fixture
def google(monkeypatch):
    """Stands in for Google's OAuth and decode endpoints; checks the service-account JWT it receives."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    sa = {"client_email": "verifier@proj.iam.gserviceaccount.com", "private_key": pem,
          "token_uri": "https://oauth2.googleapis.com/token"}
    state = {"payload": None, "token_requests": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url == sa["token_uri"]:
            form = dict(x.split("=", 1) for x in req.content.decode().split("&"))
            claims = jwt.decode(form["assertion"], key.public_key(), algorithms=["RS256"], audience=sa["token_uri"])
            assert claims["scope"] == pi.SCOPE and claims["iss"] == sa["client_email"]
            state["token_requests"] += 1
            return httpx.Response(200, json={"access_token": "ya29.test", "expires_in": 3600})
        assert str(req.url) == pi.DECODE_URL.format(package=PKG)
        assert req.headers["authorization"] == "Bearer ya29.test"
        assert json.loads(req.content)["integrity_token"] == "tok-" + "x" * 30
        return httpx.Response(200, json={"tokenPayloadExternal": state["payload"]})

    s = get_settings()
    monkeypatch.setattr(s, "play_integrity_package_name", PKG)
    monkeypatch.setattr(s, "play_integrity_service_account_file", "/unused")
    monkeypatch.setattr(s, "play_integrity_cert_digests", [CERT])
    monkeypatch.setattr(pi, "_client", pi.GoogleClient(sa, httpx.Client(transport=httpx.MockTransport(handler))))
    return state


def _verdict(client, dev, google, **kw):
    nonce = client.post("/api/v1/agent/integrity/challenge", headers=dev["h"]).json()["nonce"]
    google["payload"] = _payload(nonce, **kw)
    return nonce, client.post("/api/v1/agent/integrity/verdict", headers=dev["h"], json={"integrity_token": "tok-" + "x" * 30})


def test_verified_verdict_is_recorded_and_outranks_self_report(client, owner, db, google):
    dev = enroll_device(client, owner["h"], platform="android")
    nonce, r = _verdict(client, dev, google)
    assert r.status_code == 200, r.text
    assert r.json()["device_integrity"] == "ok"
    # Replaying the same challenge is refused.
    again = client.post("/api/v1/agent/integrity/verdict", headers=dev["h"], json={"integrity_token": "tok-" + "x" * 30})
    assert again.status_code == 422 and "already used" in again.text
    # The agent cannot overwrite the verified verdict with its own claim.
    client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "1", "protection": {"device_integrity": "unknown"}})
    db.expire_all()
    st = db.get(Device, dev["device_id"]).security_state
    assert st["device_integrity"] == "ok" and st["play_integrity"]["device_labels"] == ["MEETS_DEVICE_INTEGRITY"]
    assert google["token_requests"] == 1  # OAuth token cached


@pytest.mark.parametrize(("kw", "expected"), [
    ({"labels": ("MEETS_BASIC_INTEGRITY",)}, "warning"),
    ({"labels": ()}, "compromised"),
    ({"app": "UNRECOGNIZED_VERSION"}, "warning"),
])
def test_verdict_mapping(client, owner, google, kw, expected):
    dev = enroll_device(client, owner["h"], platform="android")
    _, r = _verdict(client, dev, google, **kw)
    assert r.status_code == 200 and r.json()["device_integrity"] == expected


@pytest.mark.parametrize(("kw", "reason"), [
    ({"pkg": "com.evil.clone"}, "different package"),
    ({"cert": "AAAA"}, "signing certificate"),
    ({"ts": time.time() - 3600}, "too old"),
])
def test_bad_verdicts_are_rejected_and_audited(client, owner, google, kw, reason):
    dev = enroll_device(client, owner["h"], platform="android")
    _, r = _verdict(client, dev, google, **kw)
    assert r.status_code == 422 and reason in r.text
    audit = client.get("/api/v1/audit-logs?action=device.integrity_rejected", headers=owner["h"]).json()
    assert audit and audit[0]["outcome"] == "failure"


def test_foreign_nonce_and_windows_and_unconfigured(client, owner, google, monkeypatch):
    a = enroll_device(client, owner["h"], platform="android")
    b = enroll_device(client, owner["h"], platform="android")
    nonce = client.post("/api/v1/agent/integrity/challenge", headers=a["h"]).json()["nonce"]
    google["payload"] = _payload(nonce)
    r = client.post("/api/v1/agent/integrity/verdict", headers=b["h"], json={"integrity_token": "tok-" + "x" * 30})
    assert r.status_code == 422 and "unknown challenge" in r.text
    win = enroll_device(client, owner["h"])
    assert client.post("/api/v1/agent/integrity/challenge", headers=win["h"]).status_code == 400
    monkeypatch.setattr(get_settings(), "play_integrity_package_name", None)
    assert client.post("/api/v1/agent/integrity/challenge", headers=a["h"]).status_code == 501


def test_evaluate_nonce_encoding_tolerance():
    now = datetime.now(UTC)
    p = _payload("abc-_xyz", ts=(now - timedelta(seconds=5)).timestamp())
    p["requestDetails"]["nonce"] = "abc+/xyz="  # standard base64 of the same bytes
    assert pi.evaluate(p, nonce="abc-_xyz", package=PKG, cert_digests=[], max_age_s=600, now=now).device_integrity == "ok"
