from datetime import UTC, datetime, timedelta

from sqlalchemy import update

from app.models import EnrollmentToken
from tests.conftest import bearer, enroll_device


def test_enroll_and_device_token(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.get(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"])
    assert r.status_code == 200
    body = r.json()
    assert body["platform"] == "windows" and body["status"] == "active" and body["hostname"] == "WS-0001"
    assert "credential_hash" not in body


def test_enrollment_token_single_use(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/enroll", json={
        "enrollment_token": dev["enrollment_token"], "platform": "android", "hostname": "Pixel 8",
        "os_name": "Android", "os_version": "15", "agent_version": "0.1.0"})
    assert r.status_code == 401


def test_expired_and_revoked_enrollment_tokens(client, owner, db):
    r = client.post("/api/v1/enrollment-tokens", headers=owner["h"], json={"max_uses": 5})
    tok = r.json()
    db.execute(update(EnrollmentToken).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    db.commit()
    body = {"enrollment_token": tok["token"], "platform": "android", "hostname": "p", "os_name": "Android",
            "os_version": "15", "agent_version": "0.1.0"}
    assert client.post("/api/v1/agent/enroll", json=body).status_code == 401
    r = client.post("/api/v1/enrollment-tokens", headers=owner["h"], json={"max_uses": 5})
    tok2 = r.json()
    assert client.delete(f"/api/v1/enrollment-tokens/{tok2['id']}", headers=owner["h"]).status_code == 204
    body["enrollment_token"] = tok2["token"]
    assert client.post("/api/v1/agent/enroll", json=body).status_code == 401


def test_enrollment_token_expiry_cap(client, owner):
    r = client.post("/api/v1/enrollment-tokens", headers=owner["h"], json={"expires_in_hours": 100000})
    assert r.status_code == 422


def test_wrong_device_secret(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/token", json={"device_id": dev["device_id"], "device_secret": "x" * 43})
    assert r.status_code == 401


def test_heartbeat_records_agent_reported_state(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={
        "agent_version": "0.1.1", "protection": {"realtime_protection": True, "os_defender_active": True,
                                                  "signature_version": "2026.12.05.1"}})
    assert r.status_code == 200 and r.json()["policy_id"] is None
    d = client.get(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"]).json()
    assert d["agent_version"] == "0.1.1"
    # only what the agent reported is stored; nothing is defaulted to "protected"
    assert d["security_state"] == {"realtime_protection": True, "os_defender_active": True,
                                   "signature_version": "2026.12.05.1"}


def test_revoke_blocks_device_immediately(client, owner):
    dev = enroll_device(client, owner["h"])
    assert client.post(f"/api/v1/devices/{dev['device_id']}/revoke", headers=owner["h"]).status_code == 200
    assert client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "1"}).status_code == 401
    r = client.post("/api/v1/agent/token", json={"device_id": dev["device_id"], "device_secret": dev["device_secret"]})
    assert r.status_code == 401


def test_credential_rotation(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/rotate-credential", headers=dev["h"])
    assert r.status_code == 200
    new_secret = r.json()["device_secret"]
    assert client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "1"}).status_code == 401
    assert client.post("/api/v1/agent/token", json={"device_id": dev["device_id"],
                                                    "device_secret": dev["device_secret"]}).status_code == 401
    r = client.post("/api/v1/agent/token", json={"device_id": dev["device_id"], "device_secret": new_secret})
    assert r.status_code == 200
    assert client.post("/api/v1/agent/heartbeat", headers=bearer(r.json()["access_token"]),
                       json={"agent_version": "1"}).status_code == 200


def test_delete_requires_confirmation(client, owner):
    dev = enroll_device(client, owner["h"])
    assert client.delete(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"]).status_code == 400
    assert client.delete(f"/api/v1/devices/{dev['device_id']}?confirm=true", headers=owner["h"]).status_code == 204
    assert client.get(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"]).status_code == 404


def test_group_policy_is_inherited_and_versioned(client, owner):
    p1 = client.post("/api/v1/policies", headers=owner["h"], json={"name": "Default", "settings": {}}).json()
    p2 = client.post("/api/v1/policies", headers=owner["h"],
                     json={"name": "Default", "settings": {"performance_profile": "low_resource"}}).json()
    assert (p1["version"], p2["version"]) == (1, 2)
    assert p1["settings"]["realtime_protection"] is True
    bad = client.post("/api/v1/policies", headers=owner["h"], json={"name": "x", "settings": {"realtime": "off"}})
    assert bad.status_code == 422
    g = client.post("/api/v1/groups", headers=owner["h"], json={"name": "Finance", "policy_id": p2["id"]}).json()
    dev = enroll_device(client, owner["h"], group_id=g["id"])
    r = client.get("/api/v1/agent/policy", headers=dev["h"])
    assert r.json()["id"] == p2["id"] and r.json()["settings"]["performance_profile"] == "low_resource"
    hb = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "1"}).json()
    assert hb["policy_version"] == 2
    # a device-level policy overrides the group's
    client.patch(f"/api/v1/devices/{dev['device_id']}", headers=owner["h"], json={"policy_id": p1["id"]})
    assert client.get("/api/v1/agent/policy", headers=dev["h"]).json()["id"] == p1["id"]
