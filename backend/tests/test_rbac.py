from tests.conftest import bearer, enroll_device, make_user, register


def test_viewer_is_read_only(client, owner):
    viewer = make_user(client, owner["h"], "viewer")
    assert client.get("/api/v1/devices", headers=viewer).status_code == 200
    assert client.post("/api/v1/enrollment-tokens", headers=viewer, json={}).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=viewer).status_code == 403
    assert client.post("/api/v1/users", headers=viewer, json={"email": "x@example.com", "password": "x"}).status_code == 403


def test_admin_cannot_create_owner(client, owner):
    admin = make_user(client, owner["h"], "admin")
    r = client.post("/api/v1/users", headers=admin,
                    json={"email": "o2@example.com", "password": "correct horse battery staple", "role": "owner"})
    assert r.status_code == 403
    assert client.get("/api/v1/audit-logs/verify", headers=admin).status_code == 403


def test_last_owner_cannot_be_demoted(client, owner):
    me = client.get("/api/v1/auth/me", headers=owner["h"]).json()
    r = client.patch(f"/api/v1/users/{me['id']}", headers=owner["h"], json={"role": "admin"})
    assert r.status_code == 409


def test_role_change_invalidates_access_token(client, owner):
    analyst_h = make_user(client, owner["h"], "analyst")
    me = client.get("/api/v1/auth/me", headers=analyst_h).json()
    r = client.patch(f"/api/v1/users/{me['id']}", headers=owner["h"], json={"is_active": False})
    assert r.status_code == 200
    assert client.get("/api/v1/auth/me", headers=analyst_h).status_code == 401


def test_tenant_isolation(client, owner):
    dev = enroll_device(client, owner["h"])
    _, other = register(client, org="Other Org")
    oh = bearer(other["access_token"])
    assert client.get(f"/api/v1/devices/{dev['device_id']}", headers=oh).status_code == 404
    assert client.get("/api/v1/devices", headers=oh).json() == []
    assert client.post(f"/api/v1/devices/{dev['device_id']}/revoke", headers=oh).status_code == 404
    assert client.get("/api/v1/events", headers=oh).json()["items"] == []
