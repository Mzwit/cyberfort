from sqlalchemy import select

from app.models import AuditLog
from tests.conftest import PASSWORD, bearer, register


def test_register_login_me(client):
    email, tokens = register(client)
    r = client.get("/api/v1/auth/me", headers=bearer(tokens["access_token"]))
    assert r.status_code == 200
    assert r.json()["email"] == email and r.json()["role"] == "owner"
    r = client.post("/api/v1/auth/login", json={"email": email.upper(), "password": PASSWORD})
    assert r.status_code == 200
    assert r.json()["expires_in"] == 15 * 60


def test_password_is_hashed_with_argon2(client, db):
    from app.models import User
    email, _ = register(client)
    u = db.execute(select(User).where(User.email == email)).scalar_one()
    assert u.password_hash.startswith("$argon2id$") and PASSWORD not in u.password_hash


def test_weak_password_and_duplicate_email(client):
    r = client.post("/api/v1/auth/register", json={"organisation_name": "X Org", "email": "a@example.com",
                                                   "password": "short"})
    assert r.status_code == 422
    register(client, email="dup@example.com")
    r = client.post("/api/v1/auth/register", json={"organisation_name": "Y Org", "email": "dup@example.com",
                                                   "password": PASSWORD})
    assert r.status_code == 409


def test_unknown_fields_rejected(client):
    r = client.post("/api/v1/auth/register", json={"organisation_name": "X Org", "email": "a@example.com",
                                                   "password": PASSWORD, "role": "owner", "is_admin": True})
    assert r.status_code == 422


def test_wrong_password_and_lockout(client, db):
    email, _ = register(client)
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong password here"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 423  # locked even with the right password
    failures = db.execute(select(AuditLog).where(AuditLog.action == "auth.login", AuditLog.outcome == "failure")).scalars().all()
    assert len(failures) == 6
    assert any((f.details or {}).get("locked") for f in failures)


def test_unknown_user_gets_same_error(client):
    r = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid email or password"


def test_refresh_rotation_and_reuse_detection(client):
    _, tokens = register(client)
    r1 = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r1.status_code == 200
    new_refresh = r1.json()["refresh_token"]
    assert new_refresh != tokens["refresh_token"]
    # replaying the old token is treated as theft: the whole family is revoked
    r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r2.status_code == 401
    r3 = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert r3.status_code == 401


def test_logout_revokes_refresh_tokens(client):
    _, tokens = register(client)
    assert client.post("/api/v1/auth/logout", headers=bearer(tokens["access_token"])).status_code == 204
    r = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


def test_change_password_invalidates_existing_tokens(client):
    email, tokens = register(client)
    h = bearer(tokens["access_token"])
    r = client.post("/api/v1/auth/change-password", headers=h,
                    json={"current_password": PASSWORD, "new_password": "a whole new passphrase 42"})
    assert r.status_code == 204
    assert client.get("/api/v1/auth/me", headers=h).status_code == 401
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "a whole new passphrase 42"})
    assert r.status_code == 200
    assert client.get("/api/v1/auth/me", headers=bearer(r.json()["access_token"])).status_code == 200


def test_tampered_and_wrong_type_tokens_rejected(client):
    _, tokens = register(client)
    tok = tokens["access_token"]
    tampered = tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")
    assert client.get("/api/v1/auth/me", headers=bearer(tampered)).status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401
    # a user token must not work on device endpoints
    r = client.post("/api/v1/agent/heartbeat", headers=bearer(tok), json={"agent_version": "1"})
    assert r.status_code == 401


def test_alg_none_token_rejected(client):
    import base64
    import json
    _, tokens = register(client)
    payload = tokens["access_token"].split(".")[1]
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "k1"}).encode()).rstrip(b"=").decode()
    assert client.get("/api/v1/auth/me", headers=bearer(f"{header}.{payload}.")).status_code == 401
