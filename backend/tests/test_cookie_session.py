from tests.conftest import PASSWORD, register

COOKIE = {"X-Cyberfort-Session": "cookie"}


def _cookie(resp) -> str:
    sc = resp.headers["set-cookie"]
    assert sc.startswith("cf_refresh=")
    low = sc.lower()
    assert "httponly" in low and "samesite=strict" in low and "path=/api/v1/auth" in low and "secure" in low
    return sc.split(";")[0].split("=", 1)[1]


def test_cookie_mode_never_exposes_refresh_token(client):
    email, _ = register(client)
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD}, headers=COOKIE)
    assert r.status_code == 200 and r.json()["refresh_token"] is None and r.json()["access_token"]
    assert r.headers["cache-control"] == "no-store"
    rt = _cookie(r)
    client.cookies.clear()

    # Without the header a cookie alone is not accepted (CSRF defence).
    assert client.post("/api/v1/auth/refresh", headers={"Cookie": f"cf_refresh={rt}"}).status_code == 401
    r2 = client.post("/api/v1/auth/refresh", headers={**COOKIE, "Cookie": f"cf_refresh={rt}"})
    assert r2.status_code == 200 and r2.json()["refresh_token"] is None
    rt2 = _cookie(r2)
    assert rt2 != rt
    # Reusing the rotated cookie is detected, revokes the family and clears the cookie.
    reuse = client.post("/api/v1/auth/refresh", headers={**COOKIE, "Cookie": f"cf_refresh={rt}"})
    assert reuse.status_code == 401 and 'cf_refresh=""' in reuse.headers["set-cookie"]
    assert client.post("/api/v1/auth/refresh", headers={**COOKIE, "Cookie": f"cf_refresh={rt2}"}).status_code == 401


def test_logout_clears_cookie_and_body_mode_still_works(client):
    email, tokens = register(client)
    r = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert r.status_code == 204 and 'cf_refresh=""' in r.headers["set-cookie"]
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.json()["refresh_token"] and "set-cookie" not in r.headers
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": r.json()["refresh_token"]}).status_code == 200
    assert client.post("/api/v1/auth/refresh", json={}).status_code == 401
