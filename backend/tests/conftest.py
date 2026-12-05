"""Tests run against a real PostgreSQL database (CYBERFORT_TEST_DATABASE_URL), migrated with Alembic."""
import os
import uuid

import pytest

TEST_DB = os.environ.get(
    "CYBERFORT_TEST_DATABASE_URL", "postgresql+psycopg://cyberfort:devpass@localhost:5432/cyberfort_test"
)
os.environ["CYBERFORT_DATABASE_URL"] = TEST_DB
os.environ["CYBERFORT_ENVIRONMENT"] = "test"
os.environ.pop("CYBERFORT_REDIS_URL", None)

from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from alembic import command
from app.core import ratelimit
from app.core.config import get_settings
from app.core.db import reset_engine, session_factory

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFERENCE_TABLES = {"device_platforms", "threat_intelligence_sources", "alembic_version"}
PASSWORD = "correct horse battery staple"


def alembic_config() -> Config:
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    cfg.attributes["database_url"] = TEST_DB
    return cfg


@pytest.fixture(scope="session", autouse=True)
def migrated_db():
    get_settings.cache_clear()
    engine = create_engine(TEST_DB)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    engine.dispose()
    command.upgrade(alembic_config(), "head")
    reset_engine()
    yield


@pytest.fixture(autouse=True)
def clean_tables(migrated_db):
    yield
    engine = create_engine(TEST_DB)
    with engine.begin() as conn:
        tables = conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public'")).scalars().all()
        to_clear = [t for t in tables if t not in REFERENCE_TABLES]
        conn.execute(text(f"TRUNCATE {', '.join(to_clear)} RESTART IDENTITY CASCADE"))
    engine.dispose()
    ratelimit.set_backend(ratelimit.MemoryBackend())


@pytest.fixture
def client():
    from app.main import app

    ratelimit.set_backend(ratelimit.MemoryBackend())
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    s = session_factory()()
    yield s
    s.close()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def register(client, email=None, org="Acme Security"):
    email = email or f"owner-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post("/api/v1/auth/register", json={"organisation_name": org, "email": email, "password": PASSWORD})
    assert r.status_code == 201, r.text
    return email, r.json()


@pytest.fixture
def owner(client):
    email, tokens = register(client)
    return {"email": email, **tokens, "h": bearer(tokens["access_token"])}


def make_user(client, owner_headers, role):
    email = f"{role}-{uuid.uuid4().hex[:8]}@example.com"
    r = client.post("/api/v1/users", headers=owner_headers, json={"email": email, "password": PASSWORD, "role": role})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return bearer(r.json()["access_token"])


def enroll_device(client, owner_headers, platform="windows", **token_kwargs):
    r = client.post("/api/v1/enrollment-tokens", headers=owner_headers, json={"label": "test", **token_kwargs})
    assert r.status_code == 201, r.text
    etoken = r.json()["token"]
    body = {
        "enrollment_token": etoken, "platform": platform, "hostname": "WS-0001", "os_name": "Windows 11 Pro",
        "os_version": "10.0.26100", "os_build": "26100.2605", "architecture": "x64", "agent_version": "0.1.0",
    }
    r = client.post("/api/v1/agent/enroll", json=body)
    assert r.status_code == 201, r.text
    enrolled = r.json()
    r = client.post("/api/v1/agent/token", json={"device_id": enrolled["device_id"],
                                                 "device_secret": enrolled["device_secret"]})
    assert r.status_code == 200, r.text
    return {**enrolled, "h": bearer(r.json()["access_token"]), "enrollment_token": etoken}
