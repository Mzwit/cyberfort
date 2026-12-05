"""Starts a real backend for the portal's end-to-end tests: fresh database, Alembic migrations,
then uvicorn on 127.0.0.1:8765. Uses CYBERFORT_E2E_ADMIN_URL (a role allowed to create databases)."""
import os
import sys
from pathlib import Path

import sqlalchemy as sa

BACKEND = Path(__file__).resolve().parents[2] / "backend"
ADMIN = os.environ.get("CYBERFORT_E2E_ADMIN_URL", "postgresql+psycopg://cyberfort:devpass@localhost:5432/postgres")
DB = "cyberfort_e2e"

eng = sa.create_engine(ADMIN, isolation_level="AUTOCOMMIT")
with eng.connect() as c:
    c.execute(sa.text(f"DROP DATABASE IF EXISTS {DB} WITH (FORCE)"))
    c.execute(sa.text(f"CREATE DATABASE {DB}"))
url = ADMIN.rsplit("/", 1)[0] + f"/{DB}"
os.environ.update({
    "CYBERFORT_DATABASE_URL": url,
    "CYBERFORT_ENVIRONMENT": "development",
    "CYBERFORT_RATE_LIMIT_LOGIN": "1000/60",
})
os.environ.pop("CYBERFORT_REDIS_URL", None)
os.chdir(BACKEND)
sys.path.insert(0, str(BACKEND))
from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402

command.upgrade(Config(str(BACKEND / "alembic.ini")), "head")
os.execvp(sys.executable, [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8765"])
