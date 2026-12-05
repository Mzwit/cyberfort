import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import admin, agent, auth, dashboard, vulns
from app.core.config import get_settings
from app.core.db import session_factory
from app.core.logging import configure_logging, log, request_id_var

logger = logging.getLogger("cyberfort.http")
_REQ_ID_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()
    app = FastAPI(
        title="CYBERFORT Security Intelligence API",
        version="0.1.0",
        docs_url=None if settings.environment == "production" else "/docs",
        redoc_url=None,
        openapi_url="/openapi.json",
    )
    if settings.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                           allow_headers=["Authorization", "Content-Type", "X-Request-ID"])

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        incoming = request.headers.get("x-request-id", "")
        rid = incoming if 0 < len(incoming) <= 64 and set(incoming) <= _REQ_ID_OK else uuid.uuid4().hex
        token = request_id_var.set(rid)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            logger.exception("unhandled error")
            response = JSONResponse({"detail": "Internal server error", "request_id": rid}, status_code=500)
        finally:
            request_id_var.reset(token)
        elapsed = (time.perf_counter() - start) * 1000
        response.headers["X-Request-ID"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        log(logger, logging.INFO, "request", request_id=rid, method=request.method, path=request.url.path,
            status=response.status_code, duration_ms=round(elapsed, 1))
        return response

    api = "/api/v1"
    app.include_router(auth.router, prefix=api)
    app.include_router(agent.router, prefix=api)
    app.include_router(admin.router, prefix=api)
    app.include_router(dashboard.router, prefix=api)
    app.include_router(vulns.router, prefix=api)
    app.include_router(vulns.agent_router, prefix=api)

    @app.get("/healthz", tags=["health"])
    def liveness():
        return {"status": "ok"}

    @app.get("/readyz", tags=["health"])
    def readiness():
        try:
            with session_factory()() as db:
                db.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return JSONResponse({"status": "unavailable", "database": "down"}, status_code=503)
        return {"status": "ok", "database": "up"}

    return app


app = create_app()
