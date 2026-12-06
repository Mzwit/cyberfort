import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import admin, agent, auth, billing, dashboard, licences, public, vulns
from app.core.config import get_settings
from app.core.db import session_factory
from app.core.logging import configure_logging, log, request_id_var

logger = logging.getLogger("cyberfort.http")
_REQ_ID_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


class BodyLimit:
    """Rejects request bodies over `limit` bytes with 413 before the application reads them, whether
    or not the client sent Content-Length (chunked bodies are counted as they stream in)."""

    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        for k, v in scope.get("headers", []):
            if k == b"content-length" and v.isdigit() and int(v) > self.limit:
                return await JSONResponse({"detail": "Request body too large"}, status_code=413)(scope, receive, send)
        seen = 0
        rejected = False

        async def guarded_send(msg):
            if not rejected:
                await send(msg)

        async def limited():
            nonlocal seen, rejected
            if rejected:
                return {"type": "http.disconnect"}
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.limit:
                    # Answer now and tell the app the client went away; its own response is dropped.
                    await JSONResponse({"detail": "Request body too large"}, status_code=413)(scope, receive, send)
                    rejected = True
                    return {"type": "http.disconnect"}
            return msg

        await self.app(scope, limited, guarded_send)


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging()
    app = FastAPI(
        title="CYBERFORT Security Intelligence API",
        version="0.1.0",
        docs_url=None if settings.environment == "production" else "/docs",
        redoc_url=None,
        openapi_url=None if settings.environment == "production" else "/openapi.json",
    )
    app.add_middleware(BodyLimit, limit=settings.max_request_bytes)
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
        response.headers.setdefault("Cache-Control", "no-store")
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
    app.include_router(licences.router, prefix=api)
    app.include_router(billing.router, prefix=api)
    app.include_router(public.router, prefix=api)
    app.include_router(public.download_router)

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

    if settings.site_enabled:
        _mount_site(app)
    if settings.portal_dir:
        _mount_portal(app, settings.portal_dir, settings.portal_base)
    return app


# The public website loads Paddle.js for checkout; everything else is same-origin.
_SITE_CSP = ("default-src 'self'; script-src 'self' https://cdn.paddle.com; "
             "style-src 'self' 'unsafe-inline' https://cdn.paddle.com; img-src 'self' data: https://*.paddle.com; "
             "connect-src 'self' https://*.paddle.com; frame-src https://*.paddle.com; frame-ancestors 'none'; "
             "base-uri 'none'; form-action 'self'; object-src 'none'")
_SITE_PAGES = {"": "index.html", "thanks": "thanks.html", "terms": "terms.html", "privacy": "privacy.html",
               "refunds": "refunds.html"}
_SITE_ASSETS = {"site.css": "text/css", "site.js": "text/javascript", "logo.svg": "image/svg+xml"}
POLICY_UPDATED = "6 December 2026"


def _render_site_page(name: str) -> str:
    import html
    from pathlib import Path

    s = get_settings()
    support = s.support_email
    values = {
        "product_name": s.product_name, "seller_name": s.seller_name, "trial_days": str(s.trial_days),
        "price_label": s.price_label, "updated": POLICY_UPDATED,
    }
    out = (Path(__file__).parent / "site" / name).read_text()
    for k, v in values.items():
        out = out.replace("{{" + k + "}}", html.escape(v))
    e = html.escape(support) if support else ""
    out = out.replace("{{support_link}}", f'<a href="mailto:{e}">Contact</a>' if support else "")
    if s.paddle_client_token and s.paddle_price_id:
        pay = {
            "payments_terms": "Orders are processed by our online reseller Paddle.com, who is the merchant of record "
                              "for all orders. Paddle provides all customer service inquiries and handles returns. "
                              "Prices are shown on our website and may include taxes depending on your location.",
            "payments_privacy": 'Payments are handled by Paddle.com, our merchant of record, under <a href="https://'
                                'www.paddle.com/legal/privacy" rel="noopener">Paddle\'s privacy policy</a>. We receive '
                                "your email address, country and order details so we can send and manage your "
                                "licence. We never see your card details.",
            "payments_refunds": 'Refunds are processed by Paddle.com, our merchant of record. To ask for one, reply to '
                                'your receipt email or use <a href="https://paddle.net" rel="noopener">paddle.net</a> '
                                "to find your order. When a refund is issued, the licence key is deactivated.",
        }
    else:
        pay = {
            "payments_terms": "Licences are sold directly by us. We confirm the price and payment method with you "
                              "before you pay, and send your licence key by email once payment is received.",
            "payments_privacy": "When you buy a licence we keep your name, email address and payment reference so "
                                "we can send and manage your licence.",
            "payments_refunds": "To ask for a refund, contact us with your licence key or payment reference. When a "
                                "refund is issued, the licence key is deactivated.",
        }
    for k, v in pay.items():
        out = out.replace("{{" + k + "}}", v)  # fixed text written here, not user input
    out = out.replace("{{support_text}}", f'Contact us at <a href="mailto:{e}">{e}</a>.' if support
                      else "Reply to your receipt email to contact us.")
    return out


def _mount_site(app: FastAPI) -> None:
    from pathlib import Path

    from fastapi.responses import HTMLResponse, Response
    from starlette.exceptions import HTTPException as StarletteHTTPException

    root = Path(__file__).parent / "site"
    headers = {"Content-Security-Policy": _SITE_CSP, "Cache-Control": "public, max-age=300"}

    def page_route(slug: str, filename: str):
        def handler():
            return HTMLResponse(_render_site_page(filename), headers=headers)
        app.add_api_route("/" + slug, handler, methods=["GET"], include_in_schema=False, name=f"site_{slug or 'home'}")

    for slug, filename in _SITE_PAGES.items():
        page_route(slug, filename)

    @app.get("/site/{name}", include_in_schema=False)
    def site_asset(name: str):
        if name not in _SITE_ASSETS:
            raise StarletteHTTPException(status_code=404)
        return Response((root / name).read_bytes(), media_type=_SITE_ASSETS[name],
                        headers={"Cache-Control": "public, max-age=3600"})


_PORTAL_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
               "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")


def _mount_portal(app: FastAPI, directory: str, base: str = "/") -> None:
    """Serve the built portal (same origin as the API): hashed assets cached forever, every other path
    falls back to index.html for client-side routing. API and health routes are registered first.
    With base="/console/" the portal lives under that prefix (the public website owns "/")."""
    from pathlib import Path

    from fastapi.responses import FileResponse
    from starlette.exceptions import HTTPException as StarletteHTTPException

    root = Path(directory).resolve()
    index = root / "index.html"
    if not index.is_file():
        raise RuntimeError(f"CYBERFORT_PORTAL_DIR={directory} has no index.html")

    prefix = "/" + base.strip("/") + "/" if base.strip("/") else "/"
    if prefix != "/":
        from fastapi.responses import RedirectResponse

        @app.get(prefix.rstrip("/"), include_in_schema=False)
        def portal_root():
            return RedirectResponse(prefix)

    @app.get(prefix + "{path:path}", include_in_schema=False)
    def portal(path: str):
        if path.startswith("api/"):
            raise StarletteHTTPException(status_code=404)
        target = (root / path).resolve()
        if path and target.is_file() and target.is_relative_to(root):
            headers = {"Content-Security-Policy": _PORTAL_CSP}
            if path.startswith("assets/"):
                headers["Cache-Control"] = "public, max-age=31536000, immutable"
            return FileResponse(target, headers=headers)
        if path.startswith("assets/"):
            raise StarletteHTTPException(status_code=404)
        return FileResponse(index, headers={"Content-Security-Policy": _PORTAL_CSP})


app = create_app()
