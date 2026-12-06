"""Public, unauthenticated endpoints of the consumer website: site settings and the installer download."""
from __future__ import annotations

import logging
import threading
import time

import httpx
from fastapi import APIRouter, HTTPException, status
from fastapi.responses import RedirectResponse

from app.core.config import get_settings
from app.schemas.common import PublicSiteConfig

router = APIRouter(prefix="/public", tags=["public"])
download_router = APIRouter(tags=["public"])
logger = logging.getLogger("cyberfort.download")

_GH = "https://api.github.com"
_cache: dict[str, tuple[float, dict | None]] = {}
_lock = threading.Lock()
_TTL = 600


def _gh_headers(accept: str = "application/vnd.github+json") -> dict:
    h = {"Accept": accept, "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cyberfort-site"}
    if tok := get_settings().download_token:
        h["Authorization"] = f"Bearer {tok}"
    return h


def latest_installer() -> dict | None:
    """{"id", "name", "version"} of the newest published installer asset (cached 10 minutes)."""
    s = get_settings()
    if not s.download_repo:
        return None
    with _lock:
        hit = _cache.get(s.download_repo)
        if hit and time.monotonic() - hit[0] < _TTL:
            return hit[1]
    found = None
    try:
        # Newest published release that already has the installer: a release published from the web page
        # gets its files from CI some minutes later, and the previous installer stays available meanwhile.
        r = httpx.get(f"{_GH}/repos/{s.download_repo}/releases", params={"per_page": 10}, headers=_gh_headers(), timeout=10)
        if r.status_code == 200:
            for rel in r.json():
                if rel.get("draft") or rel.get("prerelease"):
                    continue
                for a in rel.get("assets", []):
                    if a["name"].startswith(s.download_asset_prefix) and a["name"].lower().endswith(".exe"):
                        found = {"id": a["id"], "name": a["name"], "version": rel.get("tag_name"),
                                 "size": a.get("size")}
                        break
                if found:
                    break
        elif r.status_code != 404:
            logger.warning("GitHub releases lookup returned %s", r.status_code)
    except httpx.HTTPError:
        logger.exception("GitHub releases lookup failed")
        return hit[1] if hit else None
    with _lock:
        _cache[s.download_repo] = (time.monotonic(), found)
    return found


@router.get("/site-config", response_model=PublicSiteConfig)
def site_config():
    s = get_settings()
    checkout = None
    if s.paddle_client_token and s.paddle_price_id:
        checkout = {"provider": "paddle", "environment": s.paddle_environment, "client_token": s.paddle_client_token,
                    "price_id": s.paddle_price_id}
    return PublicSiteConfig(product_name=s.product_name, trial_days=s.trial_days, price_label=s.price_label,
                            checkout=checkout, download_available=latest_installer() is not None,
                            support_email=s.support_email)


@download_router.get("/download/windows", include_in_schema=False)
def download_windows():
    """Redirects to a short-lived download URL of the latest installer (GitHub serves the bytes)."""
    s = get_settings()
    asset = latest_installer()
    if asset is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No installer has been published yet")
    try:
        r = httpx.get(f"{_GH}/repos/{s.download_repo}/releases/assets/{asset['id']}",
                      headers=_gh_headers("application/octet-stream"), timeout=10, follow_redirects=False)
    except httpx.HTTPError:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Download service unavailable, try again") from None
    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location", "").startswith("https://"):
        return RedirectResponse(r.headers["location"], status_code=302, headers={"Cache-Control": "no-store"})
    with _lock:
        _cache.pop(s.download_repo, None)
    raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Download service unavailable, try again")

