"""Paddle Billing: webhook signature verification and the one API call we need (customer email)."""
from __future__ import annotations

import hashlib
import hmac
import time

import httpx

from app.core.config import get_settings

MAX_SKEW_SECONDS = 300


class SignatureError(Exception):
    pass


def verify_signature(header: str | None, body: bytes, secret: str, now: float | None = None) -> None:
    """Paddle-Signature: ts=<unix>;h1=<hex HMAC-SHA256 of "<ts>:<raw body>">."""
    if not header:
        raise SignatureError("missing Paddle-Signature")
    parts: dict[str, list[str]] = {}
    for item in header.split(";"):
        k, _, v = item.partition("=")
        parts.setdefault(k.strip(), []).append(v.strip())
    try:
        ts = int(parts["ts"][0])
    except (KeyError, ValueError, IndexError):
        raise SignatureError("malformed Paddle-Signature") from None
    if abs((now or time.time()) - ts) > MAX_SKEW_SECONDS:
        raise SignatureError("stale Paddle-Signature timestamp")
    expected = hmac.new(secret.encode(), f"{ts}:".encode() + body, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, h1) for h1 in parts.get("h1", [])):
        raise SignatureError("Paddle-Signature does not match")


def api_base() -> str:
    return "https://api.paddle.com" if get_settings().paddle_environment == "production" \
        else "https://sandbox-api.paddle.com"


def customer_email(customer_id: str) -> str | None:
    key = get_settings().paddle_api_key
    if not key:
        return None
    r = httpx.get(f"{api_base()}/customers/{customer_id}", headers={"Authorization": f"Bearer {key}"}, timeout=8)
    r.raise_for_status()
    return (r.json().get("data") or {}).get("email")
