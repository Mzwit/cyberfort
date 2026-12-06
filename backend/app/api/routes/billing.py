"""Payment-provider webhooks that turn payments into licence keys."""
from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.api.deps import DB
from app.core.config import get_settings
from app.core.db import session_factory
from app.models import BillingEvent, Licence
from app.services import audit, licensing, mailer, paddle

router = APIRouter(prefix="/billing", tags=["billing"])
logger = logging.getLogger("cyberfort.billing")


def _ts(v: str | None) -> datetime | None:
    return datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None


def _seats(items: list[dict]) -> int:
    price_id = get_settings().paddle_price_id
    qty = [int(i.get("quantity") or 1) for i in items if not price_id or (i.get("price") or {}).get("id") == price_id]
    return max(1, min(1000, sum(qty) or 1))


def send_licence_email(licence_id: uuid.UUID, to: str, key: str) -> None:
    with session_factory()() as db:
        lic = db.get(Licence, licence_id)
        if lic is None:
            return
        subject, body = mailer.licence_email(key, lic.seats, lic.expires_at)
        ok = mailer.send(to, subject, body)
        if ok:
            lic.emailed_at = datetime.now(UTC)
        audit.record(db, action="licence.email", actor_type="system", organisation_id=lic.organisation_id,
                     target_type="licence", target_id=lic.id, outcome="success" if ok else "failure")
        db.commit()


def _by_ref(db, ref: str | None) -> Licence | None:
    if not ref:
        return None
    return db.scalar(select(Licence).where(Licence.provider == "paddle", Licence.provider_ref == ref).with_for_update())


def _process(db, event: dict, org_id: uuid.UUID, now: datetime) -> tuple[str, Licence | None, tuple[str, str] | None]:
    """Returns (outcome, licence, (email, key) to send or None)."""
    s = get_settings()
    grace = timedelta(days=s.licence_grace_days)
    etype, data = event.get("event_type", ""), event.get("data") or {}

    if etype == "transaction.completed":
        sub_id, txn_id = data.get("subscription_id"), data.get("id")
        period_end = _ts((data.get("billing_period") or {}).get("ends_at"))
        seats = _seats(data.get("items") or [])
        if sub_id and (lic := _by_ref(db, sub_id)) is not None:
            if period_end:
                lic.expires_at = max(lic.expires_at or now, period_end + grace)
            lic.seats, lic.status, lic.revoked_at = seats, "active", None
            return "renewed", lic, None
        if not sub_id and _by_ref(db, txn_id) is not None:
            return "duplicate", None, None
        expires = period_end + grace if period_end else now + timedelta(days=s.licence_one_time_days)
        cust = data.get("customer_id")
        email = (data.get("custom_data") or {}).get("email")
        if cust and not email:
            email = paddle.customer_email(cust)  # network errors propagate: Paddle retries the webhook
        lic, key = licensing.create_licence(db, organisation_id=org_id, seats=seats, plan="personal",
                                            expires_at=expires, customer_email=email, provider="paddle",
                                            provider_ref=sub_id or txn_id, provider_customer_id=cust)
        return ("created" if email else "created_no_email"), lic, ((email, key) if email else None)

    if etype in ("subscription.activated", "subscription.updated", "subscription.resumed",
                 "subscription.paused", "subscription.canceled"):
        lic = _by_ref(db, data.get("id"))
        if lic is None:
            return "ignored_unknown_subscription", None, None
        st = data.get("status")
        if st in ("active", "trialing", "past_due"):
            end = _ts((data.get("current_billing_period") or {}).get("ends_at"))
            if end:
                lic.expires_at = end + grace
            lic.seats = _seats(data.get("items") or []) if data.get("items") else lic.seats
            return "updated", lic, None
        if st in ("paused", "canceled"):
            lic.expires_at = min(lic.expires_at or now, now)
            return st, lic, None
        return "ignored_status", lic, None

    if etype in ("adjustment.created", "adjustment.updated"):
        if data.get("action") == "refund" and data.get("status") == "approved" and data.get("type") == "full":
            lic = _by_ref(db, data.get("subscription_id")) or _by_ref(db, data.get("transaction_id"))
            if lic is None:
                return "ignored_unknown_refund", None, None
            lic.status, lic.revoked_at = "revoked", now
            licensing.release_devices(db, lic)
            return "refunded", lic, None
        return "ignored_adjustment", None, None

    return "ignored", None, None


@router.post("/paddle/webhook", include_in_schema=False)
async def paddle_webhook(request: Request, db: DB, background: BackgroundTasks):
    s = get_settings()
    if not s.paddle_webhook_secret:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    body = await request.body()
    try:
        paddle.verify_signature(request.headers.get("paddle-signature"), body, s.paddle_webhook_secret)
    except paddle.SignatureError as exc:
        logger.warning("rejected Paddle webhook: %s", exc)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid signature") from None
    try:
        event = json.loads(body)
        event_id, etype = str(event["event_id"]), str(event["event_type"])
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Malformed event") from None
    org = licensing.consumer_org(db)
    if org is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Consumer organisation is not configured")
    if db.scalar(select(BillingEvent.id).where(BillingEvent.provider == "paddle", BillingEvent.event_id == event_id)):
        return {"status": "duplicate"}
    now = datetime.now(UTC)
    try:
        outcome, lic, send = _process(db, event, org.id, now)
    except httpx.HTTPError:
        db.rollback()
        logger.exception("Paddle API call failed while processing %s", event_id)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Upstream lookup failed; retry") from None
    db.add(BillingEvent(provider="paddle", event_id=event_id, event_type=etype[:80], outcome=outcome,
                        licence_id=lic.id if lic else None, payload=event))
    if lic is not None:
        audit.record(db, action=f"licence.{outcome}", actor_type="system", organisation_id=org.id,
                     target_type="licence", target_id=lic.id,
                     details={"provider": "paddle", "event_id": event_id, "event_type": etype})
    try:
        db.commit()
    except IntegrityError:  # the same event delivered twice at once
        db.rollback()
        return {"status": "duplicate"}
    if send is not None:
        background.add_task(send_licence_email, lic.id, send[0], send[1])
    return {"status": outcome}
