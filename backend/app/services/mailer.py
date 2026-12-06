"""Outgoing email over SMTP. Sending is best-effort: callers record whether it worked."""
from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from app.core.config import get_settings

logger = logging.getLogger("cyberfort.mail")


def configured() -> bool:
    s = get_settings()
    return bool(s.smtp_host and s.smtp_from)


def send(to: str, subject: str, text: str) -> bool:
    s = get_settings()
    if not configured():
        logger.warning("SMTP is not configured; email to %s not sent", to)
        return False
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = s.smtp_from, to, subject
    if s.support_email:
        msg["Reply-To"] = s.support_email
    msg.set_content(text)
    try:
        ctx = ssl.create_default_context()
        if s.smtp_tls == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=20, context=ctx)
        else:
            server = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=20)
        with server:
            if s.smtp_tls == "starttls":
                server.starttls(context=ctx)
            if s.smtp_username:
                server.login(s.smtp_username, s.smtp_password or "")
            server.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException):
        logger.exception("sending email to %s failed", to)
        return False


def licence_email(key: str, seats: int, expires_at) -> tuple[str, str]:
    s = get_settings()
    site = (s.public_url or "").rstrip("/")
    until = f"It is valid until {expires_at:%d %B %Y}." if expires_at else "It does not expire."
    seat_text = "1 computer" if seats == 1 else f"{seats} computers"
    body = f"""Thank you for buying {s.product_name}.

Your licence key:

    {key}

It covers {seat_text}. {until}

To activate it:
1. Open {s.product_name} from the system tray (or the Start menu).
2. Choose "Enter licence key", paste the key above and press Activate.

{"Download the installer: " + site + "/download/windows" if site else ""}

Keep this email: you need the key again if you reinstall Windows.
{"Questions? Reply to this email or write to " + s.support_email + "." if s.support_email else ""}
"""
    return f"Your {s.product_name} licence key", body
