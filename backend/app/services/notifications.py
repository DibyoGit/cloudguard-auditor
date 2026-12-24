"""E-mail notifications.

With SMTP_HOST configured, mail is sent over SMTP (STARTTLS by default). Without it,
messages are stored in the `notifications` table with status LOGGED and are NOT
delivered; the platform admin outbox shows them in development only. Bodies of
sensitive messages (password reset, invitations) are never written to application logs.
"""

from __future__ import annotations

import logging
import smtplib
import ssl
import uuid
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models import Notification

log = logging.getLogger("cloudguard.notifications")


def send_email(
    db: Session,
    *,
    to: str,
    subject: str,
    body: str,
    kind: str,
    org_id: uuid.UUID | None = None,
    sensitive: bool = False,
    attachments: list[tuple[str, bytes, str]] | None = None,
) -> Notification:
    settings = get_settings()
    note = Notification(
        organization_id=org_id, recipient=to[:320], subject=subject[:300], body=body, kind=kind, status="LOGGED", sensitive=sensitive
    )
    if settings.smtp_host:
        msg = EmailMessage()
        msg["From"] = settings.mail_from
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        for name, data, mime in attachments or []:
            maintype, _, subtype = mime.partition("/")
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as smtp:
                if settings.smtp_starttls:
                    smtp.starttls(context=ssl.create_default_context())
                if settings.smtp_username:
                    smtp.login(settings.smtp_username, settings.smtp_password or "")
                smtp.send_message(msg)
            note.status = "SENT"
        except (OSError, smtplib.SMTPException) as exc:
            note.status, note.error = "FAILED", type(exc).__name__
            log.warning("e-mail %s to org %s failed: %s", kind, org_id, type(exc).__name__)
    else:
        log.info("SMTP not configured: %s e-mail stored in outbox (not delivered)", kind)
    db.add(note)
    return note
