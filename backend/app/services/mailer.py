"""
CyberShield AI — SMTP Email Delivery Service

Sends real transactional emails (account invitations and password reset links)
using configured SMTP with TLS (e.g., Gmail SMTP + Google App Password).

Security guarantees:
- Never simulates successful email delivery.
- Raises EmailDeliveryUnavailableError if SMTP is not configured.
- Never logs SMTP credentials, App Passwords, or raw action tokens.
"""

import logging
import smtplib
from email.message import EmailMessage

from app.config import settings

logger = logging.getLogger("cybershield.mailer")


class EmailDeliveryError(Exception):
    """Raised when an email fails to send via SMTP."""


class EmailDeliveryUnavailableError(EmailDeliveryError):
    """Raised when SMTP is not configured in the current environment."""


def _send_email(to_email: str, subject: str, body_text: str) -> None:
    """Transmit a plain-text transactional email via configured SMTP + TLS."""
    if not settings.is_smtp_configured:
        raise EmailDeliveryUnavailableError(
            "Email delivery is unavailable because SMTP is not configured. "
            "Configure SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD, and SMTP_FROM_EMAIL "
            "in your local backend/.env file."
        )

    from_addr = settings.SMTP_FROM_EMAIL.strip() or settings.SMTP_USERNAME.strip()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = to_email
    msg.set_content(body_text)

    try:
        with smtplib.SMTP(settings.SMTP_HOST.strip(), settings.SMTP_PORT, timeout=15) as server:
            server.ehlo()
            if settings.SMTP_USE_TLS:
                server.starttls()
                server.ehlo()
            server.login(settings.SMTP_USERNAME.strip(), settings.SMTP_PASSWORD)
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        logger.error("SMTP delivery failed for recipient domain=%s (%s)", to_email.split("@")[-1], type(exc).__name__)
        raise EmailDeliveryError(
            "Failed to send email via the configured SMTP server. "
            "Verify SMTP settings and App Password in backend/.env."
        ) from exc


DEMO_EMAIL_NOTICE = "Demo Mode — No email was actually sent."


def build_invitation_email(
    to_email: str,
    full_name: str,
    role: str,
    invite_url: str,
    expires_hours: int,
) -> dict:
    """Build invitation email payload without transmitting it."""
    subject = "CyberShield AI — You're Invited to Set Up Your Account"
    body = (
        f"Hello {full_name},\n\n"
        f"An administrator has invited you to access CyberShield AI with the role '{role}'.\n\n"
        f"Use the link below to set your password and activate your session:\n"
        f"{invite_url}\n\n"
        f"This invitation link expires in {expires_hours} hours and can only be used once.\n\n"
        f"If you did not expect this invitation, please contact your SOC administrator."
    )
    return {
        "to_email": to_email,
        "subject": subject,
        "body": body,
        "action_url": invite_url,
        "notice": DEMO_EMAIL_NOTICE,
    }


def send_invitation_email(
    to_email: str,
    full_name: str,
    role: str,
    invite_url: str,
    expires_hours: int,
) -> None:
    """Send a single-use account invitation email containing a setup link."""
    payload = build_invitation_email(to_email, full_name, role, invite_url, expires_hours)
    _send_email(payload["to_email"], payload["subject"], payload["body"])


def build_password_reset_email(
    to_email: str,
    full_name: str,
    reset_url: str,
    expires_minutes: int,
) -> dict:
    """Build password reset email payload without transmitting it."""
    subject = "CyberShield AI — Password Reset Request"
    body = (
        f"Hello {full_name},\n\n"
        f"A password reset was requested for your CyberShield AI account.\n\n"
        f"Use the link below to choose a new password:\n"
        f"{reset_url}\n\n"
        f"This reset link expires in {expires_minutes} minutes and can only be used once.\n\n"
        f"If you did not request a password reset, you can safely ignore this email."
    )
    return {
        "to_email": to_email,
        "subject": subject,
        "body": body,
        "action_url": reset_url,
        "notice": DEMO_EMAIL_NOTICE,
    }


def send_password_reset_email(
    to_email: str,
    full_name: str,
    reset_url: str,
    expires_minutes: int,
) -> None:
    """Send a single-use password reset email containing a reset link."""
    payload = build_password_reset_email(to_email, full_name, reset_url, expires_minutes)
    _send_email(payload["to_email"], payload["subject"], payload["body"])
