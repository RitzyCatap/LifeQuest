
import re
import ssl
import smtplib

from email.message import EmailMessage
from email.utils import formataddr

from config import (
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    SMTP_SENDER_NAME,
    SMTP_TIMEOUT_SECONDS,
    OTP_EXPIRY_MINUTES,
)


# ==========================================
# EMAIL OTP DELIVERY
# ==========================================

def send_registration_otp(
    recipient_email: str,
    otp: str,
) -> bool:
    """
    Send a registration verification OTP through
    Gmail SMTP using encrypted STARTTLS.

    Returns True when the SMTP server accepts
    the email, otherwise False.
    """

    if not recipient_email or not recipient_email.strip():
        return False

    if not isinstance(otp, str):
        return False

    if not re.fullmatch(r"[0-9]{6}", otp):
        return False

    try:
        message = EmailMessage()

        message["Subject"] = "LifeQuest - Email Verification"

        message["From"] = formataddr(
            (SMTP_SENDER_NAME, SMTP_USERNAME)
        )

        message["To"] = recipient_email.strip()

        message.set_content(
            f"""Welcome to LifeQuest!

Thank you for creating your LifeQuest account.

Your email verification code is:

{otp}

This code will expire in {OTP_EXPIRY_MINUTES} minutes.

Do not share this code with anyone.

If you did not request this verification code,
you may safely ignore this email.

Best regards,
The LifeQuest Team
"""
        )

        ssl_context = ssl.create_default_context()

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        ) as server:

            server.ehlo()

            server.starttls(context=ssl_context)

            server.ehlo()

            server.login(
                SMTP_USERNAME,
                SMTP_PASSWORD,
            )

            server.send_message(message)

        return True

    except (smtplib.SMTPException, OSError, ValueError):
        return False
