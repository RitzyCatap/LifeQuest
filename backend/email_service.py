
import re
import ssl
import smtplib
from ipaddress import ip_address as parse_ip_address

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
    LOCKOUT_FAILURE_THRESHOLD,
    LOCKOUT_DURATIONS,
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


# ==========================================
# ACCOUNT LOCKOUT SECURITY NOTIFICATION
# ==========================================

def send_account_lockout_notification(
    recipient_email: str,
    failed_attempts: int,
    lockout_tier: int,
    ip_address: str,
) -> bool:

    """
    Send a security notification when a new
    account lockout has been triggered.

    This function must only be called after
    the account lockout transaction commits.

    Returns True when the SMTP server accepts
    the notification, otherwise False.
    """

    # ======================================
    # 1. VALIDATE RECIPIENT EMAIL
    # ======================================

    if not isinstance(recipient_email, str):
        return False

    recipient_email = recipient_email.strip()

    if not recipient_email:
        return False

    if len(recipient_email) > 100:
        return False

    if not re.fullmatch(
        r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+",
        recipient_email,
    ):
        return False

    # ======================================
    # 2. VALIDATE LOCKOUT INFORMATION
    # ======================================

    if type(failed_attempts) is not int:
        return False

    if type(lockout_tier) is not int:
        return False

    if failed_attempts < LOCKOUT_FAILURE_THRESHOLD:
        return False

    if failed_attempts % LOCKOUT_FAILURE_THRESHOLD != 0:
        return False

    if lockout_tier not in LOCKOUT_DURATIONS:
        return False

    expected_tier = min(
        failed_attempts // LOCKOUT_FAILURE_THRESHOLD,
        max(LOCKOUT_DURATIONS),
    )

    if lockout_tier != expected_tier:
        return False

    lockout_duration = LOCKOUT_DURATIONS[
        lockout_tier
    ]

    # ======================================
    # 3. VALIDATE IP ADDRESS
    # ======================================

    if not isinstance(ip_address, str):
        return False

    try:

        parsed_ip = parse_ip_address(
            ip_address
        )

        if getattr(
            parsed_ip,
            "scope_id",
            None,
        ) is not None:

            return False

        mapped_ip = getattr(
            parsed_ip,
            "ipv4_mapped",
            None,
        )

        if mapped_ip is not None:

            parsed_ip = mapped_ip

        normalized_ip = str(parsed_ip)

    except ValueError:

        return False

    # ======================================
    # 4. PREPARE SECURITY EMAIL
    # ======================================

    try:

        message = EmailMessage()

        message["Subject"] = (
            "LifeQuest - Security Alert: "
            "Temporary Account Lockout"
        )

        message["From"] = formataddr(
            (SMTP_SENDER_NAME, SMTP_USERNAME)
        )

        message["To"] = recipient_email

        message.set_content(
            f"""LifeQuest Security Alert

Multiple unsuccessful login attempts have been
detected on your LifeQuest account.

As a security precaution, your account has been
temporarily locked.

Security event details:

Failed login attempts: {failed_attempts}
Lockout level: Tier {lockout_tier}
Lockout duration: {lockout_duration} seconds
Source IP address: {normalized_ip}

If you did not make these login attempts, please
reset your password using the Forgot Password
feature on LifeQuest.

Never share your password, verification codes,
or security answers with anyone.

LifeQuest will never ask you to provide your
password through email.

Best regards,
The LifeQuest Security Team

This is an automated security notification.
Please do not reply to this email.
"""
        )

        # ==================================
        # 5. ESTABLISH SECURE SMTP CONNECTION
        # ==================================

        ssl_context = ssl.create_default_context()

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        ) as server:

            server.ehlo()

            server.starttls(
                context=ssl_context
            )

            server.ehlo()

            server.login(
                SMTP_USERNAME,
                SMTP_PASSWORD,
            )

            refused_recipients = (
                server.send_message(message)
            )

            if refused_recipients:
                return False

        # ==================================
        # 6. RETURN DELIVERY RESULT
        # ==================================

        return True

    except (
        smtplib.SMTPException,
        OSError,
        ValueError,
    ):

        return False



# ==========================================
# LOGIN OTP EMAIL
# ==========================================

def send_login_otp(
    recipient_email: str,
    otp: str,
) -> bool:

    """
    Send a login verification code to the
    registered email address.

    Return True if the SMTP server accepts
    the email, otherwise return False.
    """

    if not isinstance(recipient_email, str):
        return False

    recipient_email = recipient_email.strip()

    if not recipient_email:
        return False

    if len(recipient_email) > 100:
        return False

    if not re.fullmatch(
        r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+",
        recipient_email,
    ):
        return False

    if not isinstance(otp, str):
        return False

    if not re.fullmatch(r"[0-9]{6}", otp):
        return False

    try:

        message = EmailMessage()

        message["Subject"] = (
            "LifeQuest - Login Verification"
        )

        message["From"] = formataddr(
            (
                SMTP_SENDER_NAME,
                SMTP_USERNAME,
            )
        )

        message["To"] = recipient_email

        message.set_content(
            f"""LifeQuest Login Verification

A login attempt has been made on your
LifeQuest account.

Your login verification code is:

{otp}

This code will expire in
{OTP_EXPIRY_MINUTES} minutes.

Enter this code on the LifeQuest login
verification page to continue.

Do not share this code with anyone.

If you did not attempt to log in, do not
use this code. We recommend reviewing
your account security and changing
your password.

Best regards,
The LifeQuest Security Team

This is an automated security notification.
Please do not reply to this email.
"""
        )

        ssl_context = ssl.create_default_context()

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        ) as server:

            server.ehlo()

            server.starttls(
                context=ssl_context,
            )

            server.ehlo()

            server.login(
                SMTP_USERNAME,
                SMTP_PASSWORD,
            )

            refused_recipients = (
                server.send_message(message)
            )

            if refused_recipients:
                return False

        return True

    except (
        smtplib.SMTPException,
        OSError,
        ValueError,
    ):
        return False


# ==========================================
# PASSWORD RECOVERY OTP EMAIL
# ==========================================

def send_password_recovery_otp(
    recipient_email: str,
    otp: str,
    purpose: str,
) -> bool:

    if purpose not in (
        "forgot_password",
        "change_password",
    ):
        return False

    if not isinstance(recipient_email, str):
        return False

    recipient_email = recipient_email.strip()

    if not recipient_email or len(recipient_email) > 100:
        return False

    if not re.fullmatch(
        r"[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+",
        recipient_email,
    ):
        return False

    if not isinstance(otp, str):
        return False

    if not re.fullmatch(r"[0-9]{6}", otp):
        return False

    action = (
        "Password Reset"
        if purpose == "forgot_password"
        else "Password Change"
    )

    try:

        message = EmailMessage()

        message["Subject"] = (
            f"LifeQuest - {action} Verification"
        )

        message["From"] = formataddr(
            (
                SMTP_SENDER_NAME,
                SMTP_USERNAME,
            )
        )

        message["To"] = recipient_email

        message.set_content(
            f"""LifeQuest {action} Verification

A password-related request has been made
on your LifeQuest account.

Your verification code is:

{otp}

This code is valid for up to
{OTP_EXPIRY_MINUTES} minutes.

Enter this code on the LifeQuest
verification page to continue.

You will also need to answer your
registered authentication questions.

Do not share this code with anyone.

If you did not request this action,
ignore this email and review your
account security.

Best regards,
The LifeQuest Security Team

This is an automated security notification.
Please do not reply to this email.
"""
        )

        ssl_context = ssl.create_default_context()

        with smtplib.SMTP(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        ) as server:

            server.ehlo()

            server.starttls(
                context=ssl_context,
            )

            server.ehlo()

            server.login(
                SMTP_USERNAME,
                SMTP_PASSWORD,
            )

            refused_recipients = (
                server.send_message(message)
            )

            if refused_recipients:
                return False

        return True

    except (
        smtplib.SMTPException,
        OSError,
        ValueError,
    ):
        return False