
import os
import base64
import binascii

from pathlib import Path
from dotenv import load_dotenv

# ==========================================
# LOAD ENVIRONMENT CONFIGURATION
# ==========================================

load_dotenv(
    Path(__file__).resolve().parent / ".env"
)

# ==========================================
# FIXED SECURITY SETTINGS
# ==========================================

OTP_EXPIRY_MINUTES = 5

OTP_MAX_ATTEMPTS = 3

OTP_MAX_RESENDS = 3

OTP_RESEND_COOLDOWN_SECONDS = 60

LOGIN_CHALLENGE_EXPIRY_MINUTES = 10

SESSION_IDLE_TIMEOUT_MINUTES = 15

FORGOT_PASSWORD_THRESHOLD = 2

# ==========================================
# PASSWORD RECOVERY SECURITY SETTINGS
# ==========================================

PASSWORD_RECOVERY_CHALLENGE_EXPIRY_MINUTES = 15

PASSWORD_RECOVERY_MAX_ANSWER_ATTEMPTS = 3

PASSWORD_HISTORY_LIMIT = 5

LOCKOUT_FAILURE_THRESHOLD = 3

LOCKOUT_DURATIONS = {
    1: 15,
    2: 30,
    3: 60,
}

IP_BLOCK_THRESHOLD = 10
IP_BLOCK_WINDOW_MINUTES = 10
IP_BLOCK_DURATION_MINUTES = 10

# ==========================================
# SECRET KEY CONFIGURATION
# ==========================================

def load_secret_key(
    variable_name: str,
) -> bytes:

    encoded_key = os.getenv(variable_name)

    if not encoded_key:
        raise RuntimeError(
            f"Missing environment variable: "
            f"{variable_name}"
        )

    try:
        key = base64.b64decode(
            encoded_key,
            validate=True,
        )

    except (ValueError, binascii.Error):
        raise RuntimeError(
            f"{variable_name} must contain "
            "a valid Base64-encoded key."
        ) from None

    if len(key) != 32:
        raise RuntimeError(
            f"{variable_name} must decode "
            "to exactly 32 bytes."
        )

    return key

AES_ENCRYPTION_KEY = load_secret_key(
    "AES_ENCRYPTION_KEY"
)

OTP_SECRET_KEY = load_secret_key(
    "OTP_SECRET_KEY"
)

if AES_ENCRYPTION_KEY == OTP_SECRET_KEY:
    raise RuntimeError(
        "AES and OTP secret keys must be different."
    )


# Google reCAPTCHA v2 Configuration
RECAPTCHA_SITE_KEY = os.getenv("RECAPTCHA_SITE_KEY")
RECAPTCHA_SECRET_KEY = os.getenv("RECAPTCHA_SECRET_KEY")

if not RECAPTCHA_SITE_KEY:
    raise ValueError("RECAPTCHA_SITE_KEY is not configured.")

if not RECAPTCHA_SECRET_KEY:
    raise ValueError("RECAPTCHA_SECRET_KEY is not configured.")


# Application Environment
APP_ENV = os.getenv("APP_ENV", "production").strip().lower()

if APP_ENV not in {"development", "production"}:
    raise ValueError("Invalid APP_ENV configuration.")


# CAPTCHA Allowed Hostnames
RECAPTCHA_ALLOWED_HOSTNAMES = {
    hostname.strip().lower()
    for hostname in os.getenv(
        "RECAPTCHA_ALLOWED_HOSTNAMES", ""
    ).split(",")
    if hostname.strip()
}

if not RECAPTCHA_ALLOWED_HOSTNAMES:
    raise ValueError(
        "RECAPTCHA_ALLOWED_HOSTNAMES is not configured."
    )


# Prevent development testing keys in production
RECAPTCHA_TEST_SITE_KEY = (
    "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"
)

RECAPTCHA_TEST_SECRET_KEY = (
    "6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe"
)

RECAPTCHA_USING_TEST_KEYS = (
    RECAPTCHA_SITE_KEY == RECAPTCHA_TEST_SITE_KEY
    or RECAPTCHA_SECRET_KEY == RECAPTCHA_TEST_SECRET_KEY
)

if APP_ENV != "development" and RECAPTCHA_USING_TEST_KEYS:
    raise ValueError(
        "reCAPTCHA testing keys are not allowed in production."
    )



# ==========================================
# Gmail SMTP Configuration
# ==========================================

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
SMTP_SENDER_NAME = os.getenv("SMTP_SENDER_NAME", "LifeQuest")

SMTP_TIMEOUT_SECONDS = 15

if not SMTP_USERNAME:
    raise ValueError("SMTP_USERNAME is not configured.")

if not SMTP_PASSWORD:
    raise ValueError("SMTP_PASSWORD is not configured.")
