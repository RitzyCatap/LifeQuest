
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

SESSION_IDLE_TIMEOUT_MINUTES = 15

FORGOT_PASSWORD_THRESHOLD = 2

LOCKOUT_FAILURE_THRESHOLD = 3

LOCKOUT_DURATIONS = {
    1: 15,
    2: 30,
    3: 60,
}

IP_BLOCK_THRESHOLD = 10
IP_BLOCK_WINDOW_MINUTES = 10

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