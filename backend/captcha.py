import httpx

from config import (
    APP_ENV,
    RECAPTCHA_SECRET_KEY,
    RECAPTCHA_ALLOWED_HOSTNAMES,
    RECAPTCHA_USING_TEST_KEYS,
)


RECAPTCHA_VERIFY_URL = (
    "https://www.google.com/recaptcha/api/siteverify"
)

RECAPTCHA_TIMEOUT_SECONDS = 10.0


async def verify_captcha(captcha_token: str) -> bool:
    """
    Verify a Google reCAPTCHA v2 token on the server.

    Returns True only when Google confirms that the
    CAPTCHA token is valid and the applicable hostname
    requirements are satisfied.

    Missing tokens, invalid tokens, and verification
    service failures are rejected.
    """

    if not captcha_token or not captcha_token.strip():
        return False

    payload = {
        "secret": RECAPTCHA_SECRET_KEY,
        "response": captcha_token,
    }

    try:
        async with httpx.AsyncClient(
            timeout=RECAPTCHA_TIMEOUT_SECONDS
        ) as client:
            response = await client.post(
                RECAPTCHA_VERIFY_URL,
                data=payload,
            )

            response.raise_for_status()

            result = response.json()

            if not isinstance(result, dict):
                return False

            if result.get("success") is not True:
                return False

            # Google's public testing keys do not provide
            # real hostname verification.
            if RECAPTCHA_USING_TEST_KEYS:
                return APP_ENV == "development"

            # Validate the hostname for actual CAPTCHA keys.
            hostname = result.get("hostname")

            if not isinstance(hostname, str):
                return False

            return (
                hostname.strip().lower()
                in RECAPTCHA_ALLOWED_HOSTNAMES
            )

    except (httpx.HTTPError, ValueError):
        return False