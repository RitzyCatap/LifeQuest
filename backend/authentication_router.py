
from fastapi import (
    APIRouter,
    HTTPException,
    Request,
    Response,
)

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy.exc import SQLAlchemyError

from authentication_service import process_login

from database import (
    complete_login,
    validate_session,
    logout_session,
    normalize_ip_address,
    resend_login_otp,
)

from schemas import (
    LoginSchema,
    LoginOTPVerificationSchema,
    LoginOTPResendSchema,
)

from config import (
    APP_ENV,
    SESSION_IDLE_TIMEOUT_MINUTES,
)

from email_service import send_login_otp


router = APIRouter(
    tags=["Authentication"],
)

SESSION_COOKIE_NAME = "lifequest_session"
CSRF_HEADER_NAME = "X-CSRF-Token"

SECURE_COOKIE = APP_ENV == "production"


# ==========================================
# REQUEST SECURITY HELPERS
# ==========================================

def get_request_ip(request: Request) -> str:

    if request.client is None:
        raise HTTPException(
            status_code=400,
            detail="Invalid client connection.",
        )

    try:
        return normalize_ip_address(
            request.client.host
        )

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid client connection.",
        ) from None


def get_session_token(request: Request) -> str:

    token = request.cookies.get(
        SESSION_COOKIE_NAME
    )

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
        )

    return token


def clear_session_cookie(response: Response):

    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        secure=SECURE_COOKIE,
        httponly=True,
        samesite="strict",
    )


def authentication_error(
    status_code: int,
    message: str,
    result: str,
    **extra,
):

    return JSONResponse(
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
        },
        content={
            "message": message,
            "result": result,
            **extra,
        },
    )


def session_error(result: str):

    if result == "invalid_csrf":

        return authentication_error(
            403,
            "Invalid security token.",
            "invalid_csrf",
        )

    if result == "ip_blocked":

        return authentication_error(
            429,
            "Access is temporarily restricted.",
            "ip_blocked",
        )

    if result in {
        "invalid_session",
        "session_expired",
    }:

        response = authentication_error(
            401,
            "Your session is invalid or has expired. "
            "Please log in again.",
            result,
        )

        clear_session_cookie(response)

        return response

    return authentication_error(
        500,
        "Authentication could not be completed.",
        "authentication_error",
    )


# ==========================================
# LOGIN ENDPOINT
# ==========================================

@router.post("/login")
async def login(
    credentials: LoginSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    user_agent = request.headers.get(
        "user-agent"
    )

    try:

        result = await run_in_threadpool(
            process_login,
            credentials,
            ip_address,
            user_agent,
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Login could not be completed.",
            "authentication_error",
        )

    outcome = result["result"]

    if outcome == "login_otp_required":

        email_sent = result.get(
            "email_sent",
            False,
        )

        return JSONResponse(
            status_code=200,
            headers={
                "Cache-Control": "no-store",
            },
            content={
                "result": "login_otp_required",
                "message": (
                    "Verification code sent to your email."
                    if email_sent
                    else "Verification email could not be sent."
                ),
                "otp_required": True,
                "email_sent": email_sent,
                "challenge_token": (
                    result["challenge_token"]
                ),
                "otp_expires_in_seconds": (
                    result["otp_expires_in_seconds"]
                ),
                "challenge_expires_in_seconds": (
                    result["challenge_expires_in_seconds"]
                ),
            },
        )

    if outcome == "invalid_credentials":

        return authentication_error(
            401,
            "Invalid username or password.",
            outcome,
            show_forgot_password=result.get(
                "show_forgot_password",
                False,
            ),
        )

    if outcome == "email_not_verified":

        return authentication_error(
            403,
            "Please verify your email before logging in.",
            outcome,
        )

    if outcome in {
        "account_locked",
        "ip_blocked",
        "login_otp_cooldown",
    }:

        messages = {
            "account_locked": (
                "Your account is temporarily locked."
            ),
            "ip_blocked": (
                "Too many failed login attempts. "
                "Access is temporarily restricted."
            ),
            "login_otp_cooldown": (
                "Please wait before requesting "
                "another verification code."
            ),
        }

        remaining = result.get(
            "remaining_seconds",
            0,
        )

        response = authentication_error(
            429,
            messages[outcome],
            outcome,
            remaining_seconds=remaining,
            show_forgot_password=result.get(
                "show_forgot_password",
                False,
            ),
        )

        if remaining > 0:

            response.headers["Retry-After"] = str(
                remaining
            )

        return response

    return authentication_error(
        500,
        "Login could not be completed.",
        "authentication_error",
    )


# ==========================================
# LOGIN OTP VERIFICATION ENDPOINT
# ==========================================

@router.post("/login/verify-otp")
async def verify_login_otp(
    verification: LoginOTPVerificationSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            complete_login,
            verification,
            ip_address,
            request.headers.get("user-agent"),
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Login verification could not be completed.",
            "authentication_error",
        )

    outcome = result["result"]

    if outcome == "login_success":

        response = JSONResponse(
            status_code=200,
            headers={
                "Cache-Control": "no-store",
            },
            content={
                "result": "login_success",
                "message": "Login successful.",
                "authenticated": True,
                "is_admin": result["is_admin"],
                "csrf_token": result["csrf_token"],
                "idle_timeout_seconds": (
                    result["idle_timeout_seconds"]
                ),
            },
        )

        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=result["session_token"],
            httponly=True,
            secure=SECURE_COOKIE,
            samesite="strict",
            path="/",
        )

        return response

    if outcome == "attempts_exceeded":

        return authentication_error(
            429,
            "Maximum verification attempts reached. "
            "Please log in again.",
            outcome,
        )

    if outcome in {
        "invalid_challenge",
        "invalid_otp",
        "otp_expired",
        "challenge_expired",
    }:

        return authentication_error(
            400,
            "Invalid or expired verification code.",
            outcome,
        )

    if outcome in {
        "ip_blocked",
        "account_locked",
    }:

        return authentication_error(
            429,
            "Authentication is temporarily restricted.",
            outcome,
        )

    return authentication_error(
        500,
        "Login verification could not be completed.",
        "authentication_error",
    )


# ==========================================
# AUTHENTICATED SESSION STATUS
# ==========================================

@router.get("/session")
async def session_status(request: Request):

    session_token = get_session_token(request)

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            validate_session,
            session_token,
            ip_address,
            refresh_activity=False,
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Session validation could not be completed.",
            "authentication_error",
        )

    if result["result"] != "session_valid":

        return session_error(
            result["result"]
        )

    return JSONResponse(
        headers={
            "Cache-Control": "no-store",
        },
        content={
            "result": "session_valid",
            "authenticated": True,
            "user_id": result["user_id"],
            "is_admin": result["is_admin"],
            "idle_timeout_seconds": (
                SESSION_IDLE_TIMEOUT_MINUTES * 60
            ),
        },
    )


# ==========================================
# SESSION ACTIVITY ENDPOINT
# ==========================================

@router.post("/session/activity")
async def session_activity(request: Request):

    session_token = get_session_token(request)

    ip_address = get_request_ip(request)

    csrf_token = request.headers.get(
        CSRF_HEADER_NAME
    )

    try:

        result = await run_in_threadpool(
            validate_session,
            session_token,
            ip_address,
            csrf_token=csrf_token,
            require_csrf=True,
            refresh_activity=True,
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Session activity could not be updated.",
            "authentication_error",
        )

    if result["result"] != "session_valid":

        return session_error(
            result["result"]
        )

    return JSONResponse(
        headers={
            "Cache-Control": "no-store",
        },
        content={
            "result": "session_valid",
            "idle_timeout_seconds": (
                SESSION_IDLE_TIMEOUT_MINUTES * 60
            ),
        },
    )


# ==========================================
# SECURE LOGOUT ENDPOINT
# ==========================================

@router.post("/logout")
async def logout(request: Request):

    session_token = get_session_token(request)

    ip_address = get_request_ip(request)

    csrf_token = request.headers.get(
        CSRF_HEADER_NAME,
        "",
    )

    try:

        result = await run_in_threadpool(
            logout_session,
            session_token,
            csrf_token,
            ip_address,
            request.headers.get("user-agent"),
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Logout could not be completed.",
            "authentication_error",
        )

    if result["result"] != "logout_success":

        return session_error(
            result["result"]
        )

    response = JSONResponse(
        headers={
            "Cache-Control": "no-store",
        },
        content={
            "result": "logout_success",
            "message": "Logged out successfully.",
        },
    )

    clear_session_cookie(response)

    return response



# ==========================================
# LOGIN OTP RESEND ENDPOINT
# ==========================================

@router.post("/login/resend-otp")
async def resend_login_verification_code(
    verification: LoginOTPResendSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            resend_login_otp,
            verification,
            ip_address,
            request.headers.get("user-agent"),
        )

    except SQLAlchemyError:

        return authentication_error(
            500,
            "Verification code could not be resent.",
            "authentication_error",
        )

    outcome = result["result"]

    if outcome == "otp_resent":

        notification = result["login_otp_notification"]

        email_sent = await run_in_threadpool(
            send_login_otp,
            notification["recipient_email"],
            notification["otp"],
        )

        return JSONResponse(
            headers={
                "Cache-Control": "no-store",
            },
            content={
                "result": "otp_resent",
                "message": (
                    "A new verification code was sent."
                    if email_sent
                    else "Verification email could not be sent."
                ),
                "email_sent": email_sent,
                "otp_expires_in_seconds": (
                    result["otp_expires_in_seconds"]
                ),
                "remaining_resends": (
                    result["remaining_resends"]
                ),
            },
        )

    if outcome in {
        "invalid_challenge",
        "challenge_expired",
    }:

        return authentication_error(
            400,
            "Invalid or expired login challenge.",
            outcome,
        )

    messages = {
        "resend_cooldown": (
            "Please wait before requesting another code."
        ),
        "resend_limit_reached": (
            "Maximum resend requests reached."
        ),
        "attempts_exceeded": (
            "Maximum verification attempts reached."
        ),
        "account_locked": (
            "Your account is temporarily locked."
        ),
        "ip_blocked": (
            "Access is temporarily restricted."
        ),
    }

    if outcome in messages:

        remaining = result.get(
            "remaining_seconds",
            0,
        )

        response = authentication_error(
            429,
            messages[outcome],
            outcome,
            remaining_seconds=remaining,
        )

        if remaining > 0:

            response.headers["Retry-After"] = str(
                remaining
            )

        return response

    return authentication_error(
        500,
        "Verification code could not be resent.",
        "authentication_error",
    )