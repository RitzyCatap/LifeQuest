from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy.exc import SQLAlchemyError

from authentication_router import (
    get_request_ip,
    get_session_token,
    clear_session_cookie,
    authentication_error,
    session_error,
    CSRF_HEADER_NAME,
)

from captcha import verify_captcha

from config import OTP_EXPIRY_MINUTES

from security import generate_recovery_token

from schemas import (
    ForgotPasswordSchema,
    ChangePasswordRequestSchema,
    RecoveryOTPVerificationSchema,
    RecoveryOTPResendSchema,
    RecoveryAnswersSchema,
    PasswordRecoveryCompletionSchema,
)

from password_recovery_service import (
    process_forgot_password,
    process_change_password,
    process_recovery_otp_resend,
)

from database import (
    verify_password_recovery_otp,
    verify_password_recovery_answers,
    complete_password_recovery,
)


router = APIRouter(
    tags=["Password Recovery"],
)


# ==========================================
# RECOVERY RESPONSE HELPERS
# ==========================================

def recovery_response(content: dict):

    return JSONResponse(
        status_code=200,
        headers={
            "Cache-Control": "no-store",
        },
        content=content,
    )


def recovery_server_error():

    return authentication_error(
        500,
        "Password recovery could not be completed.",
        "recovery_error",
    )


def recovery_error(result: dict):

    outcome = result["result"]

    errors = {
        "invalid_recovery": (
            400,
            "Invalid or expired recovery request.",
        ),
        "recovery_expired": (
            400,
            "Recovery request has expired.",
        ),
        "recovery_unavailable": (
            400,
            "Password recovery is unavailable.",
        ),
        "invalid_otp": (
            400,
            "Invalid or expired verification code.",
        ),
        "otp_expired": (
            400,
            "Invalid or expired verification code.",
        ),
        "otp_already_verified": (
            409,
            "Verification code has already been verified.",
        ),
        "otp_attempts_exceeded": (
            429,
            "Maximum verification attempts reached.",
        ),
        "recovery_cooldown": (
            429,
            "Please wait before requesting another code.",
        ),
        "resend_limit_reached": (
            429,
            "Maximum resend requests reached.",
        ),
        "recovery_restart_required": (
            400,
            "Please restart password recovery.",
        ),
        "otp_verification_required": (
            403,
            "Please verify your email code first.",
        ),
        "invalid_security_answers": (
            400,
            "One or more security answers are incorrect.",
        ),
        "answer_attempts_exceeded": (
            429,
            "Maximum security answer attempts reached.",
        ),
        "security_answers_required": (
            403,
            "Please verify your security answers first.",
        ),
        "password_reused": (
            400,
            "You cannot reuse a recent password.",
        ),
        "invalid_current_password": (
            400,
            "Current password is incorrect.",
        ),
        "ip_blocked": (
            429,
            "Access is temporarily restricted.",
        ),
    }

    if outcome not in errors:
        return recovery_server_error()

    status_code, message = errors[outcome]

    extra = {}

    for field in (
        "remaining_attempts",
        "remaining_seconds",
    ):

        if field in result:
            extra[field] = result[field]

    response = authentication_error(
        status_code,
        message,
        outcome,
        **extra,
    )

    remaining = extra.get(
        "remaining_seconds",
        0,
    )

    if status_code == 429 and remaining > 0:

        response.headers["Retry-After"] = str(
            remaining
        )

    return response


# ==========================================
# FORGOT PASSWORD ENDPOINT
# ==========================================

@router.post("/forgot-password")
async def forgot_password(
    recovery: ForgotPasswordSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    captcha_valid = await verify_captcha(
        recovery.captcha_token.get_secret_value()
    )

    if not captcha_valid:

        return authentication_error(
            400,
            "CAPTCHA verification failed.",
            "invalid_captcha",
        )

    try:

        result = await run_in_threadpool(
            process_forgot_password,
            recovery,
            ip_address,
        )

    except SQLAlchemyError:
        return recovery_server_error()

    outcome = result["result"]

    if outcome == "ip_blocked":
        return recovery_error(result)

    if outcome == "recovery_otp_required":

        challenge_token = result["challenge_token"]

    elif outcome in {
        "recovery_unavailable",
        "recovery_cooldown",
    }:

        # Return a dummy token to avoid exposing
        # whether the submitted email is registered.

        challenge_token = generate_recovery_token()

    else:
        return recovery_server_error()

    return recovery_response({
        "result": "recovery_otp_required",
        "message": (
            "If your account is eligible, "
            "a verification code will be sent "
            "to your registered email."
        ),
        "challenge_token": challenge_token,
        "otp_expiry_seconds": (
            OTP_EXPIRY_MINUTES * 60
        ),
    })


# ==========================================
# CHANGE PASSWORD ENDPOINT
# ==========================================

@router.post("/change-password")
async def change_password(
    recovery: ChangePasswordRequestSchema,
    request: Request,
):

    session_token = get_session_token(request)

    ip_address = get_request_ip(request)

    csrf_token = request.headers.get(
        CSRF_HEADER_NAME,
        "",
    )

    try:

        result = await run_in_threadpool(
            process_change_password,
            recovery,
            session_token,
            csrf_token,
            ip_address,
        )

    except SQLAlchemyError:
        return recovery_server_error()

    outcome = result["result"]

    if outcome in {
        "invalid_session",
        "session_expired",
        "invalid_csrf",
    }:

        return session_error(outcome)

    if outcome != "recovery_otp_required":
        return recovery_error(result)

    email_sent = result.get(
        "email_sent",
        False,
    )

    return recovery_response({
        "result": "recovery_otp_required",
        "message": (
            "Verification code sent to your email."
            if email_sent
            else "Verification email could not be sent."
        ),
        "challenge_token": result["challenge_token"],
        "email_sent": email_sent,
        "otp_expiry_seconds": (
            result["otp_expiry_seconds"]
        ),
    })


# ==========================================
# RECOVERY OTP VERIFICATION ENDPOINT
# ==========================================

@router.post("/recovery/verify-otp")
async def verify_recovery_otp(
    verification: RecoveryOTPVerificationSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            verify_password_recovery_otp,
            verification.challenge_token.get_secret_value(),
            verification.otp.get_secret_value(),
            ip_address,
        )

    except SQLAlchemyError:
        return recovery_server_error()

    outcome = result["result"]

    if outcome in {
        "invalid_recovery",
        "recovery_expired",
        "invalid_otp",
        "otp_expired",
    }:

        return authentication_error(
            400,
            "Invalid or expired verification code.",
            "invalid_otp",
        )

    if outcome != "security_answers_required":
        return recovery_error(result)

    questions = [
        {
            "question_id": question["question_id"],
            "question_text": question["question_text"],
        }
        for question in result["security_questions"]
    ]

    return recovery_response({
        "result": "security_answers_required",
        "message": (
            "Email verified. Please answer your "
            "registered authentication questions."
        ),
        "security_questions": questions,
    })


# ==========================================
# RECOVERY OTP RESEND ENDPOINT
# ==========================================

@router.post("/recovery/resend-otp")
async def resend_recovery_otp(
    verification: RecoveryOTPResendSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            process_recovery_otp_resend,
            verification,
            ip_address,
        )

    except SQLAlchemyError:
        return recovery_server_error()

    outcome = result["result"]

    if outcome in {
        "recovery_otp_resent",
        "invalid_recovery",
        "recovery_expired",
        "recovery_cooldown",
        "resend_limit_reached",
        "otp_attempts_exceeded",
        "recovery_restart_required",
    }:

        return recovery_response({
            "result": "recovery_otp_resent",
            "message": (
                "If your recovery request is eligible, "
                "a new verification code will be sent."
            ),
            "otp_expiry_seconds": (
                OTP_EXPIRY_MINUTES * 60
            ),
        })

    return recovery_error(result)


# ==========================================
# RECOVERY SECURITY ANSWERS ENDPOINT
# ==========================================

@router.post("/recovery/verify-answers")
async def verify_recovery_answers(
    verification: RecoveryAnswersSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    answers = {
        item.question_id: item.answer.get_secret_value()
        for item in verification.security_answers
    }

    try:

        result = await run_in_threadpool(
            verify_password_recovery_answers,
            verification.challenge_token.get_secret_value(),
            answers,
            ip_address,
        )

    except SQLAlchemyError:
        return recovery_server_error()

    if result["result"] != "password_reset_required":
        return recovery_error(result)

    return recovery_response({
        "result": "password_reset_required",
        "message": (
            "Security answers verified. "
            "Please enter your new password."
        ),
    })


# ==========================================
# COMPLETE PASSWORD RECOVERY ENDPOINT
# ==========================================

@router.post("/recovery/complete")
async def finish_password_recovery(
    recovery: PasswordRecoveryCompletionSchema,
    request: Request,
):

    ip_address = get_request_ip(request)

    try:

        result = await run_in_threadpool(
            complete_password_recovery,
            recovery,
            ip_address,
            request.headers.get("user-agent"),
        )

    except SQLAlchemyError:
        return recovery_server_error()

    if result["result"] != "password_reset_success":
        return recovery_error(result)

    response = recovery_response({
        "result": "password_reset_success",
        "message": (
            "Password updated successfully. "
            "Please log in using your new password."
        ),
        "reauthentication_required": True,
    })

    clear_session_cookie(response)

    return response