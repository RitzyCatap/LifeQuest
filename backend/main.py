from fastapi.middleware.cors import CORSMiddleware

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from database import (
    test_database_connection,
    get_security_questions,
    check_registration_duplicates,
    insert_registered_user,
    verify_registration_otp,
    resend_registration_otp,
)

from schemas import (
    RegistrationSchema,
    OTPVerificationSchema,
    OTPResendSchema,
)

from captcha import verify_captcha
from email_service import send_registration_otp

from authentication_router import router as authentication_router
from password_recovery_router import router as password_recovery_router

from admin_router import router as admin_router

app = FastAPI(
    title="LifeQuest API",
    description="Secure backend for LifeQuest",
    version="0.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=[
        "Content-Type",
        "X-CSRF-Token",
    ],
)

app.include_router(authentication_router)
app.include_router(password_recovery_router)
app.include_router(admin_router)

# Secure request validation error handler
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    errors = []

    for error in exc.errors():
        message = error.get("msg", "Invalid input.")

        if message.startswith("Value error, "):
            message = message.removeprefix("Value error, ")

        errors.append({
            "field": ".".join(
                str(location)
                for location in error.get("loc", ())
                if location != "body"
            ) or "body",
            "message": message,
        })

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={
            "message": "Validation failed.",
            "errors": errors,
        },
    )


@app.get("/")
def home():
    return {
        "message": "Welcome to LifeQuest!",
        "status": "Backend is running"
    }


@app.get("/health")
def health_check():
    return {"status": "ok"}

@app.get("/health/database", include_in_schema=False)
def database_health_check():
    return {
        "database": "connected" if test_database_connection() else "unavailable"
    }


@app.get("/security-questions")
def security_questions():
    return get_security_questions()


# ==========================================
# REGISTRATION ENDPOINT
# ==========================================

@app.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
)
async def register(
    registration: RegistrationSchema,
    request: Request,
):
    # Verify CAPTCHA before database operations
    captcha_valid = await verify_captcha(
        registration.captcha_token.get_secret_value()
    )

    if not captcha_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CAPTCHA verification failed. Please try again.",
        )

    # Collect request information for activity logging
    ip_address = (
        request.client.host
        if request.client
        else None
    )

    user_agent = request.headers.get("user-agent")

    try:
        # Check existing accounts
        duplicates = await run_in_threadpool(
            check_registration_duplicates,
            registration.id_number,
            registration.email,
            registration.username,
        )

        if duplicates["id_exists"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="ID number is already registered.",
            )

        if duplicates["email_exists"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email address is already registered.",
            )

        if duplicates["username_exists"]:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username is already taken.",
            )

        # Execute secure registration transaction
        otp = await run_in_threadpool(
            insert_registered_user,
            registration,
            ip_address,
            user_agent,
        )

    except IntegrityError as exc:
        # Handle concurrent duplicate registrations
        if getattr(exc.orig, "sqlstate", None) == "23505":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with these details already exists.",
            ) from None

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration could not be completed.",
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration could not be completed.",
        ) from None

    # Send the registration OTP through email
    email_sent = await run_in_threadpool(
        send_registration_otp,
        registration.email,
        otp,
    )

    if not email_sent:
        return {
            "message": (
                "Registration successful, but the verification "
                "email could not be sent. Please request a new OTP."
            ),
            "email_verification_required": True,
            "email_sent": False,
        }

    return {
        "message": (
            "Registration successful. "
            "Verification code sent to your email."
        ),
        "email_verification_required": True,
        "email_sent": True,
    }


# ==========================================
# EMAIL OTP VERIFICATION ENDPOINT
# ==========================================

@app.post(
    "/verify-email",
    status_code=status.HTTP_200_OK,
)
async def verify_email(
    verification: OTPVerificationSchema,
    request: Request,
):
    # Collect request information for activity logging
    ip_address = (
        request.client.host
        if request.client
        else None
    )

    user_agent = request.headers.get("user-agent")

    try:
        # Execute secure OTP verification transaction
        result = await run_in_threadpool(
            verify_registration_otp,
            verification.email,
            verification.otp.get_secret_value(),
            ip_address,
            user_agent,
        )

    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Email verification could not be completed.",
        ) from None

    # Successful verification
    if result == "verified":
        return {
            "message": "Email verified successfully.",
            "email_verified": True,
        }

    # Maximum OTP attempts reached
    if result == "attempts_exceeded":
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                "Maximum OTP attempts reached. "
                "Please request a new OTP."
            ),
        )

    # Invalid, expired, consumed, or unavailable OTP
    if result in {
        "invalid_otp",
        "otp_expired",
        "otp_used",
        "already_verified",
    }:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or unavailable verification code.",
        )

    # Handle unexpected verification results
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="Email verification could not be completed.",
    )


# ==========================================
# REGISTRATION OTP RESEND ENDPOINT
# ==========================================

@app.post(
    "/resend-otp",
    status_code=status.HTTP_200_OK,
)
async def resend_otp(
    resend_request: OTPResendSchema,
    request: Request,
):
    # Collect request information for activity logging.
    ip_address = (
        request.client.host
        if request.client
        else None
    )

    user_agent = request.headers.get("user-agent")

    # Generic response to reduce email enumeration.
    generic_response = {
        "message": (
            "If your account is eligible, a new "
            "verification code will be sent to your email."
        )
    }

    try:
        # Execute secure OTP resend transaction.
        result, otp = await run_in_threadpool(
            resend_registration_otp,
            resend_request.email,
            ip_address,
            user_agent,
        )

    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="OTP resend could not be completed.",
        ) from None

    # Send the newly generated OTP through email.
    if result == "sent" and otp is not None:

        await run_in_threadpool(
            send_registration_otp,
            resend_request.email,
            otp,
        )

        # Never expose the OTP or email delivery status.
        return generic_response

    # Return the same response for unavailable,
    # ineligible, or restricted resend requests.
    if result in {
        "invalid_account",
        "already_verified",
        "otp_unavailable",
        "cooldown",
        "resend_limit_reached",
        "generation_failed",
    }:
        return generic_response

    # Handle unexpected database results.
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail="OTP resend could not be completed.",
    )