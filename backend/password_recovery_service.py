from database import (
    initiate_forgot_password,
    initiate_change_password,
    resend_password_recovery_otp,
)

from email_service import send_password_recovery_otp

from schemas import (
    ForgotPasswordSchema,
    ChangePasswordRequestSchema,
    RecoveryOTPResendSchema,
)


# ==========================================
# PASSWORD RECOVERY EMAIL DELIVERY
# ==========================================

def deliver_recovery_otp(result: dict) -> dict:

    # Remove sensitive internal delivery data
    # before returning the service result.

    recipient_email = result.pop(
        "recipient_email",
        None,
    )

    otp = result.pop(
        "otp",
        None,
    )

    if recipient_email is not None and otp is not None:

        result["email_sent"] = (
            send_password_recovery_otp(
                recipient_email=recipient_email,
                otp=otp,
                purpose=result["purpose"],
            )
        )

    return result


# ==========================================
# FORGOT PASSWORD SERVICE
# ==========================================

def process_forgot_password(
    recovery: ForgotPasswordSchema,
    ip_address: str,
) -> dict:

    result = initiate_forgot_password(
        recovery=recovery,
        ip_address=ip_address,
    )

    return deliver_recovery_otp(result)


# ==========================================
# CHANGE PASSWORD SERVICE
# ==========================================

def process_change_password(
    recovery: ChangePasswordRequestSchema,
    session_token: str,
    csrf_token: str,
    ip_address: str,
) -> dict:

    result = initiate_change_password(
        recovery=recovery,
        session_token=session_token,
        csrf_token=csrf_token,
        ip_address=ip_address,
    )

    return deliver_recovery_otp(result)


# ==========================================
# RECOVERY OTP RESEND SERVICE
# ==========================================

def process_recovery_otp_resend(
    recovery: RecoveryOTPResendSchema,
    ip_address: str,
) -> dict:

    result = resend_password_recovery_otp(
        challenge_token=(
            recovery.challenge_token.get_secret_value()
        ),
        ip_address=ip_address,
    )

    return deliver_recovery_otp(result)