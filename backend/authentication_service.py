import logging

from sqlalchemy.exc import SQLAlchemyError

from database import (
    authenticate_login,
    record_lockout_notification_result,
)

from email_service import (
    send_account_lockout_notification,
    send_login_otp,
)

from schemas import LoginSchema


logger = logging.getLogger(__name__)


# ==========================================
# AUTHENTICATION SERVICE
# ==========================================

def process_login(
    login: LoginSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    """
    Coordinate login authentication, post-commit
    security notification delivery, and
    notification activity logging.

    Successful password verification does not
    complete authentication or create a session.

    Returned data remains for internal use only.
    """

    # ======================================
    # 1. EXECUTE AUTHENTICATION TRANSACTION
    # ======================================

    authentication_result = authenticate_login(
        login,
        ip_address,
        user_agent,
    )

    # The original authentication transaction
    # has successfully committed.

    # ======================================
    # 2. EXTRACT INTERNAL NOTIFICATION DATA
    # ======================================

    notification = authentication_result.pop(
        "lockout_notification",
        None,
    )

    login_otp_notification = authentication_result.pop(
        "login_otp_notification",
        None,
    )

    # ======================================
    # 3. SEND NEW LOCKOUT NOTIFICATION
    # ======================================

    if notification is not None:

        email_sent = (
            send_account_lockout_notification(
                recipient_email=(
                    notification["recipient_email"]
                ),
                failed_attempts=(
                    notification["failed_attempts"]
                ),
                lockout_tier=(
                    notification["lockout_tier"]
                ),
                ip_address=(
                    notification["ip_address"]
                ),
            )
        )

        # ==================================
        # 4. RECORD NOTIFICATION OUTCOME
        # ==================================

        try:

            record_lockout_notification_result(
                user_id=(
                    notification["user_id"]
                ),
                failed_attempts=(
                    notification["failed_attempts"]
                ),
                lockout_tier=(
                    notification["lockout_tier"]
                ),
                ip_address=(
                    notification["ip_address"]
                ),
                email_sent=email_sent,
                user_agent=user_agent,
            )

        except (SQLAlchemyError, ValueError):

            # Do not expose sensitive database
            # or SMTP exception details.

            logger.error(
                "Unable to record account lockout "
                "notification outcome."
            )


    # ======================================
    # 5. SEND LOGIN VERIFICATION OTP
    # ======================================

    if login_otp_notification is not None:

        email_sent = send_login_otp(
            recipient_email=(
                login_otp_notification["recipient_email"]
            ),
            otp=login_otp_notification["otp"],
        )

        authentication_result["email_sent"] = email_sent

    # ======================================
    # 6. RETURN INTERNAL AUTHENTICATION RESULT
    # ======================================

    return authentication_result
