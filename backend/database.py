import os
import secrets

from ipaddress import ip_address as parse_ip_address
from math import ceil
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL, Connection

from datetime import datetime, timedelta, timezone

from schemas import (
    RegistrationSchema,
    LoginSchema,
    LoginOTPVerificationSchema,
    LoginOTPResendSchema,
    ForgotPasswordSchema,
    ChangePasswordRequestSchema,
    RecoveryChallengeSchema,
    RecoveryOTPVerificationSchema,
    RecoveryOTPResendSchema,
    RecoveryAnswersSchema,
    PasswordRecoveryCompletionSchema,
)

from config import (
    AES_ENCRYPTION_KEY,
    OTP_SECRET_KEY,
    OTP_EXPIRY_MINUTES,
    OTP_MAX_ATTEMPTS,
    OTP_MAX_RESENDS,
    OTP_RESEND_COOLDOWN_SECONDS,
    FORGOT_PASSWORD_THRESHOLD,
    LOCKOUT_FAILURE_THRESHOLD,
    LOCKOUT_DURATIONS,
    IP_BLOCK_THRESHOLD,
    IP_BLOCK_WINDOW_MINUTES,
    IP_BLOCK_DURATION_MINUTES,
    LOGIN_CHALLENGE_EXPIRY_MINUTES,
    SESSION_IDLE_TIMEOUT_MINUTES,
    PASSWORD_RECOVERY_CHALLENGE_EXPIRY_MINUTES,
    PASSWORD_RECOVERY_MAX_ANSWER_ATTEMPTS,
    PASSWORD_HISTORY_LIMIT,
)

from security import (
    hash_password,
    verify_password,
    hash_security_answer,
    encrypt_sensitive_data,
    generate_otp,
    hash_otp,
    verify_otp,
    generate_login_challenge_token,
    hash_login_challenge_token,
    generate_session_token,
    generate_csrf_token,
    hash_session_token,
    hash_csrf_token,
    verify_csrf_token,
    verify_security_answer,
    generate_recovery_token,
    hash_recovery_token,
    verify_recovery_token,
)

# Load configuration from backend/.env
load_dotenv(Path(__file__).resolve().parent / ".env")

database_url = URL.create(
    drivername="postgresql+psycopg",
    username=os.environ["DB_USER"],
    password=os.environ["DB_PASSWORD"],
    host=os.getenv("DB_HOST", "127.0.0.1"),
    port=int(os.getenv("DB_PORT", "5432")),
    database=os.environ["DB_NAME"],
)

engine = create_engine(
    database_url,
    pool_pre_ping=True,
    hide_parameters=True,
)

# ==========================================
# DUMMY PASSWORD HASH
# ==========================================

# Used to reduce timing differences between
# existing and nonexistent login accounts.

DUMMY_PASSWORD_HASH = hash_password(
    secrets.token_urlsafe(32)
)


def test_database_connection():
    with engine.connect() as connection:
        result = connection.execute(text("SELECT 1"))
        return result.scalar_one() == 1



def get_security_questions():
    with engine.connect() as connection:
        result = connection.execute(
            text("""
                SELECT question_id, question_text
                FROM public.security_questions
                ORDER BY question_id
            """)
        )

        return [dict(row) for row in result.mappings()]




# ==========================================
# REGISTRATION UNIQUENESS CHECKS
# ==========================================

def check_registration_duplicates(
    id_number: str,
    email: str,
    username: str,
) -> dict[str, bool]:

    with engine.connect() as connection:

        result = connection.execute(
            text("""
                SELECT
                    EXISTS (
                        SELECT 1
                        FROM public.users
                        WHERE id_number = :id_number
                    ) AS id_exists,

                    EXISTS (
                        SELECT 1
                        FROM public.users
                        WHERE LOWER(email) = LOWER(:email)
                    ) AS email_exists,

                    EXISTS (
                        SELECT 1
                        FROM public.users
                        WHERE LOWER(username) = LOWER(:username)
                    ) AS username_exists
            """),
            {
                "id_number": id_number,
                "email": email,
                "username": username,
            },
        )

        return dict(result.mappings().one())



# ==========================================
# SECURE REGISTRATION DATABASE INSERTION
# ==========================================

def insert_registered_user(
    registration: RegistrationSchema,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> str:

    if not registration.privacy_consent:
        raise ValueError("Privacy consent is required.")

    # Hash the user's password
    password_hash = hash_password(
        registration.password.get_secret_value()
    )

    # Encrypt monthly income when provided
    encrypted_income = None

    if registration.monthly_income is not None:
        encrypted_income = encrypt_sensitive_data(
            str(registration.monthly_income),
            AES_ENCRYPTION_KEY,
        )

    # Hash security answers
    hashed_answers = [
        {
            "user_id": registration.id_number,
            "question_id": item.question_id,
            "answer_hash": hash_security_answer(
                item.answer.get_secret_value()
            ),
        }
        for item in registration.security_answers
    ]

    # Generate and hash registration OTP
    otp = generate_otp()

    otp_hash = hash_otp(
        otp,
        OTP_SECRET_KEY,
    )

    current_time = datetime.now(timezone.utc)

    expires_at = current_time + timedelta(
        minutes=OTP_EXPIRY_MINUTES
    )

    # Prepare allowed registration fields only
    user_data = {
        "id_number": registration.id_number,
        "first_name": registration.first_name,
        "middle_name": registration.middle_name,
        "last_name": registration.last_name,
        "name_extension": registration.name_extension,
        "birth_date": registration.birth_date,
        "street": registration.street,
        "barangay": registration.barangay,
        "city": registration.city,
        "province": registration.province,
        "country": registration.country,
        "zip_code": registration.zip_code,
        "email": str(registration.email),
        "username": registration.username,
        "password_hash": password_hash,
        "primary_goal_category":
            registration.primary_goal_category,
        "monthly_income_encrypted":
            encrypted_income,
        "savings_goal": registration.savings_goal,
        "target_savings_date":
            registration.target_savings_date,
        "main_motivation":
            registration.main_motivation,
        "privacy_consent_at": current_time,
    }

    # All insertions use one transaction
    with engine.begin() as connection:

        # 1. Insert user
        connection.execute(
            text("""
                INSERT INTO public.users (
                    id_number,
                    first_name,
                    middle_name,
                    last_name,
                    name_extension,
                    birth_date,
                    street,
                    barangay,
                    city,
                    province,
                    country,
                    zip_code,
                    email,
                    username,
                    password_hash,
                    primary_goal_category,
                    monthly_income_encrypted,
                    savings_goal,
                    target_savings_date,
                    main_motivation,
                    privacy_consent_at,
                    is_verified,
                    is_admin
                )
                VALUES (
                    :id_number,
                    :first_name,
                    :middle_name,
                    :last_name,
                    :name_extension,
                    :birth_date,
                    :street,
                    :barangay,
                    :city,
                    :province,
                    :country,
                    :zip_code,
                    :email,
                    :username,
                    :password_hash,
                    :primary_goal_category,
                    :monthly_income_encrypted,
                    :savings_goal,
                    :target_savings_date,
                    :main_motivation,
                    :privacy_consent_at,
                    FALSE,
                    FALSE
                )
            """),
            user_data,
        )

        # 2. Insert hashed security answers
        connection.execute(
            text("""
                INSERT INTO public.user_security_answers (
                    user_id,
                    question_id,
                    answer_hash
                )
                VALUES (
                    :user_id,
                    :question_id,
                    :answer_hash
                )
            """),
            hashed_answers,
        )

        # 3. Insert initial password history
        connection.execute(
            text("""
                INSERT INTO public.password_history (
                    user_id,
                    password_hash
                )
                VALUES (
                    :user_id,
                    :password_hash
                )
            """),
            {
                "user_id": registration.id_number,
                "password_hash": password_hash,
            },
        )

        # 4. Insert registration OTP
        connection.execute(
            text("""
                INSERT INTO public.email_otps (
                    user_id,
                    email,
                    purpose,
                    otp_hash,
                    created_at,
                    expires_at,
                    last_sent_at
                )
                VALUES (
                    :user_id,
                    :email,
                    'registration',
                    :otp_hash,
                    :created_at,
                    :expires_at,
                    :last_sent_at
                )
            """),
            {
                "user_id": registration.id_number,
                "email": str(registration.email),
                "otp_hash": otp_hash,
                "created_at": current_time,
                "expires_at": expires_at,
                "last_sent_at": current_time,
            },
        )

        # 5. Insert registration activity log
        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent
                )
                VALUES (
                    :user_id,
                    'REGISTRATION',
                    'Account created. Email verification pending.',
                    'success',
                    CAST(:ip_address AS inet),
                    :user_agent
                )
            """),
            {
                "user_id": registration.id_number,
                "ip_address": ip_address,
                "user_agent": user_agent,
            },
        )

    # Return OTP internally for email delivery only.
    # Never include this in the API response or logs.
    return otp


# ==========================================
# SECURE REGISTRATION OTP VERIFICATION
# ==========================================

def verify_registration_otp(
    email: str,
    otp: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> str:

    with engine.begin() as connection:

        # Lock the user record to prevent concurrent
        # verification and resend operations.
        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    is_verified
                FROM public.users
                WHERE LOWER(email) = LOWER(:email)
                FOR UPDATE
            """),
            {"email": email},
        ).mappings().one_or_none()

        if user is None:
            return "invalid_otp"

        user_id = user["id_number"]

        # Helper for recording verification outcomes.
        def log_verification(
            description: str,
            event_status: str,
        ) -> None:

            connection.execute(
                text("""
                    INSERT INTO public.activity_logs (
                        user_id,
                        event_type,
                        event_description,
                        event_status,
                        ip_address,
                        user_agent
                    )
                    VALUES (
                        :user_id,
                        'EMAIL_VERIFICATION',
                        :description,
                        :event_status,
                        CAST(:ip_address AS inet),
                        :user_agent
                    )
                """),
                {
                    "user_id": user_id,
                    "description": description,
                    "event_status": event_status,
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                },
            )

        # Prevent repeated account verification.
        if user["is_verified"]:
            return "already_verified"

        # Retrieve and lock the latest registration OTP.
        otp_record = connection.execute(
            text("""
                SELECT
                    otp_id,
                    otp_hash,
                    expires_at,
                    attempt_count,
                    used_at
                FROM public.email_otps
                WHERE user_id = :user_id
                AND LOWER(email) = LOWER(:email)
                AND purpose = 'registration'
                ORDER BY created_at DESC, otp_id DESC
                LIMIT 1
                FOR UPDATE
            """),
            {
                "user_id": user_id,
                "email": email,
            },
        ).mappings().one_or_none()

        if otp_record is None:
            log_verification(
                "No registration OTP available.",
                "failure",
            )

            return "invalid_otp"

        current_time = datetime.now(timezone.utc)

        # Prevent reuse of an already consumed OTP.
        if otp_record["used_at"] is not None:
            log_verification(
                "Attempted reuse of a consumed OTP.",
                "blocked",
            )

            return "otp_used"

        # Enforce OTP expiration.
        if otp_record["expires_at"] <= current_time:
            log_verification(
                "Registration OTP has expired.",
                "failure",
            )

            return "otp_expired"

        # Enforce the maximum number of attempts.
        if otp_record["attempt_count"] >= OTP_MAX_ATTEMPTS:
            log_verification(
                "Maximum OTP attempts reached.",
                "blocked",
            )

            return "attempts_exceeded"

        # Verify the submitted OTP against its hash.
        otp_valid = verify_otp(
            otp,
            otp_record["otp_hash"],
            OTP_SECRET_KEY,
        )

        if not otp_valid:

            new_attempt_count = (
                otp_record["attempt_count"] + 1
            )

            connection.execute(
                text("""
                    UPDATE public.email_otps
                    SET attempt_count = :attempt_count
                    WHERE otp_id = :otp_id
                """),
                {
                    "attempt_count": new_attempt_count,
                    "otp_id": otp_record["otp_id"],
                },
            )

            if new_attempt_count >= OTP_MAX_ATTEMPTS:
                log_verification(
                    "Maximum OTP attempts reached.",
                    "blocked",
                )

                return "attempts_exceeded"

            log_verification(
                "Incorrect registration OTP.",
                "failure",
            )

            return "invalid_otp"

        # Mark the OTP as consumed.
        connection.execute(
            text("""
                UPDATE public.email_otps
                SET used_at = :used_at
                WHERE otp_id = :otp_id
            """),
            {
                "used_at": current_time,
                "otp_id": otp_record["otp_id"],
            },
        )

        # Mark the user's email as verified.
        connection.execute(
            text("""
                UPDATE public.users
                SET
                    is_verified = TRUE,
                    updated_at = :updated_at
                WHERE id_number = :user_id
            """),
            {
                "updated_at": current_time,
                "user_id": user_id,
            },
        )

        log_verification(
            "Email verification completed successfully.",
            "success",
        )

        return "verified"


# ==========================================
# SECURE REGISTRATION OTP RESEND
# ==========================================

def resend_registration_otp(
    email: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[str, str | None]:

    with engine.begin() as connection:

        # Lock the user record to prevent concurrent
        # resend and verification operations.
        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    is_verified
                FROM public.users
                WHERE LOWER(email) = LOWER(:email)
                FOR UPDATE
            """),
            {"email": email},
        ).mappings().one_or_none()

        if user is None:
            return "invalid_account", None

        user_id = user["id_number"]

        # Helper for recording resend outcomes.
        def log_resend(
            description: str,
            event_status: str,
        ) -> None:

            connection.execute(
                text("""
                    INSERT INTO public.activity_logs (
                        user_id,
                        event_type,
                        event_description,
                        event_status,
                        ip_address,
                        user_agent
                    )
                    VALUES (
                        :user_id,
                        'OTP_RESEND',
                        :description,
                        :event_status,
                        CAST(:ip_address AS inet),
                        :user_agent
                    )
                """),
                {
                    "user_id": user_id,
                    "description": description,
                    "event_status": event_status,
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                },
            )

        # Prevent OTP resend for verified accounts.
        if user["is_verified"]:
            log_resend(
                "OTP resend requested for an already verified account.",
                "blocked",
            )

            return "already_verified", None

        # Retrieve and lock the latest registration OTP.
        otp_record = connection.execute(
            text("""
                SELECT
                    otp_id,
                    resend_count,
                    last_sent_at,
                    used_at
                FROM public.email_otps
                WHERE user_id = :user_id
                AND LOWER(email) = LOWER(:email)
                AND purpose = 'registration'
                ORDER BY created_at DESC, otp_id DESC
                LIMIT 1
                FOR UPDATE
            """),
            {
                "user_id": user_id,
                "email": email,
            },
        ).mappings().one_or_none()

        if otp_record is None:
            log_resend(
                "No registration OTP available for resend.",
                "failure",
            )

            return "otp_unavailable", None

        current_time = datetime.now(timezone.utc)

        # Prevent reuse of an already consumed OTP record.
        if otp_record["used_at"] is not None:
            log_resend(
                "Latest registration OTP is already consumed.",
                "blocked",
            )

            return "otp_unavailable", None

        # Enforce the maximum resend count.
        if otp_record["resend_count"] >= OTP_MAX_RESENDS:
            log_resend(
                "Maximum OTP resend limit reached.",
                "blocked",
            )

            return "resend_limit_reached", None

        # Enforce the resend cooldown.
        next_allowed_time = (
            otp_record["last_sent_at"]
            + timedelta(
                seconds=OTP_RESEND_COOLDOWN_SECONDS
            )
        )

        if current_time < next_allowed_time:
            log_resend(
                "OTP resend requested during cooldown.",
                "blocked",
            )

            return "cooldown", None

                # Retrieve previously issued registration OTP hashes.
        previous_otp_hashes = set(
            connection.execute(
                text("""
                    SELECT otp_hash
                    FROM public.email_otps
                    WHERE user_id = :user_id
                    AND LOWER(email) = LOWER(:email)
                    AND purpose = 'registration'
                """),
                {
                    "user_id": user_id,
                    "email": email,
                },
            ).scalars().all()
        )

        # Generate an OTP that differs from all
        # previously issued registration OTPs.
        for _ in range(10):

            otp = generate_otp()

            otp_hash = hash_otp(
                otp,
                OTP_SECRET_KEY,
            )

            if otp_hash not in previous_otp_hashes:
                break

        else:
            log_resend(
                "Unable to generate a distinct registration OTP.",
                "failure",
            )

            return "generation_failed", None

        expires_at = current_time + timedelta(
            minutes=OTP_EXPIRY_MINUTES
        )

        new_resend_count = (
            otp_record["resend_count"] + 1
        )

        # Invalidate the previous OTP.
        connection.execute(
            text("""
                UPDATE public.email_otps
                SET used_at = :used_at
                WHERE otp_id = :otp_id
            """),
            {
                "used_at": current_time,
                "otp_id": otp_record["otp_id"],
            },
        )

        # Insert the newly generated OTP.
        connection.execute(
            text("""
                INSERT INTO public.email_otps (
                    user_id,
                    email,
                    purpose,
                    otp_hash,
                    created_at,
                    expires_at,
                    attempt_count,
                    resend_count,
                    last_sent_at
                )
                VALUES (
                    :user_id,
                    :email,
                    'registration',
                    :otp_hash,
                    :created_at,
                    :expires_at,
                    0,
                    :resend_count,
                    :last_sent_at
                )
            """),
            {
                "user_id": user_id,
                "email": email,
                "otp_hash": otp_hash,
                "created_at": current_time,
                "expires_at": expires_at,
                "resend_count": new_resend_count,
                "last_sent_at": current_time,
            },
        )

        # Record successful OTP resend.
        log_resend(
            "New registration OTP generated successfully.",
            "success",
        )

    # Return OTP internally for email delivery only.
    # Never expose this value in the API response or logs.
    return "sent", otp




# ==========================================
# INTERNAL ACCOUNT PASSWORD VERIFICATION
# ==========================================

def _verify_account_password(
    login: LoginSchema,
    user,
) -> tuple[str, str | None]:

    """
    Verify a password against an account retrieved
    by the caller.

    Account identifiers returned by this helper
    are for internal security processing only.

    This function does not create sessions,
    modify counters, or manage transactions.
    """

    password = login.password.get_secret_value()

    # ======================================
    # 1. HANDLE NONEXISTENT ACCOUNT
    # ======================================

    if user is None:

        verify_password(
            password,
            DUMMY_PASSWORD_HASH,
        )

        return "invalid_credentials", None

    # ======================================
    # 2. VERIFY ACCOUNT PASSWORD
    # ======================================

    password_valid = verify_password(
        password,
        user["password_hash"],
    )

    if not password_valid:

        return (
            "invalid_credentials",
            user["id_number"],
        )

    # ======================================
    # 3. CHECK EMAIL VERIFICATION
    # ======================================

    if not user["is_verified"]:

        return (
            "email_not_verified",
            user["id_number"],
        )

    # ======================================
    # 4. RETURN VERIFIED CREDENTIALS
    # ======================================

    return (
        "credentials_verified",
        user["id_number"],
    )



# ==========================================
# LOGIN CREDENTIAL VERIFICATION
# ==========================================

def verify_login_credentials(
    login: LoginSchema,
) -> tuple[str, str | None]:

    """
    Verify submitted login credentials.

    Internal results:
        invalid_credentials
        email_not_verified
        credentials_verified

    Account identifiers are returned only
    when credentials are successfully verified.

    Successful password verification does not
    create an authenticated session.
    """

    # ======================================
    # 1. RETRIEVE ACCOUNT
    # ======================================

    with engine.connect() as connection:

        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    password_hash,
                    is_verified
                FROM public.users
                WHERE LOWER(username) = LOWER(:username)
            """),
            {
                "username": login.username,
            },
        ).mappings().one_or_none()

    # ======================================
    # 2. VERIFY ACCOUNT PASSWORD
    # ======================================

    result, user_id = _verify_account_password(
        login,
        user,
    )

    # ======================================
    # 3. PRESERVE EXISTING RETURN BEHAVIOR
    # ======================================

    if result != "credentials_verified":

        return result, None

    return result, user_id


# ==========================================
# FAILED LOGIN ATTEMPT RECORDING
# ==========================================

def record_failed_login_attempt(
    connection: Connection,
    username: str,
    ip_address: str,
    user_id: str | None = None,
    user_agent: str | None = None,
) -> None:

    """
    Record a failed credential verification attempt
    and its corresponding security audit event.

    The caller manages the database transaction.

    Passwords, password hashes, OTPs, and session
    tokens must never be passed to this function.
    """

    # ======================================
    # 1. VALIDATE AND NORMALIZE IP ADDRESS
    # ======================================

    parsed_ip = parse_ip_address(ip_address)

    # Normalize IPv4-mapped IPv6 addresses.

    mapped_ip = getattr(
        parsed_ip,
        "ipv4_mapped",
        None,
    )

    if mapped_ip is not None:
        parsed_ip = mapped_ip

    normalized_ip = str(parsed_ip)

    # ======================================
    # 2. LIMIT UNTRUSTED LOG DATA
    # ======================================

    attempted_username = (
        username.replace("\x00", "")[:255]
    )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 3. RECORD FAILED LOGIN ATTEMPT
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.login_attempts (
                user_id,
                attempted_username,
                ip_address,
                is_successful,
                failure_reason,
                attempted_at
            )
            VALUES (
                :user_id,
                :attempted_username,
                CAST(:ip_address AS inet),
                FALSE,
                :failure_reason,
                clock_timestamp()
            )
        """),
        {
            "user_id": user_id,
            "attempted_username": attempted_username,
            "ip_address": normalized_ip,
            "failure_reason": "invalid_credentials",
        },
    )

    # ======================================
    # 4. RECORD SECURITY AUDIT EVENT
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                username_typed,
                event_type,
                event_description,
                event_status,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                :user_id,
                :username_typed,
                :event_type,
                :event_description,
                :event_status,
                CAST(:ip_address AS inet),
                :user_agent,
                clock_timestamp()
            )
        """),
        {
            "user_id": user_id,
            "username_typed": attempted_username,
            "event_type": "LOGIN_FAILED",
            "event_description": (
                "Login failed due to invalid credentials."
            ),
            "event_status": "failure",
            "ip_address": normalized_ip,
            "user_agent": safe_user_agent,
        },
    )


# ==========================================
# ACCOUNT LOCKOUT STATUS CHECKING
# ==========================================

def get_account_lockout_status(
    connection: Connection,
    user_id: str,
) -> dict:

    """
    Retrieve the current account lockout status.

    Lock the parent user row to coordinate concurrent
    authentication operations.

    The caller must manage the database transaction.

    This function does not reset failure counters
    when a temporary lockout expires.
    """

    # ======================================
    # 1. LOCK THE PARENT USER RECORD
    # ======================================

    existing_user = connection.execute(
        text("""
            SELECT id_number
            FROM public.users
            WHERE id_number = :user_id
            FOR UPDATE
        """),
        {
            "user_id": user_id,
        },
    ).scalar_one_or_none()

    if existing_user is None:

        raise ValueError(
            "Account does not exist."
        )

    # ======================================
    # 2. RETRIEVE ACCOUNT LOCKOUT RECORD
    # ======================================

    lockout = connection.execute(
        text("""
            SELECT
                failed_attempts,
                lockout_tier,
                locked_until
            FROM public.account_lockouts
            WHERE user_id = :user_id
            FOR UPDATE
        """),
        {
            "user_id": user_id,
        },
    ).mappings().one_or_none()

    # ======================================
    # 3. HANDLE ACCOUNT WITHOUT FAILURES
    # ======================================

    if lockout is None:

        return {
            "is_locked": False,
            "failed_attempts": 0,
            "lockout_tier": 0,
            "locked_until": None,
            "remaining_seconds": 0,
            "show_forgot_password": False,
        }

    # ======================================
    # 4. RETRIEVE CURRENT DATABASE TIME
    # ======================================

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    failed_attempts = lockout["failed_attempts"]

    lockout_tier = lockout["lockout_tier"]

    locked_until = lockout["locked_until"]

    # ======================================
    # 5. EVALUATE ACTIVE LOCKOUT
    # ======================================

    is_locked = (
        locked_until is not None
        and locked_until > current_time
    )

    remaining_seconds = 0

    if is_locked:

        remaining_seconds = ceil(
            (
                locked_until - current_time
            ).total_seconds()
        )

    # ======================================
    # 6. RETURN INTERNAL LOCKOUT STATUS
    # ======================================

    return {
        "is_locked": is_locked,
        "failed_attempts": failed_attempts,
        "lockout_tier": lockout_tier,
        "locked_until": locked_until,
        "remaining_seconds": remaining_seconds,
        "show_forgot_password": (
            failed_attempts >= FORGOT_PASSWORD_THRESHOLD
        ),
    }


# ==========================================
# ACCOUNT FAILURE COUNTER AND LOCKOUT UPDATE
# ==========================================

def update_account_lockout(
    connection: Connection,
    user_id: str,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    """
    Increment the account failure counter and apply
    progressive account lockouts.

    The caller must manage the database transaction.

    Only call this function after an invalid
    credential attempt for an existing account.

    Active lockouts are not extended by additional
    login attempts.
    """

    # ======================================
    # 1. NORMALIZE REQUEST METADATA
    # ======================================

    parsed_ip = parse_ip_address(ip_address)

    mapped_ip = getattr(
        parsed_ip,
        "ipv4_mapped",
        None,
    )

    if mapped_ip is not None:

        parsed_ip = mapped_ip

    normalized_ip = str(parsed_ip)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 2. RETRIEVE AND LOCK ACCOUNT STATE
    # ======================================

    current_status = get_account_lockout_status(
        connection,
        user_id,
    )

    # Do not increment or extend an active lockout.

    if current_status["is_locked"]:

        return {
            **current_status,
            "counter_incremented": False,
            "lockout_triggered": False,
        }

    # ======================================
    # 3. INCREMENT FAILURE COUNTER
    # ======================================

    failed_attempts = (
        current_status["failed_attempts"] + 1
    )

    lockout_tier = current_status["lockout_tier"]

    locked_until = None

    lockout_triggered = False

    lockout_duration = 0

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    # ======================================
    # 4. EVALUATE LOCKOUT THRESHOLD
    # ======================================

    if failed_attempts % LOCKOUT_FAILURE_THRESHOLD == 0:

        maximum_tier = max(LOCKOUT_DURATIONS)

        lockout_tier = min(
            failed_attempts // LOCKOUT_FAILURE_THRESHOLD,
            maximum_tier,
        )

        lockout_duration = LOCKOUT_DURATIONS[
            lockout_tier
        ]

        locked_until = current_time + timedelta(
            seconds=lockout_duration
        )

        lockout_triggered = True

    # ======================================
    # 5. INSERT OR UPDATE ACCOUNT LOCKOUT
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.account_lockouts (
                user_id,
                failed_attempts,
                lockout_tier,
                locked_until,
                last_failed_at,
                updated_at
            )
            VALUES (
                :user_id,
                :failed_attempts,
                :lockout_tier,
                :locked_until,
                :current_time,
                :current_time
            )
            ON CONFLICT (user_id)
            DO UPDATE SET
                failed_attempts = EXCLUDED.failed_attempts,
                lockout_tier = EXCLUDED.lockout_tier,
                locked_until = EXCLUDED.locked_until,
                last_failed_at = EXCLUDED.last_failed_at,
                updated_at = EXCLUDED.updated_at
        """),
        {
            "user_id": user_id,
            "failed_attempts": failed_attempts,
            "lockout_tier": lockout_tier,
            "locked_until": locked_until,
            "current_time": current_time,
        },
    )

    # ======================================
    # 6. RECORD NEW LOCKOUT IN ACTIVITY LOG
    # ======================================

    if lockout_triggered:

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    :event_type,
                    :event_description,
                    :event_status,
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": user_id,
                "event_type": "ACCOUNT_LOCKOUT",
                "event_description": (
                    f"Account temporarily locked. "
                    f"Tier {lockout_tier}; "
                    f"duration: {lockout_duration} seconds; "
                    f"failed attempts: {failed_attempts}."
                ),
                "event_status": "blocked",
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

    # ======================================
    # 7. RETRIEVE UPDATED LOCKOUT STATUS
    # ======================================

    updated_status = get_account_lockout_status(
        connection,
        user_id,
    )

    return {
        **updated_status,
        "counter_incremented": True,
        "lockout_triggered": lockout_triggered,
    }


# ==========================================
# ACCOUNT LOCKOUT RESET
# ==========================================

def reset_account_lockout(
    connection: Connection,
    user_id: str,
    ip_address: str,
    user_agent: str | None = None,
) -> bool:

    """
    Reset account failure counters and lockout state
    after successful authentication or authorized
    password recovery.

    The caller must manage the database transaction
    and confirm that the required authentication
    or recovery process has been completed.

    Returns True if the account lockout state
    was reset, otherwise False.
    """

    # ======================================
    # 1. NORMALIZE REQUEST METADATA
    # ======================================

    parsed_ip = parse_ip_address(ip_address)

    mapped_ip = getattr(
        parsed_ip,
        "ipv4_mapped",
        None,
    )

    if mapped_ip is not None:

        parsed_ip = mapped_ip

    normalized_ip = str(parsed_ip)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 2. RETRIEVE AND LOCK ACCOUNT STATE
    # ======================================

    current_status = get_account_lockout_status(
        connection,
        user_id,
    )

    # ======================================
    # 3. CHECK WHETHER RESET IS NECESSARY
    # ======================================

    if (
        current_status["failed_attempts"] == 0
        and current_status["lockout_tier"] == 0
        and current_status["locked_until"] is None
    ):

        return False

    # ======================================
    # 4. RESET ACCOUNT LOCKOUT STATE
    # ======================================

    connection.execute(
        text("""
            UPDATE public.account_lockouts
            SET
                failed_attempts = 0,
                lockout_tier = 0,
                locked_until = NULL,
                last_failed_at = NULL,
                updated_at = clock_timestamp()
            WHERE user_id = :user_id
        """),
        {
            "user_id": user_id,
        },
    )

    # ======================================
    # 5. RECORD RESET IN ACTIVITY LOG
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                event_type,
                event_description,
                event_status,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                :user_id,
                :event_type,
                :event_description,
                :event_status,
                CAST(:ip_address AS inet),
                :user_agent,
                clock_timestamp()
            )
        """),
        {
            "user_id": user_id,
            "event_type": "ACCOUNT_LOCKOUT_RESET",
            "event_description": (
                "Account lockout state and failure "
                "counters were reset following "
                "successful authentication or "
                "authorized account recovery."
            ),
            "event_status": "success",
            "ip_address": normalized_ip,
            "user_agent": safe_user_agent,
        },
    )

    # ======================================
    # 6. RETURN RESET RESULT
    # ======================================

    return True


# ==========================================
# IP ADDRESS NORMALIZATION
# ==========================================

def normalize_ip_address(ip_address: str) -> str:

    """
    Validate and normalize an IPv4 or IPv6 address.

    Convert IPv4-mapped IPv6 addresses into their
    equivalent IPv4 representation.
    """

    parsed_ip = parse_ip_address(ip_address)

    if getattr(parsed_ip, "scope_id", None) is not None:

        raise ValueError(
            "Scoped IP addresses are not supported."
        )

    mapped_ip = getattr(
        parsed_ip,
        "ipv4_mapped",
        None,
    )

    if mapped_ip is not None:

        parsed_ip = mapped_ip

    return str(parsed_ip)


# ==========================================
# IP-BASED TRANSACTION LOCKING
# ==========================================

def acquire_ip_transaction_lock(
    connection: Connection,
    ip_address: str,
) -> str:

    """
    Acquire a PostgreSQL transaction-level advisory
    lock for a normalized IP address.

    The caller must manage the database transaction.

    The lock is automatically released when the
    transaction commits or rolls back.
    """

    normalized_ip = normalize_ip_address(
        ip_address
    )

    connection.execute(
        text("""
            SELECT pg_advisory_xact_lock(
                hashtextextended(
                    :lock_key,
                    0
                )
            )
        """),
        {
            "lock_key": (
                f"lifequest:login-ip:{normalized_ip}"
            ),
        },
    )

    return normalized_ip


# ==========================================
# IP BLOCK STATUS CHECKING
# ==========================================

def get_ip_block_status(
    connection: Connection,
    ip_address: str,
) -> dict:

    """
    Retrieve the current IP block status.

    Supports temporary and indefinite IP blocks.

    The caller must manage the database transaction.
    This function does not modify existing records.
    """

    # ======================================
    # 1. ACQUIRE IP TRANSACTION LOCK
    # ======================================

    normalized_ip = acquire_ip_transaction_lock(
        connection,
        ip_address,
    )

    # ======================================
    # 2. RETRIEVE EXISTING IP BLOCK RECORD
    # ======================================

    block = connection.execute(
        text("""
            SELECT
                failed_attempts,
                blocked_at,
                blocked_until,
                block_reason,
                is_active,
                unblocked_at
            FROM public.ip_blocks
            WHERE ip_address = CAST(:ip_address AS inet)
            FOR UPDATE
        """),
        {
            "ip_address": normalized_ip,
        },
    ).mappings().one_or_none()

    # ======================================
    # 3. HANDLE IP WITHOUT BLOCK RECORD
    # ======================================

    if block is None:

        return {
            "ip_address": normalized_ip,
            "is_blocked": False,
            "is_indefinite": False,
            "failed_attempts": 0,
            "blocked_at": None,
            "blocked_until": None,
            "remaining_seconds": 0,
            "block_reason": None,
        }

    # ======================================
    # 4. RETRIEVE CURRENT DATABASE TIME
    # ======================================

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    blocked_until = block["blocked_until"]

    # ======================================
    # 5. EVALUATE BLOCK STATUS
    # ======================================

    is_blocked = (
        block["is_active"]
        and (
            blocked_until is None
            or blocked_until > current_time
        )
    )

    is_indefinite = (
        is_blocked
        and blocked_until is None
    )

    # ======================================
    # 6. CALCULATE REMAINING BLOCK TIME
    # ======================================

    remaining_seconds = 0

    if is_indefinite:

        remaining_seconds = None

    elif is_blocked:

        remaining_seconds = ceil(
            (
                blocked_until - current_time
            ).total_seconds()
        )

    # ======================================
    # 7. RETURN INTERNAL IP BLOCK STATUS
    # ======================================

    return {
        "ip_address": normalized_ip,
        "is_blocked": is_blocked,
        "is_indefinite": is_indefinite,
        "failed_attempts": block["failed_attempts"],
        "blocked_at": block["blocked_at"],
        "blocked_until": blocked_until,
        "remaining_seconds": remaining_seconds,
        "block_reason": block["block_reason"],
    }


# ==========================================
# ROLLING IP FAILURE COUNTING
# ==========================================

# ==========================================
# ROLLING IP FAILURE COUNTING
# ==========================================

def count_recent_ip_failures(
    connection: Connection,
    ip_address: str,
) -> int:

    """
    Count failed login attempts within the rolling
    monitoring window.

    Attempts occurring before or at the latest
    authorized manual unblocking are excluded.

    Historical records are preserved.

    The caller must manage the database transaction.
    """

    # ======================================
    # 1. ACQUIRE IP TRANSACTION LOCK
    # ======================================

    normalized_ip = acquire_ip_transaction_lock(
        connection,
        ip_address,
    )

    # ======================================
    # 2. RETRIEVE CURRENT DATABASE TIME
    # ======================================

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    window_start = current_time - timedelta(
        minutes=IP_BLOCK_WINDOW_MINUTES
    )

    # ======================================
    # 3. RETRIEVE LATEST UNBLOCK TIMESTAMP
    # ======================================

    unblocked_at = connection.execute(
        text("""
            SELECT unblocked_at
            FROM public.ip_blocks
            WHERE ip_address =
                CAST(:ip_address AS inet)
        """),
        {
            "ip_address": normalized_ip,
        },
    ).scalar_one_or_none()

    # ======================================
    # 4. COUNT ELIGIBLE FAILED ATTEMPTS
    # ======================================

    failed_attempts = connection.execute(
        text("""
            SELECT COUNT(*)
            FROM public.login_attempts
            WHERE ip_address =
                CAST(:ip_address AS inet)
            AND is_successful = FALSE
            AND attempted_at >= :window_start
            AND attempted_at <= :current_time
            AND (
                CAST(:unblocked_at AS timestamptz)
                    IS NULL
                OR attempted_at >
                    CAST(:unblocked_at AS timestamptz)
            )
        """),
        {
            "ip_address": normalized_ip,
            "window_start": window_start,
            "current_time": current_time,
            "unblocked_at": unblocked_at,
        },
    ).scalar_one()

    return int(failed_attempts)


# ==========================================
# AUTOMATIC IP BLOCK ACTIVATION
# ==========================================

def evaluate_ip_block(
    connection: Connection,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    """
    Evaluate recent failed login attempts and
    automatically activate an IP block when the
    configured threshold is reached.

    The caller must manage the database transaction.

    The IP transaction lock must be acquired before
    recording the failed login attempt.

    Existing active blocks are not extended.
    """

    # ======================================
    # 1. NORMALIZE REQUEST METADATA
    # ======================================

    normalized_ip = acquire_ip_transaction_lock(
        connection,
        ip_address,
    )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 2. CHECK EXISTING IP BLOCK STATUS
    # ======================================

    current_status = get_ip_block_status(
        connection,
        normalized_ip,
    )

    # ======================================
    # 3. COUNT RECENT FAILED ATTEMPTS
    # ======================================

    recent_failures = count_recent_ip_failures(
        connection,
        normalized_ip,
    )

    # Do not extend an existing active block.

    if current_status["is_blocked"]:

        return {
            **current_status,
            "recent_failed_attempts": recent_failures,
            "block_triggered": False,
        }

    # ======================================
    # 4. EVALUATE BLOCKING THRESHOLD
    # ======================================

    if recent_failures < IP_BLOCK_THRESHOLD:

        return {
            **current_status,
            "recent_failed_attempts": recent_failures,
            "block_triggered": False,
        }

    # ======================================
    # 5. CALCULATE BLOCK EXPIRATION
    # ======================================

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    blocked_until = current_time + timedelta(
        minutes=IP_BLOCK_DURATION_MINUTES
    )

    block_reason = (
        f"{recent_failures} failed login attempts "
        f"within {IP_BLOCK_WINDOW_MINUTES} minutes."
    )

    # ======================================
    # 6. INSERT OR UPDATE IP BLOCK RECORD
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.ip_blocks (
                ip_address,
                failed_attempts,
                blocked_at,
                blocked_until,
                block_reason,
                is_active,
                unblocked_at
            )
            VALUES (
                CAST(:ip_address AS inet),
                :failed_attempts,
                :blocked_at,
                :blocked_until,
                :block_reason,
                TRUE,
                NULL
            )
            ON CONFLICT (ip_address)
            DO UPDATE SET
                failed_attempts =
                    EXCLUDED.failed_attempts,
                blocked_at =
                    EXCLUDED.blocked_at,
                blocked_until =
                    EXCLUDED.blocked_until,
                block_reason =
                    EXCLUDED.block_reason,
                is_active = TRUE
        """),
        {
            "ip_address": normalized_ip,
            "failed_attempts": recent_failures,
            "blocked_at": current_time,
            "blocked_until": blocked_until,
            "block_reason": block_reason,
        },
    )

    # ======================================
    # 7. RECORD IP BLOCK IN ACTIVITY LOG
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                event_type,
                event_description,
                event_status,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                NULL,
                :event_type,
                :event_description,
                :event_status,
                CAST(:ip_address AS inet),
                :user_agent,
                clock_timestamp()
            )
        """),
        {
            "event_type": "IP_BLOCKED",
            "event_description": (
                f"IP address temporarily blocked "
                f"after {recent_failures} failed "
                f"login attempts within "
                f"{IP_BLOCK_WINDOW_MINUTES} minutes. "
                f"Block duration: "
                f"{IP_BLOCK_DURATION_MINUTES} minutes."
            ),
            "event_status": "blocked",
            "ip_address": normalized_ip,
            "user_agent": safe_user_agent,
        },
    )

    # ======================================
    # 8. RETRIEVE UPDATED IP BLOCK STATUS
    # ======================================

    updated_status = get_ip_block_status(
        connection,
        normalized_ip,
    )

    return {
        **updated_status,
        "recent_failed_attempts": recent_failures,
        "block_triggered": True,
    }


# ==========================================
# AUTHORIZED IP UNBLOCKING
# ==========================================

def unblock_ip_address(
    connection: Connection,
    ip_address: str,
    admin_user_id: str,
    reason: str,
    admin_ip_address: str,
    user_agent: str | None = None,
) -> bool:

    """
    Manually unblock an IP address on behalf of
    an authenticated and authorized administrator.

    The caller must verify the administrator's
    session and CSRF token before calling this
    function.

    Administrator privileges are additionally
    checked against the database.

    The caller must manage the transaction.

    Returns True if an active block was lifted.
    Returns False if no active block exists.
    """

    # ======================================
    # 1. VALIDATE INPUT
    # ======================================

    normalized_ip = normalize_ip_address(
        ip_address
    )

    normalized_admin_ip = normalize_ip_address(
        admin_ip_address
    )

    if not isinstance(reason, str):

        raise ValueError(
            "An unblocking reason is required."
        )

    safe_reason = reason.replace(
        "\x00", ""
    ).strip()

    if not safe_reason:

        raise ValueError(
            "An unblocking reason is required."
        )

    if len(safe_reason) > 255:

        raise ValueError(
            "Unblocking reason must not exceed "
            "255 characters."
        )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 2. ACQUIRE IP TRANSACTION LOCK
    # ======================================

    acquire_ip_transaction_lock(
        connection,
        normalized_ip,
    )

    # ======================================
    # 3. VERIFY ADMINISTRATOR PRIVILEGES
    # ======================================

    administrator = connection.execute(
        text("""
            SELECT
                id_number,
                is_admin,
                is_verified
            FROM public.users
            WHERE id_number = :admin_user_id
            FOR UPDATE
        """),
        {
            "admin_user_id": admin_user_id,
        },
    ).mappings().one_or_none()

    if (
        administrator is None
        or not administrator["is_admin"]
        or not administrator["is_verified"]
    ):

        raise PermissionError(
            "Administrator authorization required."
        )

    # ======================================
    # 4. CHECK CURRENT IP BLOCK STATUS
    # ======================================

    current_status = get_ip_block_status(
        connection,
        normalized_ip,
    )

    if not current_status["is_blocked"]:

        return False

    # ======================================
    # 5. UPDATE IP BLOCK STATUS
    # ======================================

    connection.execute(
        text("""
            UPDATE public.ip_blocks
            SET
                is_active = FALSE,
                unblocked_at = clock_timestamp()
            WHERE ip_address =
                CAST(:ip_address AS inet)
        """),
        {
            "ip_address": normalized_ip,
        },
    )

    # ======================================
    # 6. RECORD ADMINISTRATIVE ACTION
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                event_type,
                event_description,
                event_status,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                :admin_user_id,
                :event_type,
                :event_description,
                :event_status,
                CAST(:admin_ip_address AS inet),
                :user_agent,
                clock_timestamp()
            )
        """),
        {
            "admin_user_id": admin_user_id,
            "event_type": "IP_UNBLOCKED",
            "event_description": (
                f"Administrator manually unblocked "
                f"IP address {normalized_ip}. "
                f"Reason: {safe_reason}"
            ),
            "event_status": "success",
            "admin_ip_address": normalized_admin_ip,
            "user_agent": safe_user_agent,
        },
    )

    return True



# ==========================================
# SECURE LOGIN CHALLENGE CREATION
# ==========================================

def _create_login_challenge(
    connection: Connection,
    user_id: str,
    recipient_email: str,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    """
    Create a pending login challenge after
    successful password verification.

    The caller must already hold the IP and
    account locks within the authentication
    transaction.

    Never create an authenticated session here.
    """

    # ======================================
    # 1. GENERATE SECURE TOKEN AND OTP
    # ======================================

    challenge_token = generate_login_challenge_token()

    challenge_token_hash = hash_login_challenge_token(
        challenge_token
    )

    otp = generate_otp()

    otp_hash = hash_otp(
        otp,
        OTP_SECRET_KEY,
    )

    # ======================================
    # 2. ESTABLISH EXPIRATION TIMESTAMPS
    # ======================================

    created_at = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    # Prevent repeated login OTP requests
    # within the configured cooldown period.

    latest_login_otp = connection.execute(
        text("""
            SELECT
                last_sent_at,
                attempt_count,
                resend_count,
                challenge_expires_at,
                used_at
            FROM public.email_otps
            WHERE user_id = :user_id
                AND purpose = 'login'
            ORDER BY last_sent_at DESC, otp_id DESC
            LIMIT 1
        """),
        {
            "user_id": user_id,
        },
    ).mappings().one_or_none()


    initial_attempt_count = 0
    initial_resend_count = 0
    existing_challenge_expiry = None

    if latest_login_otp is not None:

        # Preserve security limits while an existing
        # pending login challenge remains active.

        if (
            latest_login_otp["used_at"] is None
            and latest_login_otp["challenge_expires_at"]
            > created_at
        ):

            existing_challenge_expiry = (
                latest_login_otp["challenge_expires_at"]
            )

            initial_attempt_count = (
                latest_login_otp["attempt_count"]
            )

            initial_resend_count = (
                latest_login_otp["resend_count"]
            )

            if (
                initial_attempt_count >= OTP_MAX_ATTEMPTS
                or initial_resend_count >= OTP_MAX_RESENDS
            ):

                return {
                    "result": "login_otp_cooldown",
                    "remaining_seconds": max(
                        1,
                        ceil(
                            (
                                existing_challenge_expiry
                                - created_at
                            ).total_seconds()
                        ),
                    ),
                }

        # Enforce the normal OTP request cooldown.

        elapsed_seconds = (
            created_at - latest_login_otp["last_sent_at"]
        ).total_seconds()

        remaining_seconds = ceil(
            OTP_RESEND_COOLDOWN_SECONDS - elapsed_seconds
        )

        if remaining_seconds > 0:

            return {
                "result": "login_otp_cooldown",
                "remaining_seconds": remaining_seconds,
            }

    # Count replacement challenges as OTP resends.

    if existing_challenge_expiry is not None:
        initial_resend_count += 1


    challenge_expires_at = (
        existing_challenge_expiry
        if existing_challenge_expiry is not None
        else created_at + timedelta(
            minutes=LOGIN_CHALLENGE_EXPIRY_MINUTES
        )
    )

    otp_expires_at = min(
        created_at + timedelta(
            minutes=OTP_EXPIRY_MINUTES
        ),
        challenge_expires_at,
    )

    # ======================================
    # 3. INVALIDATE PREVIOUS LOGIN CHALLENGES
    # ======================================

    connection.execute(
        text("""
            UPDATE public.email_otps

            SET used_at = :created_at

            WHERE user_id = :user_id
                AND purpose = 'login'
                AND used_at IS NULL
        """),
        {
            "user_id": user_id,
            "created_at": created_at,
        },
    )

    # ======================================
    # 4. STORE THE NEW LOGIN CHALLENGE
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.email_otps (
                user_id,
                email,
                purpose,
                otp_hash,
                created_at,
                expires_at,
                attempt_count,
                resend_count,
                last_sent_at,
                used_at,
                challenge_token_hash,
                challenge_expires_at,
                challenge_ip_address
            )
            VALUES (
                :user_id,
                :email,
                'login',
                :otp_hash,
                :created_at,
                :expires_at,
                :attempt_count,
                :resend_count,
                :created_at,
                NULL,
                :challenge_token_hash,
                :challenge_expires_at,
                CAST(:ip_address AS inet)
            )
        """),
        {
            "user_id": user_id,
            "email": recipient_email,
            "otp_hash": otp_hash,
            "created_at": created_at,
            "expires_at": otp_expires_at,
            "attempt_count": initial_attempt_count,
            "resend_count": initial_resend_count,
            "challenge_token_hash": (
                challenge_token_hash
            ),
            "challenge_expires_at": (
                challenge_expires_at
            ),
            "ip_address": ip_address,
        },
    )

    # ======================================
    # 5. RECORD CHALLENGE CREATION
    # ======================================

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                event_type,
                event_description,
                event_status,
                ip_address,
                user_agent,
                created_at
            )
            VALUES (
                :user_id,
                'LOGIN_CHALLENGE_CREATED',
                :event_description,
                'success',
                CAST(:ip_address AS inet),
                :user_agent,
                clock_timestamp()
            )
        """),
        {
            "user_id": user_id,
            "event_description": (
                "Password verified. Pending login "
                "challenge created for email OTP "
                "verification."
            ),
            "ip_address": ip_address,
            "user_agent": user_agent,
        },
    )

    # ======================================
    # 6. RETURN INTERNAL CHALLENGE DATA
    # ======================================

    return {
        "challenge_token": challenge_token,
        "otp_expires_in_seconds": max(
            0,
            ceil(
                (otp_expires_at - created_at).total_seconds()
            ),
        ),
        "challenge_expires_in_seconds": max(
            0,
            ceil(
                (challenge_expires_at - created_at)
                .total_seconds()
            ),
        ),
        "login_otp_notification": {
            "recipient_email": recipient_email,
            "otp": otp,
        },
    }





# ==========================================
# COORDINATED LOGIN AUTHENTICATION
# ==========================================

def authenticate_login(
    login: LoginSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    """
    Coordinate password verification, account
    lockouts, failed login tracking, and IP blocking
    within a single database transaction.

    Returned data is for internal processing only.

    Successful password verification does not
    complete authentication or create a session.
    """

    # ======================================
    # 1. NORMALIZE REQUEST METADATA
    # ======================================

    normalized_ip = normalize_ip_address(
        ip_address
    )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 2. START AUTHENTICATION TRANSACTION
    # ======================================

    with engine.begin() as connection:

        # Always acquire the IP lock before
        # acquiring account-level locks.

        acquire_ip_transaction_lock(
            connection,
            normalized_ip,
        )

        # ==================================
        # 3. CHECK IP BLOCK STATUS
        # ==================================

        ip_status = get_ip_block_status(
            connection,
            normalized_ip,
        )

        if ip_status["is_blocked"]:

            return {
                "result": "ip_blocked",
                "user_id": None,
                "show_forgot_password": False,
                "remaining_seconds": (
                    ip_status["remaining_seconds"]
                ),
            }

        # ==================================
        # 4. RETRIEVE AND LOCK ACCOUNT
        # ==================================

        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    password_hash,
                    is_verified,
                    email
                FROM public.users
                WHERE LOWER(username) =
                    LOWER(:username)
                FOR UPDATE
            """),
            {
                "username": login.username,
            },
        ).mappings().one_or_none()

        account_status = None

        lockout_notification = None

        # ==================================
        # 5. CHECK ACCOUNT LOCKOUT
        # ==================================

        if user is not None:

            account_status = (
                get_account_lockout_status(
                    connection,
                    user["id_number"],
                )
            )

            if account_status["is_locked"]:

                return {
                    "result": "account_locked",
                    "user_id": None,
                    "show_forgot_password": True,
                    "remaining_seconds": (
                        account_status[
                            "remaining_seconds"
                        ]
                    ),
                }

        # ==================================
        # 6. VERIFY SUBMITTED PASSWORD
        # ==================================

        result, user_id = (
            _verify_account_password(
                login,
                user,
            )
        )

        # ==================================
        # 7. HANDLE INVALID CREDENTIALS
        # ==================================

        if result == "invalid_credentials":

            record_failed_login_attempt(
                connection,
                login.username,
                normalized_ip,
                user_id,
                safe_user_agent,
            )

            show_forgot_password = False

            # Update account-specific counters
            # only when the account exists.

            if user_id is not None:

                account_status = (
                    update_account_lockout(
                        connection,
                        user_id,
                        normalized_ip,
                        safe_user_agent,
                    )
                )

                show_forgot_password = (
                    account_status[
                        "show_forgot_password"
                    ]
                )

                # Prepare a security notification
                # only for a newly triggered lockout.

                if (
                    account_status["lockout_triggered"]
                    and user["is_verified"]
                ):

                    lockout_notification = {
                        "user_id": user_id,
                        "recipient_email": user["email"],
                        "failed_attempts": (
                            account_status[
                                "failed_attempts"
                            ]
                        ),
                        "lockout_tier": (
                            account_status[
                                "lockout_tier"
                            ]
                        ),
                        "ip_address": normalized_ip,
                    }

            # Evaluate IP failures across
            # existing and nonexistent accounts.

            ip_status = evaluate_ip_block(
                connection,
                normalized_ip,
                safe_user_agent,
            )

            # IP blocking takes priority over
            # individual account lockouts.

            if ip_status["is_blocked"]:

                return {
                    "result": "ip_blocked",
                    "user_id": None,
                    "show_forgot_password": False,
                    "remaining_seconds": (
                        ip_status[
                            "remaining_seconds"
                        ]
                    ),
                    "lockout_notification": (
                        lockout_notification
                    ),
                }

            # Check whether this failed attempt
            # triggered an account lockout.

            if (
                account_status is not None
                and account_status["is_locked"]
            ):

                return {
                    "result": "account_locked",
                    "user_id": None,
                    "show_forgot_password": True,
                    "remaining_seconds": (
                        account_status[
                            "remaining_seconds"
                        ]
                    ),
                    "lockout_notification": (
                        lockout_notification
                    ),
                }

            return {
                "result": "invalid_credentials",
                "user_id": None,
                "show_forgot_password": (
                    show_forgot_password
                ),
                "remaining_seconds": 0,
                "lockout_notification": (
                    lockout_notification
                ),
            }

        # ==================================
        # 8. HANDLE UNVERIFIED EMAIL
        # ==================================

        if result == "email_not_verified":

            return {
                "result": "email_not_verified",
                "user_id": None,
                "show_forgot_password": False,
                "remaining_seconds": 0,
            }

        # ==================================
        # 9. HANDLE VERIFIED CREDENTIALS
        # ==================================


        if result == "credentials_verified":

            challenge = _create_login_challenge(
                connection=connection,
                user_id=user_id,
                recipient_email=user["email"],
                ip_address=normalized_ip,
                user_agent=safe_user_agent,
            )

            if challenge.get("result") == "login_otp_cooldown":

                return {
                    "result": "login_otp_cooldown",
                    "user_id": None,
                    "show_forgot_password": False,
                    "remaining_seconds": (
                        challenge["remaining_seconds"]
                    ),
                }

            return {
                "result": "login_otp_required",
                "user_id": user_id,
                "show_forgot_password": False,
                "remaining_seconds": 0,
                **challenge,
            }


        # ==================================
        # 10. REJECT UNEXPECTED RESULTS
        # ==================================

        raise RuntimeError(
            "Unexpected credential verification result."
        )


# ==========================================
# ACCOUNT LOCKOUT NOTIFICATION AUDIT LOGGING
# ==========================================

def record_lockout_notification_result(
    user_id: str,
    failed_attempts: int,
    lockout_tier: int,
    ip_address: str,
    email_sent: bool,
    user_agent: str | None = None,
) -> None:

    """
    Record the outcome of an account lockout
    security notification.

    This function uses a separate database
    transaction after the original account
    lockout transaction has committed.

    Never record email credentials, passwords,
    OTPs, or raw SMTP exception details.
    """

    # ======================================
    # 1. VALIDATE NOTIFICATION INFORMATION
    # ======================================

    if type(email_sent) is not bool:

        raise ValueError(
            "Invalid email delivery result."
        )

    if type(failed_attempts) is not int:

        raise ValueError(
            "Invalid failed attempts count."
        )

    if failed_attempts < LOCKOUT_FAILURE_THRESHOLD:

        raise ValueError(
            "Invalid failed attempts count."
        )

    if failed_attempts % LOCKOUT_FAILURE_THRESHOLD != 0:

        raise ValueError(
            "Invalid lockout threshold."
        )

    if type(lockout_tier) is not int:

        raise ValueError(
            "Invalid lockout tier."
        )

    if lockout_tier not in LOCKOUT_DURATIONS:

        raise ValueError(
            "Invalid lockout tier."
        )

    expected_tier = min(
        failed_attempts // LOCKOUT_FAILURE_THRESHOLD,
        max(LOCKOUT_DURATIONS),
    )

    if lockout_tier != expected_tier:

        raise ValueError(
            "Lockout tier does not match "
            "the failed attempts count."
        )

    # ======================================
    # 2. NORMALIZE REQUEST METADATA
    # ======================================

    normalized_ip = normalize_ip_address(
        ip_address
    )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # ======================================
    # 3. PREPARE AUDIT EVENT
    # ======================================

    if email_sent:

        event_type = "LOCKOUT_EMAIL_SENT"

        event_status = "success"

        event_description = (
            "Account lockout security notification "
            "accepted by the SMTP server. "
            f"Tier {lockout_tier}; "
            f"failed attempts: {failed_attempts}."
        )

    else:

        event_type = "LOCKOUT_EMAIL_FAILED"

        event_status = "failure"

        event_description = (
            "Account lockout security notification "
            "delivery attempt failed. "
            f"Tier {lockout_tier}; "
            f"failed attempts: {failed_attempts}."
        )

    # ======================================
    # 4. RECORD NOTIFICATION OUTCOME
    # ======================================

    with engine.begin() as connection:

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    :event_type,
                    :event_description,
                    :event_status,
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": user_id,
                "event_type": event_type,
                "event_description": (
                    event_description
                ),
                "event_status": event_status,
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )



# ==========================================
# SECURE LOGIN OTP VERIFICATION
# ==========================================

def _verify_login_otp(
    connection: Connection,
    verification: LoginOTPVerificationSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:
    """
    Verify and consume a pending login OTP.

    The caller must manage the transaction and
    create the authenticated session within
    that same transaction.
    """

    normalized_ip = normalize_ip_address(ip_address)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    token = verification.challenge_token.get_secret_value()
    otp = verification.otp.get_secret_value()

    token_hash = hash_login_challenge_token(token)

    # 1. Check source IP restrictions.

    acquire_ip_transaction_lock(
        connection,
        normalized_ip,
    )

    ip_status = get_ip_block_status(
        connection,
        normalized_ip,
    )

    if ip_status["is_blocked"]:
        return {
            "result": "ip_blocked",
            "remaining_seconds": (
                ip_status["remaining_seconds"]
            ),
        }

    # 2. Identify the pending challenge.

    challenge = connection.execute(
        text("""
            SELECT user_id
            FROM public.email_otps
            WHERE challenge_token_hash = :token_hash
                AND purpose = 'login'
                AND used_at IS NULL
        """),
        {"token_hash": token_hash},
    ).mappings().one_or_none()

    if challenge is None:
        return {"result": "invalid_challenge"}

    user_id = challenge["user_id"]

    # 3. Lock the associated account.

    user = connection.execute(
        text("""
            SELECT id_number, is_verified, is_admin
            FROM public.users
            WHERE id_number = :user_id
            FOR UPDATE
        """),
        {"user_id": user_id},
    ).mappings().one_or_none()

    if user is None or not user["is_verified"]:
        return {"result": "invalid_challenge"}

    account_status = get_account_lockout_status(
        connection,
        user_id,
    )

    if account_status["is_locked"]:
        return {
            "result": "account_locked",
            "remaining_seconds": (
                account_status["remaining_seconds"]
            ),
        }

    # 4. Retrieve and lock the OTP record.

    record = connection.execute(
        text("""
            SELECT
                otp_id,
                otp_hash,
                expires_at,
                challenge_expires_at,
                HOST(challenge_ip_address) AS source_ip,
                attempt_count,
                used_at
            FROM public.email_otps
            WHERE user_id = :user_id
                AND challenge_token_hash = :token_hash
                AND purpose = 'login'
                AND used_at IS NULL
            FOR UPDATE
        """),
        {
            "user_id": user_id,
            "token_hash": token_hash,
        },
    ).mappings().one_or_none()

    if record is None:
        return {"result": "invalid_challenge"}

    # 5. Define the activity logging helper.

    def log_verification(description, event_status):

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    'LOGIN_OTP_VERIFICATION',
                    :description,
                    :event_status,
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": user_id,
                "description": description,
                "event_status": event_status,
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

    # 6. Enforce IP binding.

    if normalize_ip_address(
        record["source_ip"]
    ) != normalized_ip:

        log_verification(
            "Login challenge source IP mismatch.",
            "blocked",
        )

        return {"result": "invalid_challenge"}

    # 7. Enforce expiration.

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    if record["challenge_expires_at"] <= current_time:

        log_verification(
            "Login challenge has expired.",
            "failure",
        )

        return {"result": "challenge_expired"}

    if record["expires_at"] <= current_time:

        log_verification(
            "Login OTP has expired.",
            "failure",
        )

        return {"result": "otp_expired"}

    # 8. Enforce maximum OTP attempts.

    if record["attempt_count"] >= OTP_MAX_ATTEMPTS:

        log_verification(
            "Maximum login OTP attempts reached.",
            "blocked",
        )

        return {
            "result": "attempts_exceeded",
            "remaining_attempts": 0,
        }

    # 9. Verify the submitted OTP.

    otp_valid = verify_otp(
        otp,
        record["otp_hash"],
        OTP_SECRET_KEY,
    )

    if not otp_valid:

        new_attempt_count = (
            record["attempt_count"] + 1
        )

        connection.execute(
            text("""
                UPDATE public.email_otps
                SET attempt_count = :attempt_count
                WHERE otp_id = :otp_id
            """),
            {
                "attempt_count": new_attempt_count,
                "otp_id": record["otp_id"],
            },
        )

        remaining_attempts = max(
            0,
            OTP_MAX_ATTEMPTS - new_attempt_count,
        )

        if remaining_attempts == 0:

            log_verification(
                "Maximum login OTP attempts reached.",
                "blocked",
            )

            return {
                "result": "attempts_exceeded",
                "remaining_attempts": 0,
            }

        log_verification(
            "Incorrect login OTP.",
            "failure",
        )

        return {
            "result": "invalid_otp",
            "remaining_attempts": remaining_attempts,
        }

    # 10. Consume the verified OTP.

    connection.execute(
        text("""
            UPDATE public.email_otps
            SET used_at = clock_timestamp()
            WHERE otp_id = :otp_id
                AND used_at IS NULL
        """),
        {"otp_id": record["otp_id"]},
    )

    # 11. Record successful OTP verification.

    log_verification(
        "Login OTP verified successfully.",
        "success",
    )

    # 12. Return internal verification result.

    return {
        "result": "otp_verified",
        "user_id": user_id,
        "is_admin": user["is_admin"],
    }




# ==========================================
# AUTHENTICATED SESSION CREATION
# ==========================================

def _create_authenticated_session(
    connection: Connection,
    user_id: str,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:
    """
    Create a session only after successful
    login OTP verification.

    The caller must manage the transaction.
    """

    normalized_ip = normalize_ip_address(ip_address)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    # Generate independent security tokens.

    session_token = generate_session_token()

    csrf_token = generate_csrf_token()

    session_token_hash = hash_session_token(
        session_token
    )

    csrf_token_hash = hash_csrf_token(
        csrf_token
    )

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    # Store only hashed tokens.

    connection.execute(
        text("""
            INSERT INTO public.user_sessions (
                user_id,
                session_token_hash,
                csrf_token_hash,
                ip_address,
                user_agent,
                created_at,
                last_activity_at,
                is_active,
                revoked_at
            )
            VALUES (
                :user_id,
                :session_token_hash,
                :csrf_token_hash,
                CAST(:ip_address AS inet),
                :user_agent,
                :current_time,
                :current_time,
                TRUE,
                NULL
            )
        """),
        {
            "user_id": user_id,
            "session_token_hash": session_token_hash,
            "csrf_token_hash": csrf_token_hash,
            "ip_address": normalized_ip,
            "user_agent": safe_user_agent,
            "current_time": current_time,
        },
    )

    return {
        "session_token": session_token,
        "csrf_token": csrf_token,
        "idle_timeout_seconds": (
            SESSION_IDLE_TIMEOUT_MINUTES * 60
        ),
    }



# ==========================================
# COMPLETE LOGIN AUTHENTICATION
# ==========================================

def complete_login(
    verification: LoginOTPVerificationSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:
    """
    Complete login authentication atomically.

    OTP consumption, lockout reset, session
    creation, and activity logging must all
    succeed within the same transaction.
    """

    normalized_ip = normalize_ip_address(ip_address)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    with engine.begin() as connection:

        # 1. Verify the pending login OTP.

        result = _verify_login_otp(
            connection=connection,
            verification=verification,
            ip_address=normalized_ip,
            user_agent=safe_user_agent,
        )

        if result["result"] != "otp_verified":

            return result

        user_id = result["user_id"]

        # 2. Reset account lockout counters.

        reset_account_lockout(
            connection=connection,
            user_id=user_id,
            ip_address=normalized_ip,
            user_agent=safe_user_agent,
        )

        # 3. Create the authenticated session.

        session = _create_authenticated_session(
            connection=connection,
            user_id=user_id,
            ip_address=normalized_ip,
            user_agent=safe_user_agent,
        )

        # 4. Record successful authentication.

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    'LOGIN_SUCCESS',
                    'Login authentication completed.',
                    'success',
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": user_id,
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

        # 5. Return internal authentication data.

        return {
            "result": "login_success",
            "user_id": user_id,
            "is_admin": result["is_admin"],
            **session,
        }



# ==========================================
# AUTHENTICATED SESSION VALIDATION
# ==========================================

def _validate_session(
    connection: Connection,
    session_token: str,
    ip_address: str,
    csrf_token: str | None = None,
    require_csrf: bool = False,
    refresh_activity: bool = True,
) -> dict:

    try:
        token_hash = hash_session_token(session_token)
    except (ValueError, TypeError):
        return {"result": "invalid_session"}

    normalized_ip = normalize_ip_address(ip_address)

    # Check IP restrictions.

    acquire_ip_transaction_lock(
        connection,
        normalized_ip,
    )

    ip_status = get_ip_block_status(
        connection,
        normalized_ip,
    )

    if ip_status["is_blocked"]:
        return {"result": "ip_blocked"}

    # Identify the session owner.

    owner = connection.execute(
        text("""
            SELECT user_id
            FROM public.user_sessions
            WHERE session_token_hash = :token_hash
                AND is_active = TRUE
        """),
        {"token_hash": token_hash},
    ).mappings().one_or_none()

    if owner is None:
        return {"result": "invalid_session"}

    # Lock the account before locking the session.

    user = connection.execute(
        text("""
            SELECT id_number, is_verified, is_admin
            FROM public.users
            WHERE id_number = :user_id
            FOR UPDATE
        """),
        {"user_id": owner["user_id"]},
    ).mappings().one_or_none()

    if user is None or not user["is_verified"]:
        return {"result": "invalid_session"}

    # Retrieve the active session.

    session = connection.execute(
        text("""
            SELECT
                session_id,
                user_id,
                csrf_token_hash,
                HOST(ip_address) AS source_ip,
                last_activity_at
            FROM public.user_sessions
            WHERE session_token_hash = :token_hash
                AND is_active = TRUE
            FOR UPDATE
        """),
        {"token_hash": token_hash},
    ).mappings().one_or_none()

    if session is None:
        return {"result": "invalid_session"}

    # Enforce source IP binding.

    if normalize_ip_address(
        session["source_ip"]
    ) != normalized_ip:

        return {"result": "invalid_session"}

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    # Enforce the 15-minute idle timeout.

    idle_duration = (
        current_time - session["last_activity_at"]
    )

    if idle_duration >= timedelta(
        minutes=SESSION_IDLE_TIMEOUT_MINUTES
    ):

        connection.execute(
            text("""
                UPDATE public.user_sessions
                SET is_active = FALSE,
                    revoked_at = :current_time
                WHERE session_id = :session_id
            """),
            {
                "session_id": session["session_id"],
                "current_time": current_time,
            },
        )

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    created_at
                )
                VALUES (
                    :user_id,
                    'SESSION_EXPIRED',
                    'Session expired due to inactivity.',
                    'success',
                    CAST(:ip_address AS inet),
                    clock_timestamp()
                )
            """),
            {
                "user_id": session["user_id"],
                "ip_address": normalized_ip,
            },
        )

        return {"result": "session_expired"}

    # Validate CSRF before allowing protected actions.

    if require_csrf:

        if not csrf_token or not verify_csrf_token(
            csrf_token,
            session["csrf_token_hash"],
        ):

            return {"result": "invalid_csrf"}

    # Refresh activity only after successful validation.

    if refresh_activity:

        connection.execute(
            text("""
                UPDATE public.user_sessions
                SET last_activity_at = :current_time
                WHERE session_id = :session_id
            """),
            {
                "session_id": session["session_id"],
                "current_time": current_time,
            },
        )

    return {
        "result": "session_valid",
        "session_id": session["session_id"],
        "user_id": session["user_id"],
        "is_admin": user["is_admin"],
        "idle_timeout_seconds": (
            SESSION_IDLE_TIMEOUT_MINUTES * 60
        ),
    }


def validate_session(
    session_token: str,
    ip_address: str,
    csrf_token: str | None = None,
    require_csrf: bool = False,
    refresh_activity: bool = True,
) -> dict:

    with engine.begin() as connection:

        return _validate_session(
            connection=connection,
            session_token=session_token,
            ip_address=ip_address,
            csrf_token=csrf_token,
            require_csrf=require_csrf,
            refresh_activity=refresh_activity,
        )



# ==========================================
# SECURE SESSION LOGOUT
# ==========================================

def logout_session(
    session_token: str,
    csrf_token: str,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    normalized_ip = normalize_ip_address(ip_address)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    with engine.begin() as connection:

        result = _validate_session(
            connection=connection,
            session_token=session_token,
            ip_address=normalized_ip,
            csrf_token=csrf_token,
            require_csrf=True,
            refresh_activity=False,
        )

        if result["result"] != "session_valid":

            return result

        # Revoke the authenticated session.

        connection.execute(
            text("""
                UPDATE public.user_sessions
                SET is_active = FALSE,
                    revoked_at = clock_timestamp()
                WHERE session_id = :session_id
            """),
            {
                "session_id": result["session_id"],
            },
        )

        # Record the logout event.

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    'LOGOUT',
                    'User session revoked successfully.',
                    'success',
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": result["user_id"],
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

        return {
            "result": "logout_success",
        }



# ==========================================
# SECURE LOGIN OTP RESEND
# ==========================================

def resend_login_otp(
    verification: LoginOTPResendSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    normalized_ip = normalize_ip_address(ip_address)

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent is not None
        else None
    )

    token_hash = hash_login_challenge_token(
        verification.challenge_token.get_secret_value()
    )

    with engine.begin() as connection:

        # 1. Check source IP restrictions.

        acquire_ip_transaction_lock(
            connection,
            normalized_ip,
        )

        ip_status = get_ip_block_status(
            connection,
            normalized_ip,
        )

        if ip_status["is_blocked"]:

            return {
                "result": "ip_blocked",
                "remaining_seconds": (
                    ip_status["remaining_seconds"]
                ),
            }

        # 2. Identify the challenge owner.

        owner = connection.execute(
            text("""
                SELECT user_id
                FROM public.email_otps
                WHERE challenge_token_hash = :token_hash
                    AND purpose = 'login'
                    AND used_at IS NULL
            """),
            {"token_hash": token_hash},
        ).mappings().one_or_none()

        if owner is None:
            return {"result": "invalid_challenge"}

        user_id = owner["user_id"]

        # 3. Lock and validate the account.

        user = connection.execute(
            text("""
                SELECT id_number, email, is_verified
                FROM public.users
                WHERE id_number = :user_id
                FOR UPDATE
            """),
            {"user_id": user_id},
        ).mappings().one_or_none()

        if user is None or not user["is_verified"]:
            return {"result": "invalid_challenge"}

        account_status = get_account_lockout_status(
            connection,
            user_id,
        )

        if account_status["is_locked"]:

            return {
                "result": "account_locked",
                "remaining_seconds": (
                    account_status["remaining_seconds"]
                ),
            }

        # 4. Lock the pending OTP record.

        record = connection.execute(
            text("""
                SELECT
                    otp_id,
                    email,
                    attempt_count,
                    resend_count,
                    last_sent_at,
                    challenge_expires_at,
                    HOST(challenge_ip_address) AS source_ip
                FROM public.email_otps
                WHERE user_id = :user_id
                    AND challenge_token_hash = :token_hash
                    AND purpose = 'login'
                    AND used_at IS NULL
                FOR UPDATE
            """),
            {
                "user_id": user_id,
                "token_hash": token_hash,
            },
        ).mappings().one_or_none()

        if record is None:
            return {"result": "invalid_challenge"}

        if normalize_ip_address(
            record["source_ip"]
        ) != normalized_ip:

            return {"result": "invalid_challenge"}

        if record["email"] != user["email"]:
            return {"result": "invalid_challenge"}

        current_time = connection.execute(
            text("SELECT clock_timestamp()")
        ).scalar_one()

        # 5. Enforce challenge expiration.

        if record["challenge_expires_at"] <= current_time:

            return {"result": "challenge_expired"}

        # 6. Preserve the incorrect OTP attempt limit.

        if record["attempt_count"] >= OTP_MAX_ATTEMPTS:

            return {"result": "attempts_exceeded"}

        # 7. Enforce maximum resend count.

        if record["resend_count"] >= OTP_MAX_RESENDS:

            return {"result": "resend_limit_reached"}

        # 8. Enforce the resend cooldown.

        elapsed_seconds = (
            current_time - record["last_sent_at"]
        ).total_seconds()

        remaining_seconds = max(
            0,
            ceil(
                OTP_RESEND_COOLDOWN_SECONDS
                - elapsed_seconds
            ),
        )

        if remaining_seconds > 0:

            return {
                "result": "resend_cooldown",
                "remaining_seconds": remaining_seconds,
            }

        # 9. Generate a replacement OTP.

        otp = generate_otp()

        otp_hash = hash_otp(
            otp,
            OTP_SECRET_KEY,
        )

        expires_at = min(
            current_time + timedelta(
                minutes=OTP_EXPIRY_MINUTES
            ),
            record["challenge_expires_at"],
        )

        # 10. Replace the previous OTP.
        # Do not reset attempt_count or extend
        # the absolute challenge expiration.

        connection.execute(
            text("""
                UPDATE public.email_otps
                SET otp_hash = :otp_hash,
                    expires_at = :expires_at,
                    resend_count = resend_count + 1,
                    last_sent_at = :current_time
                WHERE otp_id = :otp_id
            """),
            {
                "otp_hash": otp_hash,
                "expires_at": expires_at,
                "current_time": current_time,
                "otp_id": record["otp_id"],
            },
        )

        # 11. Record the resend activity.

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent,
                    created_at
                )
                VALUES (
                    :user_id,
                    'LOGIN_OTP_RESENT',
                    'Replacement login OTP generated.',
                    'success',
                    CAST(:ip_address AS inet),
                    :user_agent,
                    clock_timestamp()
                )
            """),
            {
                "user_id": user_id,
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

        return {
            "result": "otp_resent",
            "otp_expires_in_seconds": max(
                0,
                ceil(
                    (expires_at - current_time)
                    .total_seconds()
                ),
            ),
            "remaining_resends": (
                OTP_MAX_RESENDS
                - record["resend_count"]
                - 1
            ),
            "login_otp_notification": {
                "recipient_email": user["email"],
                "otp": otp,
            },
        }


# ==========================================
# PASSWORD RECOVERY CHALLENGE GENERATION
# ==========================================

def _create_password_recovery_challenge(
    connection: Connection,
    user_id: str,
    email: str,
    purpose: str,
    ip_address: str,
) -> dict:

    if purpose not in (
        "forgot_password",
        "change_password",
    ):
        raise ValueError("Invalid recovery purpose.")

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    # Enforce a cooldown between recovery requests.

    latest = connection.execute(
        text("""
            SELECT created_at, otp_last_sent_at
            FROM public.password_recovery_challenges
            WHERE user_id = :user_id
            ORDER BY recovery_id DESC
            LIMIT 1
        """),
        {"user_id": user_id},
    ).mappings().one_or_none()

    if latest is not None:

        elapsed = (
            current_time - latest["otp_last_sent_at"]
        ).total_seconds()

        if elapsed < OTP_RESEND_COOLDOWN_SECONDS:
            return {"result": "recovery_cooldown"}

    # Invalidate previous unfinished challenges.

    connection.execute(
        text("""
            UPDATE public.password_recovery_challenges
            SET invalidated_at = :current_time
            WHERE user_id = :user_id
                AND completed_at IS NULL
                AND invalidated_at IS NULL
        """),
        {
            "user_id": user_id,
            "current_time": current_time,
        },
    )

    challenge_token = generate_recovery_token()
    otp = generate_otp()

    challenge_expires_at = (
        current_time + timedelta(
            minutes=PASSWORD_RECOVERY_CHALLENGE_EXPIRY_MINUTES
        )
    )

    otp_expires_at = min(
        current_time + timedelta(
            minutes=OTP_EXPIRY_MINUTES
        ),
        challenge_expires_at,
    )

    connection.execute(
        text("""
            INSERT INTO public.password_recovery_challenges (
                user_id,
                purpose,
                challenge_token_hash,
                ip_address,
                otp_hash,
                otp_expires_at,
                otp_last_sent_at,
                created_at,
                expires_at
            )
            VALUES (
                :user_id,
                :purpose,
                :challenge_token_hash,
                CAST(:ip_address AS inet),
                :otp_hash,
                :otp_expires_at,
                :current_time,
                :current_time,
                :expires_at
            )
        """),
        {
            "user_id": user_id,
            "purpose": purpose,
            "challenge_token_hash": hash_recovery_token(
                challenge_token
            ),
            "ip_address": ip_address,
            "otp_hash": hash_otp(
                otp,
                OTP_SECRET_KEY,
            ),
            "otp_expires_at": otp_expires_at,
            "current_time": current_time,
            "expires_at": challenge_expires_at,
        },
    )

    connection.execute(
        text("""
            INSERT INTO public.activity_logs (
                user_id,
                event_type,
                event_description,
                event_status,
                ip_address,
                created_at
            )
            VALUES (
                :user_id,
                'PASSWORD_RECOVERY_STARTED',
                :description,
                'success',
                CAST(:ip_address AS inet),
                clock_timestamp()
            )
        """),
        {
            "user_id": user_id,
            "description": (
                f"Password recovery initiated: {purpose}."
            ),
            "ip_address": ip_address,
        },
    )

    # Internal result only.
    # Never expose the OTP through an API response.

    return {
        "result": "recovery_otp_required",
        "challenge_token": challenge_token,
        "recipient_email": email,
        "otp": otp,
        "purpose": purpose,
        "otp_expiry_seconds": OTP_EXPIRY_MINUTES * 60,
    }


# ==========================================
# FORGOT PASSWORD INITIATION
# ==========================================

def initiate_forgot_password(
    recovery: ForgotPasswordSchema,
    ip_address: str,
) -> dict:

    normalized_ip = normalize_ip_address(ip_address)

    with engine.begin() as connection:

        acquire_ip_transaction_lock(
            connection,
            normalized_ip,
        )

        if get_ip_block_status(
            connection,
            normalized_ip,
        )["is_blocked"]:

            return {"result": "ip_blocked"}

        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    email,
                    is_verified
                FROM public.users
                WHERE LOWER(email) = LOWER(:email)
                FOR UPDATE
            """),
            {"email": str(recovery.email)},
        ).mappings().one_or_none()

        if user is None or not user["is_verified"]:

            return {"result": "recovery_unavailable"}

        return _create_password_recovery_challenge(
            connection=connection,
            user_id=user["id_number"],
            email=user["email"],
            purpose="forgot_password",
            ip_address=normalized_ip,
        )


# ==========================================
# CHANGE PASSWORD INITIATION
# ==========================================

def initiate_change_password(
    recovery: ChangePasswordRequestSchema,
    session_token: str,
    csrf_token: str,
    ip_address: str,
) -> dict:

    normalized_ip = normalize_ip_address(ip_address)

    with engine.begin() as connection:

        session = _validate_session(
            connection=connection,
            session_token=session_token,
            ip_address=normalized_ip,
            csrf_token=csrf_token,
            require_csrf=True,
            refresh_activity=False,
        )

        if session["result"] != "session_valid":
            return session

        user = connection.execute(
            text("""
                SELECT
                    id_number,
                    email,
                    password_hash
                FROM public.users
                WHERE id_number = :user_id
                FOR UPDATE
            """),
            {"user_id": session["user_id"]},
        ).mappings().one_or_none()

        if user is None:
            return {"result": "invalid_session"}

        if not verify_password(
            recovery.current_password.get_secret_value(),
            user["password_hash"],
        ):

            return {"result": "invalid_current_password"}

        return _create_password_recovery_challenge(
            connection=connection,
            user_id=user["id_number"],
            email=user["email"],
            purpose="change_password",
            ip_address=normalized_ip,
        )


# ==========================================
# PASSWORD RECOVERY CHALLENGE VALIDATION
# ==========================================

def _get_active_recovery_challenge(
    connection: Connection,
    challenge_token: str,
    ip_address: str,
) -> dict:

    try:
        token_hash = hash_recovery_token(
            challenge_token
        )
    except (ValueError, TypeError):
        return {"result": "invalid_recovery"}

    normalized_ip = normalize_ip_address(
        ip_address
    )

    acquire_ip_transaction_lock(
        connection,
        normalized_ip,
    )

    if get_ip_block_status(
        connection,
        normalized_ip,
    )["is_blocked"]:

        return {"result": "ip_blocked"}

    owner = connection.execute(
        text("""
            SELECT user_id
            FROM public.password_recovery_challenges
            WHERE challenge_token_hash = :token_hash
        """),
        {"token_hash": token_hash},
    ).mappings().one_or_none()

    if owner is None:
        return {"result": "invalid_recovery"}

    user = connection.execute(
        text("""
            SELECT id_number, email, is_verified
            FROM public.users
            WHERE id_number = :user_id
            FOR UPDATE
        """),
        {"user_id": owner["user_id"]},
    ).mappings().one_or_none()

    if user is None or not user["is_verified"]:
        return {"result": "invalid_recovery"}

    challenge = connection.execute(
        text("""
            SELECT *,
                HOST(ip_address) AS source_ip
            FROM public.password_recovery_challenges
            WHERE challenge_token_hash = :token_hash
            FOR UPDATE
        """),
        {"token_hash": token_hash},
    ).mappings().one_or_none()

    if challenge is None:
        return {"result": "invalid_recovery"}

    if (
        challenge["completed_at"] is not None
        or challenge["invalidated_at"] is not None
    ):
        return {"result": "invalid_recovery"}

    if normalize_ip_address(
        challenge["source_ip"]
    ) != normalized_ip:

        return {"result": "invalid_recovery"}

    current_time = connection.execute(
        text("SELECT clock_timestamp()")
    ).scalar_one()

    if current_time >= challenge["expires_at"]:

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET invalidated_at = :current_time
                WHERE recovery_id = :recovery_id
            """),
            {
                "recovery_id": challenge["recovery_id"],
                "current_time": current_time,
            },
        )

        return {"result": "recovery_expired"}

    return {
        "result": "recovery_valid",
        "challenge": dict(challenge),
        "user": dict(user),
        "current_time": current_time,
    }


# ==========================================
# PASSWORD RECOVERY OTP VERIFICATION
# ==========================================

def verify_password_recovery_otp(
    challenge_token: str,
    otp: str,
    ip_address: str,
) -> dict:

    normalized_ip = normalize_ip_address(
        ip_address
    )

    with engine.begin() as connection:

        result = _get_active_recovery_challenge(
            connection,
            challenge_token,
            normalized_ip,
        )

        if result["result"] != "recovery_valid":
            return result

        challenge = result["challenge"]
        current_time = result["current_time"]

        if challenge["otp_verified_at"] is not None:
            return {"result": "otp_already_verified"}

        if (
            challenge["otp_attempt_count"]
            >= OTP_MAX_ATTEMPTS
        ):
            return {"result": "otp_attempts_exceeded"}

        if current_time >= challenge["otp_expires_at"]:
            return {"result": "otp_expired"}

        if not verify_otp(
            otp,
            challenge["otp_hash"],
            OTP_SECRET_KEY,
        ):

            attempts = (
                challenge["otp_attempt_count"] + 1
            )

            connection.execute(
                text("""
                    UPDATE public.password_recovery_challenges
                    SET otp_attempt_count = :attempts
                    WHERE recovery_id = :recovery_id
                """),
                {
                    "attempts": attempts,
                    "recovery_id": challenge["recovery_id"],
                },
            )

            if attempts >= OTP_MAX_ATTEMPTS:
                return {
                    "result": "otp_attempts_exceeded"
                }

            return {
                "result": "invalid_otp",
                "remaining_attempts": (
                    OTP_MAX_ATTEMPTS - attempts
                ),
            }

        questions = connection.execute(
            text("""
                SELECT
                    q.question_id,
                    q.question_text
                FROM public.user_security_answers AS a
                JOIN public.security_questions AS q
                    ON q.question_id = a.question_id
                WHERE a.user_id = :user_id
                ORDER BY q.question_id
            """),
            {"user_id": challenge["user_id"]},
        ).mappings().all()

        if len(questions) != 3:
            return {"result": "recovery_unavailable"}

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET otp_verified_at = :current_time
                WHERE recovery_id = :recovery_id
            """),
            {
                "current_time": current_time,
                "recovery_id": challenge["recovery_id"],
            },
        )

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    created_at
                )
                VALUES (
                    :user_id,
                    'PASSWORD_RECOVERY_OTP_VERIFIED',
                    'Password recovery OTP verified.',
                    'success',
                    CAST(:ip_address AS inet),
                    clock_timestamp()
                )
            """),
            {
                "user_id": challenge["user_id"],
                "ip_address": normalized_ip,
            },
        )

        return {
            "result": "security_answers_required",
            "security_questions": [
                dict(question)
                for question in questions
            ],
        }


# ==========================================
# PASSWORD RECOVERY OTP RESEND
# ==========================================

def resend_password_recovery_otp(
    challenge_token: str,
    ip_address: str,
) -> dict:

    normalized_ip = normalize_ip_address(
        ip_address
    )

    with engine.begin() as connection:

        result = _get_active_recovery_challenge(
            connection,
            challenge_token,
            normalized_ip,
        )

        if result["result"] != "recovery_valid":
            return result

        challenge = result["challenge"]
        user = result["user"]
        current_time = result["current_time"]

        # Prevent resending after OTP verification.

        if challenge["otp_verified_at"] is not None:
            return {"result": "otp_already_verified"}

        # Prevent bypassing the OTP attempt limit.

        if (
            challenge["otp_attempt_count"]
            >= OTP_MAX_ATTEMPTS
        ):
            return {"result": "otp_attempts_exceeded"}

        # Enforce the maximum resend count.

        if (
            challenge["otp_resend_count"]
            >= OTP_MAX_RESENDS
        ):
            return {"result": "resend_limit_reached"}

        # Enforce the resend cooldown.

        elapsed = (
            current_time
            - challenge["otp_last_sent_at"]
        ).total_seconds()

        if elapsed < OTP_RESEND_COOLDOWN_SECONDS:

            return {
                "result": "recovery_cooldown",
                "remaining_seconds": ceil(
                    OTP_RESEND_COOLDOWN_SECONDS
                    - elapsed
                ),
            }

        # Preserve the absolute challenge expiration.

        otp_expires_at = (
            current_time
            + timedelta(minutes=OTP_EXPIRY_MINUTES)
        )

        if otp_expires_at > challenge["expires_at"]:

            return {
                "result": "recovery_restart_required"
            }

        # Generate a replacement OTP.

        otp = generate_otp()

        otp_hash = hash_otp(
            otp,
            OTP_SECRET_KEY,
        )

        resend_count = (
            challenge["otp_resend_count"] + 1
        )

        # Replace the previous OTP without resetting
        # the accumulated failed verification attempts.

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET
                    otp_hash = :otp_hash,
                    otp_expires_at = :otp_expires_at,
                    otp_resend_count = :resend_count,
                    otp_last_sent_at = :current_time
                WHERE recovery_id = :recovery_id
            """),
            {
                "otp_hash": otp_hash,
                "otp_expires_at": otp_expires_at,
                "resend_count": resend_count,
                "current_time": current_time,
                "recovery_id": challenge["recovery_id"],
            },
        )

        # Record the resend without exposing secrets.

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    created_at
                )
                VALUES (
                    :user_id,
                    'PASSWORD_RECOVERY_OTP_RESENT',
                    'Password recovery OTP replaced.',
                    'success',
                    CAST(:ip_address AS inet),
                    clock_timestamp()
                )
            """),
            {
                "user_id": challenge["user_id"],
                "ip_address": normalized_ip,
            },
        )

        # Internal result for the email service.
        # Never return the plaintext OTP publicly.

        return {
            "result": "recovery_otp_resent",
            "recipient_email": user["email"],
            "otp": otp,
            "purpose": challenge["purpose"],
            "otp_expiry_seconds": (
                OTP_EXPIRY_MINUTES * 60
            ),
            "remaining_resends": (
                OTP_MAX_RESENDS - resend_count
            ),
        }


# ==========================================
# PASSWORD RECOVERY SECURITY ANSWER VERIFICATION
# ==========================================

def verify_password_recovery_answers(
    challenge_token: str,
    answers: dict[int, str],
    ip_address: str,
) -> dict:

    normalized_ip = normalize_ip_address(
        ip_address
    )

    with engine.begin() as connection:

        result = _get_active_recovery_challenge(
            connection,
            challenge_token,
            normalized_ip,
        )

        if result["result"] != "recovery_valid":
            return result

        challenge = result["challenge"]

        # Require successful email OTP verification.

        if challenge["otp_verified_at"] is None:
            return {"result": "otp_verification_required"}

        # Prevent repeated answer verification.

        if challenge["answers_verified_at"] is not None:
            return {"result": "password_reset_required"}

        # Enforce the maximum failed attempts.

        if (
            challenge["answer_attempt_count"]
            >= PASSWORD_RECOVERY_MAX_ANSWER_ATTEMPTS
        ):
            return {
                "result": "answer_attempts_exceeded"
            }

        # Retrieve the user's registered answer hashes.

        stored_answers = connection.execute(
            text("""
                SELECT
                    question_id,
                    answer_hash
                FROM public.user_security_answers
                WHERE user_id = :user_id
                ORDER BY question_id
            """),
            {"user_id": challenge["user_id"]},
        ).mappings().all()

        if len(stored_answers) != 3:
            return {"result": "recovery_unavailable"}

        expected_ids = {
            row["question_id"]
            for row in stored_answers
        }

        # Require exactly the three registered questions.

        valid_answers = (
            isinstance(answers, dict)
            and len(answers) == 3
            and set(answers.keys()) == expected_ids
            and all(
                isinstance(answer, str)
                and bool(answer.strip())
                and len(answer) <= 255
                for answer in answers.values()
            )
        )

        # Verify every answer without identifying
        # which individual answer is incorrect.

        if valid_answers:

            verification_results = []

            for row in stored_answers:

                verification_results.append(
                    verify_security_answer(
                        answers[row["question_id"]],
                        row["answer_hash"],
                    )
                )

            valid_answers = all(
                verification_results
            )

        # Recheck expiration after hash verification.

        current_time = connection.execute(
            text("SELECT clock_timestamp()")
        ).scalar_one()

        if current_time >= challenge["expires_at"]:

            connection.execute(
                text("""
                    UPDATE public.password_recovery_challenges
                    SET invalidated_at = :current_time
                    WHERE recovery_id = :recovery_id
                """),
                {
                    "current_time": current_time,
                    "recovery_id": challenge["recovery_id"],
                },
            )

            return {"result": "recovery_expired"}

        # Handle incorrect security answers.

        if not valid_answers:

            attempts = (
                challenge["answer_attempt_count"] + 1
            )

            exhausted = (
                attempts
                >= PASSWORD_RECOVERY_MAX_ANSWER_ATTEMPTS
            )

            connection.execute(
                text("""
                    UPDATE public.password_recovery_challenges
                    SET
                        answer_attempt_count = :attempts,
                        invalidated_at = :invalidated_at
                    WHERE recovery_id = :recovery_id
                """),
                {
                    "attempts": attempts,
                    "invalidated_at": (
                        current_time if exhausted else None
                    ),
                    "recovery_id": challenge["recovery_id"],
                },
            )

            connection.execute(
                text("""
                    INSERT INTO public.activity_logs (
                        user_id,
                        event_type,
                        event_description,
                        event_status,
                        ip_address,
                        created_at
                    )
                    VALUES (
                        :user_id,
                        'PASSWORD_RECOVERY_ANSWERS_FAILED',
                        :description,
                        'failure',
                        CAST(:ip_address AS inet),
                        clock_timestamp()
                    )
                """),
                {
                    "user_id": challenge["user_id"],
                    "description": (
                        f"Security answer verification failed. "
                        f"Attempt {attempts}."
                    ),
                    "ip_address": normalized_ip,
                },
            )

            if exhausted:
                return {
                    "result": "answer_attempts_exceeded",
                    "remaining_attempts": 0,
                }

            return {
                "result": "invalid_security_answers",
                "remaining_attempts": (
                    PASSWORD_RECOVERY_MAX_ANSWER_ATTEMPTS
                    - attempts
                ),
            }

        # Mark all three answers as verified.

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET answers_verified_at = :current_time
                WHERE recovery_id = :recovery_id
            """),
            {
                "current_time": current_time,
                "recovery_id": challenge["recovery_id"],
            },
        )

        # Record successful verification.

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    created_at
                )
                VALUES (
                    :user_id,
                    'PASSWORD_RECOVERY_ANSWERS_VERIFIED',
                    'All registered security answers verified.',
                    'success',
                    CAST(:ip_address AS inet),
                    clock_timestamp()
                )
            """),
            {
                "user_id": challenge["user_id"],
                "ip_address": normalized_ip,
            },
        )

        return {
            "result": "password_reset_required"
        }


# ==========================================
# PASSWORD HISTORY VALIDATION
# ==========================================

def _is_password_reused(
    connection: Connection,
    user_id: str,
    new_password: str,
) -> bool:

    current_hash = connection.execute(
        text("""
            SELECT password_hash
            FROM public.users
            WHERE id_number = :user_id
            FOR UPDATE
        """),
        {"user_id": user_id},
    ).scalar_one()

    if verify_password(new_password, current_hash):
        return True

    previous_hashes = connection.execute(
        text("""
            SELECT password_hash
            FROM public.password_history
            WHERE user_id = :user_id
            ORDER BY created_at DESC
            LIMIT :history_limit
        """),
        {
            "user_id": user_id,
            "history_limit": PASSWORD_HISTORY_LIMIT,
        },
    ).scalars().all()

    for previous_hash in previous_hashes:

        if previous_hash == current_hash:
            continue

        if verify_password(
            new_password,
            previous_hash,
        ):
            return True

    return False


# ==========================================
# COMPLETE PASSWORD RECOVERY
# ==========================================

def complete_password_recovery(
    recovery: PasswordRecoveryCompletionSchema,
    ip_address: str,
    user_agent: str | None = None,
) -> dict:

    normalized_ip = normalize_ip_address(
        ip_address
    )

    challenge_token = (
        recovery.challenge_token.get_secret_value()
    )

    new_password = (
        recovery.new_password.get_secret_value()
    )

    safe_user_agent = (
        user_agent.replace("\x00", "")[:512]
        if user_agent
        else None
    )

    with engine.begin() as connection:

        # 1. Validate and lock recovery challenge

        recovery_status = (
            _get_active_recovery_challenge(
                connection=connection,
                challenge_token=challenge_token,
                ip_address=normalized_ip,
            )
        )

        if recovery_status["result"] != "recovery_valid":

            return {
                "result": recovery_status["result"]
            }

        challenge = recovery_status["challenge"]

        user_id = challenge["user_id"]

        # 2. Require completed OTP verification

        if challenge["otp_verified_at"] is None:

            return {
                "result": "otp_verification_required"
            }

        # 3. Require completed security answers

        if challenge["answers_verified_at"] is None:

            return {
                "result": "security_answers_required"
            }

        # 4. Prevent password reuse

        if _is_password_reused(
            connection=connection,
            user_id=user_id,
            new_password=new_password,
        ):

            return {
                "result": "password_reused"
            }

        # 5. Generate secure password hash

        new_password_hash = hash_password(
            new_password
        )

        current_time = connection.execute(
            text("SELECT clock_timestamp()")
        ).scalar_one()

        # Recheck expiry after expensive hashing

        if current_time >= challenge["expires_at"]:

            connection.execute(
                text("""
                    UPDATE public.password_recovery_challenges
                    SET invalidated_at = :current_time
                    WHERE recovery_id = :recovery_id
                """),
                {
                    "current_time": current_time,
                    "recovery_id": challenge["recovery_id"],
                },
            )

            return {
                "result": "recovery_expired"
            }

        # 6. Replace current password

        connection.execute(
            text("""
                UPDATE public.users
                SET
                    password_hash = :password_hash,
                    updated_at = :current_time
                WHERE id_number = :user_id
            """),
            {
                "password_hash": new_password_hash,
                "current_time": current_time,
                "user_id": user_id,
            },
        )

        # 7. Insert new password history

        connection.execute(
            text("""
                INSERT INTO public.password_history (
                    user_id,
                    password_hash,
                    created_at
                )
                VALUES (
                    :user_id,
                    :password_hash,
                    :current_time
                )
            """),
            {
                "user_id": user_id,
                "password_hash": new_password_hash,
                "current_time": current_time,
            },
        )

        # 8. Reset account lockout

        reset_account_lockout(
            connection=connection,
            user_id=user_id,
            ip_address=normalized_ip,
            user_agent=safe_user_agent,
        )

        # 9. Revoke all existing sessions

        connection.execute(
            text("""
                UPDATE public.user_sessions
                SET
                    is_active = FALSE,
                    revoked_at = :current_time
                WHERE user_id = :user_id
                    AND is_active = TRUE
            """),
            {
                "user_id": user_id,
                "current_time": current_time,
            },
        )

        # 10. Invalidate pending login OTPs

        connection.execute(
            text("""
                UPDATE public.email_otps
                SET used_at = :current_time
                WHERE user_id = :user_id
                    AND purpose = 'login'
                    AND used_at IS NULL
            """),
            {
                "user_id": user_id,
                "current_time": current_time,
            },
        )

        # 11. Invalidate other recovery challenges

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET invalidated_at = :current_time
                WHERE user_id = :user_id
                    AND recovery_id <> :recovery_id
                    AND completed_at IS NULL
                    AND invalidated_at IS NULL
            """),
            {
                "user_id": user_id,
                "recovery_id": challenge["recovery_id"],
                "current_time": current_time,
            },
        )

        # 12. Mark recovery challenge as completed

        connection.execute(
            text("""
                UPDATE public.password_recovery_challenges
                SET completed_at = :current_time
                WHERE recovery_id = :recovery_id
            """),
            {
                "recovery_id": challenge["recovery_id"],
                "current_time": current_time,
            },
        )

        # 13. Record successful password replacement

        event_type = (
            "PASSWORD_CHANGED"
            if challenge["purpose"] == "change_password"
            else "PASSWORD_RESET"
        )

        connection.execute(
            text("""
                INSERT INTO public.activity_logs (
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    ip_address,
                    user_agent
                )
                VALUES (
                    :user_id,
                    :event_type,
                    :event_description,
                    'success',
                    CAST(:ip_address AS inet),
                    :user_agent
                )
            """),
            {
                "user_id": user_id,
                "event_type": event_type,
                "event_description": (
                    "Password updated successfully. "
                    "Existing sessions and pending "
                    "authentication challenges revoked."
                ),
                "ip_address": normalized_ip,
                "user_agent": safe_user_agent,
            },
        )

        return {
            "result": "password_reset_success",
            "purpose": challenge["purpose"],
            "message": (
                "Password updated successfully. "
                "Please log in using your new password."
            ),
            "reauthentication_required": True,
        }
