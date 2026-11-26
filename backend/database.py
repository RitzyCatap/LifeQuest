import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

from datetime import datetime, timedelta, timezone

from schemas import RegistrationSchema

from config import (
    AES_ENCRYPTION_KEY,
    OTP_SECRET_KEY,
    OTP_EXPIRY_MINUTES,
)

from security import (
    hash_password,
    hash_security_answer,
    encrypt_sensitive_data,
    generate_otp,
    hash_otp,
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
