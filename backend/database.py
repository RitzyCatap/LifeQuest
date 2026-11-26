import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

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

engine = create_engine(database_url, pool_pre_ping=True)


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
