
import unittest

from copy import deepcopy
from contextlib import contextmanager
from datetime import timedelta
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

import database

from config import (
    AES_ENCRYPTION_KEY,
    OTP_SECRET_KEY,
)

from schemas import RegistrationSchema

from security import (
    verify_password,
    verify_security_answer,
    decrypt_sensitive_data,
    verify_otp,
)

from test_schemas import VALID_DATA


class TestRegistrationDatabase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.addClassCleanup(database.engine.dispose)

    def setUp(self):
        self.registration = RegistrationSchema(
            **deepcopy(VALID_DATA)
        )

        self.connection = database.engine.connect()
        self.addCleanup(self.connection.close)

        self.transaction = self.connection.begin()
        self.addCleanup(self.transaction.rollback)

        # Keep all test insertions inside an outer
        # transaction that is rolled back after testing.
        @contextmanager
        def test_transaction():
            with self.connection.begin_nested():
                yield self.connection

        patcher = patch.object(
            database.engine,
            "begin",
            side_effect=test_transaction,
        )

        patcher.start()
        self.addCleanup(patcher.stop)

        self.user_id = self.registration.id_number

        duplicates = database.check_registration_duplicates(
            self.user_id,
            str(self.registration.email),
            self.registration.username,
        )

        self.assertFalse(
            any(duplicates.values()),
            "Test registration data already exists.",
        )

    def fetch_one(self, query):
        return self.connection.execute(
            text(query),
            {"user_id": self.user_id},
        ).mappings().one()

    def count_records(self, table):
        allowed_tables = {
            "users",
            "user_security_answers",
            "password_history",
            "email_otps",
            "activity_logs",
        }

        if table not in allowed_tables:
            raise ValueError("Invalid test table.")

        column = (
            "id_number"
            if table == "users"
            else "user_id"
        )

        return self.connection.execute(
            text(
                f"SELECT COUNT(*) FROM public.{table} "
                f"WHERE {column} = :user_id"
            ),
            {"user_id": self.user_id},
        ).scalar_one()

    def insert_user(self):
        return database.insert_registered_user(
            self.registration,
            ip_address="127.0.0.1",
            user_agent="LifeQuest Integration Test",
        )

    # 1. Verify successful user insertion
    def test_user_insertion(self):
        self.insert_user()

        user = self.fetch_one("""
            SELECT *
            FROM public.users
            WHERE id_number = :user_id
        """)

        self.assertEqual(
            user["username"],
            self.registration.username,
        )

        self.assertEqual(
            user["email"],
            str(self.registration.email),
        )

        self.assertFalse(user["is_verified"])
        self.assertFalse(user["is_admin"])
        self.assertIsNotNone(
            user["privacy_consent_at"]
        )

    # 2. Verify password hashing
    def test_password_storage(self):
        self.insert_user()

        user = self.fetch_one("""
            SELECT password_hash
            FROM public.users
            WHERE id_number = :user_id
        """)

        self.assertNotEqual(
            user["password_hash"],
            self.registration.password.get_secret_value(),
        )

        self.assertTrue(
            verify_password(
                self.registration.password.get_secret_value(),
                user["password_hash"],
            )
        )

    # 3. Verify encrypted monthly income
    def test_income_encryption(self):
        self.insert_user()

        user = self.fetch_one("""
            SELECT monthly_income_encrypted
            FROM public.users
            WHERE id_number = :user_id
        """)

        encrypted = user["monthly_income_encrypted"]

        self.assertIsNotNone(encrypted)

        decrypted = decrypt_sensitive_data(
            encrypted,
            AES_ENCRYPTION_KEY,
        )

        self.assertEqual(
            decrypted,
            str(self.registration.monthly_income),
        )

    # 4. Verify three hashed security answers
    def test_security_answers(self):
        self.insert_user()

        rows = self.connection.execute(
            text("""
                SELECT question_id, answer_hash
                FROM public.user_security_answers
                WHERE user_id = :user_id
            """),
            {"user_id": self.user_id},
        ).mappings().all()

        self.assertEqual(len(rows), 3)

        expected = {
            item.question_id: item.answer.get_secret_value()
            for item in self.registration.security_answers
        }

        self.assertEqual(
            {row["question_id"] for row in rows},
            set(expected),
        )

        for row in rows:
            answer = expected[row["question_id"]]

            self.assertNotEqual(
                row["answer_hash"],
                answer,
            )

            self.assertTrue(
                verify_security_answer(
                    answer,
                    row["answer_hash"],
                )
            )

    # 5. Verify initial password history
    def test_password_history(self):
        self.insert_user()

        history = self.fetch_one("""
            SELECT password_hash
            FROM public.password_history
            WHERE user_id = :user_id
        """)

        self.assertTrue(
            verify_password(
                self.registration.password.get_secret_value(),
                history["password_hash"],
            )
        )

        self.assertEqual(
            self.count_records("password_history"),
            1,
        )

    # 6. Verify OTP hashing and expiration
    def test_registration_otp(self):
        otp = self.insert_user()

        record = self.fetch_one("""
            SELECT *
            FROM public.email_otps
            WHERE user_id = :user_id
        """)

        self.assertEqual(len(otp), 6)
        self.assertTrue(otp.isdigit())

        self.assertEqual(
            record["purpose"],
            "registration",
        )

        self.assertNotEqual(
            record["otp_hash"],
            otp,
        )

        self.assertTrue(
            verify_otp(
                otp,
                record["otp_hash"],
                OTP_SECRET_KEY,
            )
        )

        self.assertEqual(
            record["expires_at"] - record["created_at"],
            timedelta(minutes=5),
        )

        self.assertEqual(record["attempt_count"], 0)
        self.assertEqual(record["resend_count"], 0)
        self.assertIsNone(record["used_at"])

    # 7. Verify registration activity logging
    def test_activity_log(self):
        self.insert_user()

        log = self.fetch_one("""
            SELECT *
            FROM public.activity_logs
            WHERE user_id = :user_id
        """)

        self.assertEqual(
            log["event_type"],
            "REGISTRATION",
        )

        self.assertEqual(
            log["event_status"],
            "success",
        )

        self.assertEqual(
            str(log["ip_address"]),
            "127.0.0.1",
        )

    # 8. Verify duplicate registration rejection
    def test_duplicate_registration(self):
        self.insert_user()

        with self.assertRaises(IntegrityError):
            self.insert_user()

        self.assertEqual(
            self.count_records("users"),
            1,
        )

        self.assertEqual(
            self.count_records("user_security_answers"),
            3,
        )

    # 9. Verify transaction rollback
    def test_transaction_rollback(self):

        # Force an invalid foreign key during
        # security answer insertion.
        invalid_answer = (
            self.registration.security_answers[0]
            .model_copy(
                update={"question_id": 999}
            )
        )

        invalid_registration = (
            self.registration.model_copy(
                update={
                    "security_answers": [
                        invalid_answer,
                        *self.registration.security_answers[1:],
                    ]
                }
            )
        )

        with self.assertRaises(IntegrityError):
            database.insert_registered_user(
                invalid_registration,
                ip_address="127.0.0.1",
            )

        for table in (
            "users",
            "user_security_answers",
            "password_history",
            "email_otps",
            "activity_logs",
        ):
            self.assertEqual(
                self.count_records(table),
                0,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
