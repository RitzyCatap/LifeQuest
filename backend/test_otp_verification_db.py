import unittest

from copy import deepcopy
from contextlib import contextmanager
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

import database

from config import (
    OTP_SECRET_KEY,
    OTP_MAX_ATTEMPTS,
)

from schemas import RegistrationSchema
from security import hash_otp
from test_schemas import VALID_DATA


class TestOTPVerificationDatabase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.addClassCleanup(database.engine.dispose)

    def setUp(self):
        self.registration = RegistrationSchema(
            **deepcopy(VALID_DATA)
        )

        self.user_id = self.registration.id_number
        self.email = str(self.registration.email)

        self.connection = database.engine.connect()
        self.addCleanup(self.connection.close)

        self.transaction = self.connection.begin()
        self.addCleanup(self.transaction.rollback)

        # Isolate database operations using savepoints.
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

        # Prevent conflicts with existing accounts.
        duplicates = database.check_registration_duplicates(
            self.user_id,
            self.email,
            self.registration.username,
        )

        self.assertFalse(
            any(duplicates.values()),
            "Test registration data already exists.",
        )

        # Create an unverified test account.
        self.otp = database.insert_registered_user(
            self.registration,
            ip_address="127.0.0.1",
            user_agent="LifeQuest OTP Integration Test",
        )

        # Guarantee that the incorrect OTP differs
        # from the generated registration OTP.
        self.wrong_otp = (
            "000000"
            if self.otp != "000000"
            else "111111"
        )

    # ==========================================
    # TEST HELPERS
    # ==========================================

    def verify(self, otp=None, email=None):
        return database.verify_registration_otp(
            email=self.email if email is None else email,
            otp=self.otp if otp is None else otp,
            ip_address="127.0.0.1",
            user_agent="LifeQuest OTP Integration Test",
        )

    def execute(self, query, **params):
        return self.connection.execute(
            text(query),
            {
                "user_id": self.user_id,
                **params,
            },
        )

    def fetch_user(self):
        return self.execute("""
            SELECT *
            FROM public.users
            WHERE id_number = :user_id
        """).mappings().one()

    def fetch_otp(self):
        return self.execute("""
            SELECT *
            FROM public.email_otps
            WHERE user_id = :user_id
              AND purpose = 'registration'
            ORDER BY created_at DESC, otp_id DESC
            LIMIT 1
        """).mappings().one()

    def fetch_verification_logs(self):
        return self.execute("""
            SELECT *
            FROM public.activity_logs
            WHERE user_id = :user_id
              AND event_type = 'EMAIL_VERIFICATION'
        """).mappings().all()

    # ==========================================
    # 1. SUCCESSFUL OTP VERIFICATION
    # ==========================================

    def test_correct_otp(self):
        result = self.verify()

        self.assertEqual(result, "verified")

        user = self.fetch_user()
        otp_record = self.fetch_otp()

        self.assertTrue(user["is_verified"])
        self.assertIsNotNone(otp_record["used_at"])
        self.assertEqual(otp_record["attempt_count"], 0)

    # ==========================================
    # 2. INCORRECT OTP ATTEMPT
    # ==========================================

    def test_incorrect_otp(self):
        result = self.verify(self.wrong_otp)

        self.assertEqual(result, "invalid_otp")

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            1,
        )

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

    # ==========================================
    # 3. MAXIMUM OTP ATTEMPTS
    # ==========================================

    def test_maximum_attempts(self):
        for _ in range(OTP_MAX_ATTEMPTS - 1):
            self.assertEqual(
                self.verify(self.wrong_otp),
                "invalid_otp",
            )

        result = self.verify(self.wrong_otp)

        self.assertEqual(
            result,
            "attempts_exceeded",
        )

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            OTP_MAX_ATTEMPTS,
        )

        # Additional attempts must not increase
        # the counter beyond the configured limit.
        self.assertEqual(
            self.verify(self.wrong_otp),
            "attempts_exceeded",
        )

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            OTP_MAX_ATTEMPTS,
        )

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 4. CORRECT OTP AFTER MAXIMUM FAILURES
    # ==========================================

    def test_correct_otp_after_maximum_attempts(self):
        for _ in range(OTP_MAX_ATTEMPTS):
            self.verify(self.wrong_otp)

        result = self.verify()

        self.assertEqual(
            result,
            "attempts_exceeded",
        )

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

    # ==========================================
    # 5. EXPIRED OTP
    # ==========================================

    def test_expired_otp(self):
        self.execute("""
            UPDATE public.email_otps
            SET
                created_at =
                    NOW() - INTERVAL '6 minutes',
                expires_at =
                    NOW() - INTERVAL '1 minute',
                last_sent_at =
                    NOW() - INTERVAL '6 minutes'
            WHERE user_id = :user_id
              AND purpose = 'registration'
        """)

        result = self.verify()

        self.assertEqual(result, "otp_expired")

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            0,
        )

    # ==========================================
    # 6. CONSUMED OTP REUSE
    # ==========================================

    def test_consumed_otp(self):
        self.execute("""
            UPDATE public.email_otps
            SET used_at = clock_timestamp()
            WHERE user_id = :user_id
              AND purpose = 'registration'
        """)

        result = self.verify()

        self.assertEqual(result, "otp_used")

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 7. ALREADY VERIFIED ACCOUNT
    # ==========================================

    def test_already_verified_account(self):
        self.assertEqual(
            self.verify(),
            "verified",
        )

        original_used_at = self.fetch_otp()["used_at"]

        result = self.verify()

        self.assertEqual(
            result,
            "already_verified",
        )

        self.assertEqual(
            self.fetch_otp()["used_at"],
            original_used_at,
        )

        self.assertTrue(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 8. UNREGISTERED EMAIL
    # ==========================================

    def test_unregistered_email(self):
        unknown_email = "unknown-otp-test@example.invalid"

        exists = self.execute("""
            SELECT EXISTS (
                SELECT 1
                FROM public.users
                WHERE LOWER(email) = LOWER(:email)
            )
        """, email=unknown_email).scalar_one()

        self.assertFalse(exists)

        result = self.verify(
            email=unknown_email,
        )

        self.assertEqual(result, "invalid_otp")

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            0,
        )

    # ==========================================
    # 9. MISSING REGISTRATION OTP
    # ==========================================

    def test_missing_registration_otp(self):
        self.execute("""
            DELETE FROM public.email_otps
            WHERE user_id = :user_id
              AND purpose = 'registration'
        """)

        result = self.verify()

        self.assertEqual(result, "invalid_otp")

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 10. INCORRECT OTP PURPOSE
    # ==========================================

    def test_incorrect_otp_purpose(self):
        self.execute("""
            UPDATE public.email_otps
            SET purpose = 'password_reset'
            WHERE user_id = :user_id
              AND purpose = 'registration'
        """)

        result = self.verify()

        self.assertEqual(result, "invalid_otp")

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

        record = self.execute("""
            SELECT attempt_count, used_at
            FROM public.email_otps
            WHERE user_id = :user_id
              AND purpose = 'password_reset'
        """).mappings().one()

        self.assertEqual(record["attempt_count"], 0)
        self.assertIsNone(record["used_at"])

    # ==========================================
    # 11. LATEST REGISTRATION OTP
    # ==========================================

    def test_latest_registration_otp(self):
        old_record = self.fetch_otp()

        new_otp = self.wrong_otp

        new_otp_hash = hash_otp(
            new_otp,
            OTP_SECRET_KEY,
        )

        self.execute("""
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
                :created_at
            )
        """,
            email=self.email,
            otp_hash=new_otp_hash,
            created_at=old_record["created_at"],
            expires_at=old_record["expires_at"],
        )

        latest_record = self.fetch_otp()

        self.assertNotEqual(
            latest_record["otp_id"],
            old_record["otp_id"],
        )

        # The previous OTP must not be accepted.
        self.assertEqual(
            self.verify(self.otp),
            "invalid_otp",
        )

        self.assertEqual(
            self.verify(new_otp),
            "verified",
        )

        self.assertTrue(
            self.fetch_user()["is_verified"]
        )

        self.assertIsNotNone(
            self.fetch_otp()["used_at"]
        )

        old_record_after = self.execute("""
            SELECT used_at, attempt_count
            FROM public.email_otps
            WHERE otp_id = :otp_id
        """, otp_id=old_record["otp_id"]).mappings().one()

        self.assertIsNone(old_record_after["used_at"])
        self.assertEqual(
            old_record_after["attempt_count"],
            0,
        )

    # ==========================================
    # 12. SUCCESSFUL VERIFICATION LOGGING
    # ==========================================

    def test_successful_verification_logging(self):
        self.verify()

        logs = self.fetch_verification_logs()

        self.assertEqual(len(logs), 1)

        log = logs[0]

        self.assertEqual(
            log["event_status"],
            "success",
        )

        self.assertEqual(
            log["event_description"],
            "Email verification completed successfully.",
        )

        self.assertEqual(
            str(log["ip_address"]),
            "127.0.0.1",
        )

        self.assertEqual(
            log["user_agent"],
            "LifeQuest OTP Integration Test",
        )

        self.assertNotIn(
            self.otp,
            log["event_description"],
        )

    # ==========================================
    # 13. FAILED VERIFICATION LOGGING
    # ==========================================

    def test_failed_verification_logging(self):
        self.verify(self.wrong_otp)

        logs = self.fetch_verification_logs()

        self.assertEqual(len(logs), 1)

        log = logs[0]

        self.assertEqual(
            log["event_status"],
            "failure",
        )

        self.assertEqual(
            log["event_description"],
            "Incorrect registration OTP.",
        )

        self.assertNotIn(
            self.wrong_otp,
            log["event_description"],
        )

    # ==========================================
    # 14. TRANSACTION ROLLBACK
    # ==========================================

    def test_transaction_rollback(self):
        original_execute = self.connection.execute

        def failing_execute(statement, *args, **kwargs):
            query = str(statement)

            # Simulate an activity logging failure
            # after OTP and account updates.
            if (
                "INSERT INTO public.activity_logs" in query
                and "'EMAIL_VERIFICATION'" in query
            ):
                raise SQLAlchemyError(
                    "Simulated activity logging failure"
                )

            return original_execute(
                statement,
                *args,
                **kwargs,
            )

        with patch.object(
            self.connection,
            "execute",
            side_effect=failing_execute,
        ):
            with self.assertRaises(SQLAlchemyError):
                self.verify()

        # Account verification must be rolled back.
        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

        # OTP consumption must also be rolled back.
        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            0,
        )

        self.assertEqual(
            len(self.fetch_verification_logs()),
            0,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)