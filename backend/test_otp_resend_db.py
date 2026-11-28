import unittest

from copy import deepcopy
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

import database

from config import (
    OTP_SECRET_KEY,
    OTP_EXPIRY_MINUTES,
    OTP_MAX_ATTEMPTS,
    OTP_MAX_RESENDS,
    OTP_RESEND_COOLDOWN_SECONDS,
)

from schemas import RegistrationSchema
from security import hash_otp, verify_otp
from test_schemas import VALID_DATA


# ==========================================
# OTP RESEND DATABASE INTEGRATION TESTS
# ==========================================

class TestOTPResendDatabase(unittest.TestCase):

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
        self.original_otp = database.insert_registered_user(
            self.registration,
            ip_address="127.0.0.1",
            user_agent="LifeQuest OTP Resend Integration Test",
        )

        self.original_record = self.fetch_otp()

    # ==========================================
    # TEST HELPERS
    # ==========================================

    def execute(self, query, **params):

        return self.connection.execute(
            text(query),
            {
                "user_id": self.user_id,
                **params,
            },
        )

    def resend(self, email=None):

        return database.resend_registration_otp(
            email=self.email if email is None else email,
            ip_address="127.0.0.1",
            user_agent="LifeQuest OTP Resend Integration Test",
        )

    def verify(self, otp):

        return database.verify_registration_otp(
            email=self.email,
            otp=otp,
            ip_address="127.0.0.1",
            user_agent="LifeQuest OTP Resend Integration Test",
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

    def fetch_otp_by_id(self, otp_id):

        return self.execute("""
            SELECT *
            FROM public.email_otps
            WHERE user_id = :user_id
              AND otp_id = :otp_id
        """, otp_id=otp_id).mappings().one()

    def fetch_otp_records(self):

        return self.execute("""
            SELECT *
            FROM public.email_otps
            WHERE user_id = :user_id
              AND purpose = 'registration'
            ORDER BY created_at, otp_id
        """).mappings().all()

    def fetch_resend_logs(self):

        return self.execute("""
            SELECT *
            FROM public.activity_logs
            WHERE user_id = :user_id
              AND event_type = 'OTP_RESEND'
        """).mappings().all()

    def allow_resend(self):

        # Simulate elapsed cooldown without waiting.
        self.execute("""
            UPDATE public.email_otps
            SET last_sent_at = :last_sent_at
            WHERE otp_id = :otp_id
        """,
            last_sent_at=(
                datetime.now(timezone.utc)
                - timedelta(
                    seconds=OTP_RESEND_COOLDOWN_SECONDS + 1
                )
            ),
            otp_id=self.fetch_otp()["otp_id"],
        )

    def successful_resend(self):

        self.allow_resend()

        result, otp = self.resend()

        self.assertEqual(result, "sent")
        self.assertIsNotNone(otp)

        return otp

    def distinct_otp(self, *excluded):

        for number in range(10):
            candidate = f"{number:06d}"

            if candidate not in excluded:
                return candidate

        self.fail("Unable to prepare distinct test OTP.")

    # ==========================================
    # 1. SUCCESSFUL OTP RESEND
    # ==========================================

    def test_successful_resend(self):

        otp = self.successful_resend()

        self.assertRegex(otp, r"^[0-9]{6}$")

        self.assertNotEqual(
            otp,
            self.original_otp,
        )

        self.assertEqual(
            len(self.fetch_otp_records()),
            2,
        )

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 2. PREVIOUS OTP INVALIDATION
    # ==========================================

    def test_previous_otp_invalidation(self):

        self.successful_resend()

        old_record = self.fetch_otp_by_id(
            self.original_record["otp_id"]
        )

        self.assertIsNotNone(
            old_record["used_at"]
        )

        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

    # ==========================================
    # 3. SECURE OTP HASH STORAGE
    # ==========================================

    def test_new_otp_hash(self):

        otp = self.successful_resend()

        record = self.fetch_otp()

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
            record["otp_hash"],
            hash_otp(otp, OTP_SECRET_KEY),
        )

    # ==========================================
    # 4. RESEND COUNTER INCREMENT
    # ==========================================

    def test_resend_counter_increment(self):

        self.successful_resend()

        self.assertEqual(
            self.fetch_otp()["resend_count"],
            1,
        )

        self.successful_resend()

        self.assertEqual(
            self.fetch_otp()["resend_count"],
            2,
        )

    # ==========================================
    # 5. VERIFICATION ATTEMPTS RESET
    # ==========================================

    def test_verification_attempts_reset(self):

        self.execute("""
            UPDATE public.email_otps
            SET attempt_count = :attempt_count
            WHERE otp_id = :otp_id
        """,
            attempt_count=OTP_MAX_ATTEMPTS,
            otp_id=self.original_record["otp_id"],
        )

        self.successful_resend()

        self.assertEqual(
            self.fetch_otp()["attempt_count"],
            0,
        )

        old_record = self.fetch_otp_by_id(
            self.original_record["otp_id"]
        )

        self.assertEqual(
            old_record["attempt_count"],
            OTP_MAX_ATTEMPTS,
        )

    # ==========================================
    # 6. NEW OTP EXPIRATION
    # ==========================================

    def test_new_otp_expiration(self):

        self.successful_resend()

        record = self.fetch_otp()

        self.assertEqual(
            record["expires_at"] - record["created_at"],
            timedelta(minutes=OTP_EXPIRY_MINUTES),
        )

        self.assertEqual(
            record["last_sent_at"],
            record["created_at"],
        )

        self.assertGreater(
            record["expires_at"],
            datetime.now(timezone.utc),
        )

    # ==========================================
    # 7. COOLDOWN ENFORCEMENT
    # ==========================================

    def test_resend_cooldown(self):

        result, otp = self.resend()

        self.assertEqual(result, "cooldown")
        self.assertIsNone(otp)

        self.assertEqual(
            len(self.fetch_otp_records()),
            1,
        )

        self.assertEqual(
            self.fetch_otp()["resend_count"],
            0,
        )

        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

    # ==========================================
    # 8. EXACT COOLDOWN BOUNDARY
    # ==========================================

    def test_cooldown_boundary(self):

        fixed_time = datetime.now(timezone.utc)

        self.execute("""
            UPDATE public.email_otps
            SET last_sent_at = :last_sent_at
            WHERE otp_id = :otp_id
        """,
            last_sent_at=(
                fixed_time
                - timedelta(
                    seconds=OTP_RESEND_COOLDOWN_SECONDS
                )
            ),
            otp_id=self.original_record["otp_id"],
        )

        with patch("database.datetime") as mock_datetime:

            mock_datetime.now.return_value = fixed_time

            result, otp = self.resend()

        self.assertEqual(result, "sent")
        self.assertIsNotNone(otp)

    # ==========================================
    # 9. THIRD RESEND ALLOWED
    # ==========================================

    def test_third_resend_allowed(self):

        for _ in range(OTP_MAX_RESENDS):
            self.successful_resend()

        self.assertEqual(
            self.fetch_otp()["resend_count"],
            OTP_MAX_RESENDS,
        )

        self.assertEqual(
            len(self.fetch_otp_records()),
            OTP_MAX_RESENDS + 1,
        )

    # ==========================================
    # 10. FOURTH RESEND BLOCKED
    # ==========================================

    def test_maximum_resend_limit(self):

        for _ in range(OTP_MAX_RESENDS):
            self.successful_resend()

        self.allow_resend()

        result, otp = self.resend()

        self.assertEqual(
            result,
            "resend_limit_reached",
        )

        self.assertIsNone(otp)

        self.assertEqual(
            self.fetch_otp()["resend_count"],
            OTP_MAX_RESENDS,
        )

        self.assertEqual(
            len(self.fetch_otp_records()),
            OTP_MAX_RESENDS + 1,
        )

        self.assertIsNone(
            self.fetch_otp()["used_at"]
        )

    # ==========================================
    # 11. UNREGISTERED EMAIL
    # ==========================================

    def test_unregistered_email(self):

        unknown_email = (
            "unknown-resend-test@example.invalid"
        )

        exists = self.execute("""
            SELECT EXISTS (
                SELECT 1
                FROM public.users
                WHERE LOWER(email) = LOWER(:email)
            )
        """, email=unknown_email).scalar_one()

        self.assertFalse(exists)

        result, otp = self.resend(
            email=unknown_email
        )

        self.assertEqual(
            result,
            "invalid_account",
        )

        self.assertIsNone(otp)

    # ==========================================
    # 12. ALREADY VERIFIED ACCOUNT
    # ==========================================

    def test_already_verified_account(self):

        self.assertEqual(
            self.verify(self.original_otp),
            "verified",
        )

        result, otp = self.resend()

        self.assertEqual(
            result,
            "already_verified",
        )

        self.assertIsNone(otp)

        self.assertTrue(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 13. MISSING REGISTRATION OTP
    # ==========================================

    def test_missing_registration_otp(self):

        self.execute("""
            DELETE FROM public.email_otps
            WHERE user_id = :user_id
              AND purpose = 'registration'
        """)

        result, otp = self.resend()

        self.assertEqual(
            result,
            "otp_unavailable",
        )

        self.assertIsNone(otp)

    # ==========================================
    # 14. CONSUMED OTP
    # ==========================================

    def test_consumed_otp(self):

        self.execute("""
            UPDATE public.email_otps
            SET used_at = clock_timestamp()
            WHERE otp_id = :otp_id
        """, otp_id=self.original_record["otp_id"])

        result, otp = self.resend()

        self.assertEqual(
            result,
            "otp_unavailable",
        )

        self.assertIsNone(otp)

    # ==========================================
    # 15. INCORRECT OTP PURPOSE
    # ==========================================

    def test_incorrect_otp_purpose(self):

        self.execute("""
            UPDATE public.email_otps
            SET purpose = 'password_reset'
            WHERE otp_id = :otp_id
        """, otp_id=self.original_record["otp_id"])

        result, otp = self.resend()

        self.assertEqual(
            result,
            "otp_unavailable",
        )

        self.assertIsNone(otp)

        record = self.fetch_otp_by_id(
            self.original_record["otp_id"]
        )

        self.assertEqual(
            record["purpose"],
            "password_reset",
        )

        self.assertIsNone(record["used_at"])
        self.assertEqual(record["resend_count"], 0)

    # ==========================================
    # 16. SUCCESSFUL RESEND LOGGING
    # ==========================================

    def test_successful_resend_logging(self):

        otp = self.successful_resend()

        logs = self.fetch_resend_logs()

        self.assertEqual(len(logs), 1)

        log = logs[0]

        self.assertEqual(
            log["event_status"],
            "success",
        )

        self.assertEqual(
            log["event_description"],
            "New registration OTP generated successfully.",
        )

        self.assertEqual(
            str(log["ip_address"]),
            "127.0.0.1",
        )

        self.assertEqual(
            log["user_agent"],
            "LifeQuest OTP Resend Integration Test",
        )

        self.assertNotIn(
            otp,
            log["event_description"],
        )

    # ==========================================
    # 17. BLOCKED RESEND LOGGING
    # ==========================================

    def test_blocked_resend_logging(self):

        self.resend()

        logs = self.fetch_resend_logs()

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "blocked",
        )

        self.assertEqual(
            logs[0]["event_description"],
            "OTP resend requested during cooldown.",
        )

    # ==========================================
    # 18. TRANSACTION ROLLBACK
    # ==========================================

    def test_transaction_rollback(self):

        self.allow_resend()

        original_execute = self.connection.execute

        def failing_execute(statement, *args, **kwargs):

            query = str(statement)

            if (
                "INSERT INTO public.activity_logs" in query
                and "'OTP_RESEND'" in query
            ):
                raise SQLAlchemyError(
                    "Simulated resend logging failure"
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
                self.resend()

        self.assertEqual(
            len(self.fetch_otp_records()),
            1,
        )

        record = self.fetch_otp()

        self.assertIsNone(record["used_at"])
        self.assertEqual(record["resend_count"], 0)

        self.assertEqual(
            record["otp_hash"],
            self.original_record["otp_hash"],
        )

        self.assertEqual(
            len(self.fetch_resend_logs()),
            0,
        )

    # ==========================================
    # 19. PREVIOUS OTP REJECTION
    # ==========================================

    def test_previous_otp_rejected(self):

        self.successful_resend()

        self.assertEqual(
            self.verify(self.original_otp),
            "invalid_otp",
        )

        self.assertFalse(
            self.fetch_user()["is_verified"]
        )

    # ==========================================
    # 20. NEW OTP VERIFICATION
    # ==========================================

    def test_new_otp_verification(self):

        new_otp = self.successful_resend()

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

    # ==========================================
    # 21. DUPLICATE OTP GENERATION
    # ==========================================

    def test_duplicate_otp_generation(self):

        self.allow_resend()

        distinct = self.distinct_otp(
            self.original_otp
        )

        with patch(
            "database.generate_otp",
            side_effect=[
                self.original_otp,
                distinct,
            ],
        ) as mock_generate:

            result, otp = self.resend()

        self.assertEqual(result, "sent")
        self.assertEqual(otp, distinct)
        self.assertEqual(mock_generate.call_count, 2)

    # ==========================================
    # 22. OLDER OTP HISTORY REPETITION
    # ==========================================

    def test_older_otp_history_repetition(self):

        first_resend = self.successful_resend()

        self.allow_resend()

        distinct = self.distinct_otp(
            self.original_otp,
            first_resend,
        )

        with patch(
            "database.generate_otp",
            side_effect=[
                self.original_otp,
                first_resend,
                distinct,
            ],
        ) as mock_generate:

            result, otp = self.resend()

        self.assertEqual(result, "sent")
        self.assertEqual(otp, distinct)
        self.assertEqual(mock_generate.call_count, 3)

    # ==========================================
    # 23. OTP GENERATION ATTEMPTS EXHAUSTED
    # ==========================================

    def test_generation_attempts_exhausted(self):

        self.allow_resend()

        with patch(
            "database.generate_otp",
            return_value=self.original_otp,
        ) as mock_generate:

            result, otp = self.resend()

        self.assertEqual(
            result,
            "generation_failed",
        )

        self.assertIsNone(otp)
        self.assertEqual(mock_generate.call_count, 10)

        self.assertEqual(
            self.fetch_resend_logs()[0]["event_status"],
            "failure",
        )

    # ==========================================
    # 24. PRESERVE OTP ON GENERATION FAILURE
    # ==========================================

    def test_generation_failure_preserves_otp(self):

        self.allow_resend()

        before = dict(self.fetch_otp())

        with patch(
            "database.generate_otp",
            return_value=self.original_otp,
        ):

            result, otp = self.resend()

        self.assertEqual(
            result,
            "generation_failed",
        )

        self.assertIsNone(otp)

        self.assertEqual(
            dict(self.fetch_otp()),
            before,
        )

        self.assertEqual(
            len(self.fetch_otp_records()),
            1,
        )

    # ==========================================
    # 25. EXPIRED OTP RESEND
    # ==========================================

    def test_expired_otp_resend(self):

        current_time = datetime.now(timezone.utc)

        self.execute("""
            UPDATE public.email_otps
            SET
                created_at = :created_at,
                expires_at = :expires_at,
                last_sent_at = :created_at
            WHERE otp_id = :otp_id
        """,
            created_at=(
                current_time - timedelta(minutes=6)
            ),
            expires_at=(
                current_time - timedelta(minutes=1)
            ),
            otp_id=self.original_record["otp_id"],
        )

        result, otp = self.resend()

        self.assertEqual(result, "sent")
        self.assertIsNotNone(otp)

        self.assertGreater(
            self.fetch_otp()["expires_at"],
            current_time,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)