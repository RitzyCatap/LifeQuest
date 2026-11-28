import unittest
import secrets

from unittest.mock import patch

from sqlalchemy import text

from database import (
    engine,
    get_account_lockout_status,
    update_account_lockout,
    reset_account_lockout,
    record_failed_login_attempt,
)

from security import hash_password


# ==========================================
# ACCOUNT LOCKOUT DATABASE INTEGRATION TESTS
# ==========================================

class TestAccountLockoutDB(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.addClassCleanup(engine.dispose)

        cls.password_hash = hash_password(
            "LifeQuestTest123!"
        )

    def setUp(self):

        self.connection = engine.connect()

        self.addCleanup(self.connection.close)

        self.transaction = self.connection.begin()

        self.addCleanup(self.rollback_transaction)

        self.username = "Test" + secrets.token_hex(8)

        self.email = (
            self.username.lower() + "@example.com"
        )

        self.ip_address = "192.0.2.30"

        self.user_agent = "LifeQuest Lockout Test"

        self.user_id = self.create_test_user()

    def rollback_transaction(self):

        if self.transaction.is_active:

            self.transaction.rollback()

    # ==========================================
    # TEST ACCOUNT FIXTURE
    # ==========================================

    def create_test_user(self):

        for _ in range(100):

            user_id = (
                f"9999-{secrets.randbelow(10000):04d}"
            )

            result = self.connection.execute(
                text("""
                    INSERT INTO public.users (
                        id_number,
                        first_name,
                        last_name,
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
                        savings_goal,
                        target_savings_date,
                        privacy_consent_at,
                        is_verified,
                        is_admin
                    )
                    VALUES (
                        :user_id,
                        'Test',
                        'Account',
                        DATE '2000-01-01',
                        'Test Street',
                        'Test Barangay',
                        'Test City',
                        'Test Province',
                        'Philippines',
                        '8600',
                        :email,
                        :username,
                        :password_hash,
                        'Financial',
                        10000.00,
                        CURRENT_DATE + 365,
                        clock_timestamp(),
                        TRUE,
                        FALSE
                    )
                    ON CONFLICT (id_number)
                    DO NOTHING
                    RETURNING id_number
                """),
                {
                    "user_id": user_id,
                    "email": self.email,
                    "username": self.username,
                    "password_hash": self.password_hash,
                },
            ).scalar_one_or_none()

            if result is not None:

                return result

        self.fail(
            "Unable to create isolated test account."
        )

    # ==========================================
    # HELPER FUNCTIONS
    # ==========================================

    def get_status(self):

        return get_account_lockout_status(
            self.connection,
            self.user_id,
        )

    def fail_login(self):

        return update_account_lockout(
            self.connection,
            self.user_id,
            self.ip_address,
            self.user_agent,
        )

    def fail_multiple(self, count):

        result = None

        for _ in range(count):

            result = self.fail_login()

        return result

    def reset_lockout(self):

        return reset_account_lockout(
            self.connection,
            self.user_id,
            self.ip_address,
            self.user_agent,
        )

    def expire_lockout(self):

        self.connection.execute(
            text("""
                UPDATE public.account_lockouts
                SET locked_until =
                    clock_timestamp() - INTERVAL '1 second'
                WHERE user_id = :user_id
            """),
            {
                "user_id": self.user_id,
            },
        )

    def get_lockout_row(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.account_lockouts
                WHERE user_id = :user_id
            """),
            {
                "user_id": self.user_id,
            },
        ).mappings().one_or_none()

    def get_activity_logs(self, event_type):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.activity_logs
                WHERE user_id = :user_id
                AND event_type = :event_type
                ORDER BY log_id
            """),
            {
                "user_id": self.user_id,
                "event_type": event_type,
            },
        ).mappings().all()

    def assert_lockout_duration(self, expected_seconds):

        row = self.get_lockout_row()

        actual_seconds = (
            row["locked_until"] - row["last_failed_at"]
        ).total_seconds()

        self.assertEqual(
            actual_seconds,
            expected_seconds,
        )

    # ==========================================
    # 1. NEW ACCOUNT STATUS
    # ==========================================

    def test_new_account_status(self):

        result = self.get_status()

        self.assertFalse(result["is_locked"])

        self.assertEqual(result["failed_attempts"], 0)

        self.assertEqual(result["lockout_tier"], 0)

        self.assertEqual(result["remaining_seconds"], 0)

        self.assertIsNone(result["locked_until"])

        self.assertFalse(result["show_forgot_password"])

    # ==========================================
    # 2. STATUS CHECK DOES NOT CREATE A ROW
    # ==========================================

    def test_status_check_does_not_create_row(self):

        self.get_status()

        self.assertIsNone(
            self.get_lockout_row()
        )

    # ==========================================
    # 3. FIRST FAILED ATTEMPT
    # ==========================================

    def test_first_failed_attempt(self):

        result = self.fail_login()

        self.assertEqual(result["failed_attempts"], 1)

        self.assertTrue(result["counter_incremented"])

        self.assertFalse(result["is_locked"])

        self.assertFalse(result["lockout_triggered"])

        self.assertFalse(result["show_forgot_password"])

    # ==========================================
    # 4. SECOND FAILED ATTEMPT
    # ==========================================

    def test_second_failed_attempt(self):

        result = self.fail_multiple(2)

        self.assertEqual(result["failed_attempts"], 2)

        self.assertFalse(result["is_locked"])

        self.assertTrue(result["show_forgot_password"])

    # ==========================================
    # 5. TIER 1 LOCKOUT
    # ==========================================

    def test_tier_one_lockout(self):

        result = self.fail_multiple(3)

        self.assertEqual(result["failed_attempts"], 3)

        self.assertEqual(result["lockout_tier"], 1)

        self.assertTrue(result["is_locked"])

        self.assertTrue(result["lockout_triggered"])

        self.assert_lockout_duration(15)

    # ==========================================
    # 6. ACTIVE LOCKOUT COUNTER PROTECTION
    # ==========================================

    def test_active_lockout_counter_unchanged(self):

        self.fail_multiple(3)

        result = self.fail_login()

        self.assertEqual(result["failed_attempts"], 3)

        self.assertFalse(result["counter_incremented"])

        self.assertFalse(result["lockout_triggered"])

        self.assertTrue(result["is_locked"])

    # ==========================================
    # 7. ACTIVE LOCKOUT NOT EXTENDED
    # ==========================================

    def test_active_lockout_not_extended(self):

        original = self.fail_multiple(3)

        updated = self.fail_login()

        self.assertEqual(
            original["locked_until"],
            updated["locked_until"],
        )

    # ==========================================
    # 8. LOCKOUT EXPIRATION
    # ==========================================

    def test_lockout_expiration(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.get_status()

        self.assertFalse(result["is_locked"])

        self.assertEqual(result["remaining_seconds"], 0)

        self.assertEqual(result["failed_attempts"], 3)

        self.assertEqual(result["lockout_tier"], 1)

    # ==========================================
    # 9. FOURTH FAILED ATTEMPT
    # ==========================================

    def test_fourth_failed_attempt(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.fail_login()

        self.assertEqual(result["failed_attempts"], 4)

        self.assertEqual(result["lockout_tier"], 1)

        self.assertFalse(result["is_locked"])

    # ==========================================
    # 10. FIFTH FAILED ATTEMPT
    # ==========================================

    def test_fifth_failed_attempt(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.fail_multiple(2)

        self.assertEqual(result["failed_attempts"], 5)

        self.assertFalse(result["is_locked"])

    # ==========================================
    # 11. TIER 2 LOCKOUT
    # ==========================================

    def test_tier_two_lockout(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.fail_multiple(3)

        self.assertEqual(result["failed_attempts"], 6)

        self.assertEqual(result["lockout_tier"], 2)

        self.assertTrue(result["is_locked"])

        self.assert_lockout_duration(30)

    # ==========================================
    # 12. TIER 3 LOCKOUT
    # ==========================================

    def test_tier_three_lockout(self):

        for _ in range(2):

            self.fail_multiple(3)

            self.expire_lockout()

        result = self.fail_multiple(3)

        self.assertEqual(result["failed_attempts"], 9)

        self.assertEqual(result["lockout_tier"], 3)

        self.assertTrue(result["is_locked"])

        self.assert_lockout_duration(60)

    # ==========================================
    # 13. REPEATED TIER 3 LOCKOUT
    # ==========================================

    def test_repeated_tier_three_lockout(self):

        for _ in range(3):

            self.fail_multiple(3)

            self.expire_lockout()

        result = self.fail_multiple(3)

        self.assertEqual(result["failed_attempts"], 12)

        self.assertEqual(result["lockout_tier"], 3)

        self.assertTrue(result["is_locked"])

        self.assert_lockout_duration(60)

    # ==========================================
    # 14. LOCKOUT COUNTDOWN
    # ==========================================

    def test_lockout_countdown(self):

        result = self.fail_multiple(3)

        self.assertGreater(
            result["remaining_seconds"], 0
        )

        self.assertLessEqual(
            result["remaining_seconds"], 15
        )

    # ==========================================
    # 15. LOCKOUT ACTIVITY LOG
    # ==========================================

    def test_lockout_activity_log(self):

        self.fail_multiple(3)

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT"
        )

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "blocked",
        )

        self.assertIn(
            "Tier 1",
            logs[0]["event_description"],
        )

    # ==========================================
    # 16. NO PREMATURE LOCKOUT LOG
    # ==========================================

    def test_no_premature_lockout_log(self):

        self.fail_multiple(2)

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT"
        )

        self.assertEqual(len(logs), 0)

    # ==========================================
    # 17. NO DUPLICATE ACTIVE LOCKOUT LOG
    # ==========================================

    def test_no_duplicate_active_lockout_log(self):

        self.fail_multiple(3)

        self.fail_multiple(5)

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT"
        )

        self.assertEqual(len(logs), 1)

    # ==========================================
    # 18. ALL THREE LOCKOUT EVENTS LOGGED
    # ==========================================

    def test_all_three_lockout_events_logged(self):

        for _ in range(3):

            self.fail_multiple(3)

            self.expire_lockout()

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT"
        )

        self.assertEqual(len(logs), 3)

        for index, log in enumerate(logs, start=1):

            self.assertIn(
                f"Tier {index}",
                log["event_description"],
            )

    # ==========================================
    # 19. RESET NEW ACCOUNT
    # ==========================================

    def test_reset_new_account(self):

        result = self.reset_lockout()

        self.assertFalse(result)

        self.assertIsNone(
            self.get_lockout_row()
        )

    # ==========================================
    # 20. RESET FAILED ATTEMPTS
    # ==========================================

    def test_reset_failed_attempts(self):

        self.fail_multiple(2)

        result = self.reset_lockout()

        self.assertTrue(result)

        status = self.get_status()

        self.assertEqual(status["failed_attempts"], 0)

        self.assertFalse(status["show_forgot_password"])

    # ==========================================
    # 21. RESET ACTIVE LOCKOUT
    # ==========================================

    def test_reset_active_lockout(self):

        self.fail_multiple(3)

        self.assertTrue(
            self.reset_lockout()
        )

        status = self.get_status()

        self.assertFalse(status["is_locked"])

        self.assertEqual(status["failed_attempts"], 0)

        self.assertEqual(status["lockout_tier"], 0)

        self.assertIsNone(status["locked_until"])

    # ==========================================
    # 22. RESET TIMESTAMP FIELDS
    # ==========================================

    def test_reset_timestamp_fields(self):

        self.fail_multiple(3)

        self.reset_lockout()

        row = self.get_lockout_row()

        self.assertIsNone(row["locked_until"])

        self.assertIsNone(row["last_failed_at"])

        self.assertIsNotNone(row["updated_at"])

    # ==========================================
    # 23. RESET ACTIVITY LOG
    # ==========================================

    def test_reset_activity_log(self):

        self.fail_multiple(3)

        self.reset_lockout()

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT_RESET"
        )

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "success",
        )

    # ==========================================
    # 24. REPEATED RESET
    # ==========================================

    def test_repeated_reset(self):

        self.fail_login()

        self.assertTrue(
            self.reset_lockout()
        )

        self.assertFalse(
            self.reset_lockout()
        )

        logs = self.get_activity_logs(
            "ACCOUNT_LOCKOUT_RESET"
        )

        self.assertEqual(len(logs), 1)

    # ==========================================
    # 25. FAILURE AFTER RESET
    # ==========================================

    def test_failure_after_reset(self):

        self.fail_multiple(3)

        self.reset_lockout()

        result = self.fail_login()

        self.assertEqual(result["failed_attempts"], 1)

        self.assertEqual(result["lockout_tier"], 0)

        self.assertFalse(result["is_locked"])

    # ==========================================
    # 26. HISTORICAL RECORDS PRESERVED
    # ==========================================

    def test_historical_records_preserved(self):

        for _ in range(3):

            record_failed_login_attempt(
                connection=self.connection,
                username=self.username,
                ip_address=self.ip_address,
                user_id=self.user_id,
                user_agent=self.user_agent,
            )

            self.fail_login()

        self.reset_lockout()

        attempts = self.connection.execute(
            text("""
                SELECT COUNT(*)
                FROM public.login_attempts
                WHERE user_id = :user_id
                AND is_successful = FALSE
            """),
            {
                "user_id": self.user_id,
            },
        ).scalar_one()

        self.assertEqual(attempts, 3)

        self.assertEqual(
            len(self.get_activity_logs("LOGIN_FAILED")),
            3,
        )

        self.assertEqual(
            len(self.get_activity_logs("ACCOUNT_LOCKOUT")),
            1,
        )

    # ==========================================
    # 27. NONEXISTENT ACCOUNT
    # ==========================================

    def test_nonexistent_account(self):

        missing_id = self.connection.execute(
            text("""
                SELECT candidate.id_number
                FROM (
                    SELECT
                        '9999-' ||
                        LPAD(n::text, 4, '0')
                        AS id_number
                    FROM generate_series(0, 9999) AS n
                ) AS candidate
                WHERE NOT EXISTS (
                    SELECT 1
                    FROM public.users
                    WHERE users.id_number =
                        candidate.id_number
                )
                LIMIT 1
            """)
        ).scalar_one()

        with self.assertRaises(ValueError):

            get_account_lockout_status(
                self.connection,
                missing_id,
            )

    # ==========================================
    # 28. INVALID IP ADDRESS
    # ==========================================

    def test_invalid_ip_address(self):

        with self.assertRaises(ValueError):

            update_account_lockout(
                self.connection,
                self.user_id,
                "invalid-ip",
            )

        self.assertIsNone(
            self.get_lockout_row()
        )

    # ==========================================
    # 29. LOCKOUT TRANSACTION ROLLBACK
    # ==========================================

    def test_lockout_transaction_rollback(self):

        savepoint = self.connection.begin_nested()

        try:

            self.fail_multiple(3)

            self.assertTrue(
                self.get_status()["is_locked"]
            )

        finally:

            savepoint.rollback()

        self.assertIsNone(
            self.get_lockout_row()
        )

        self.assertEqual(
            len(self.get_activity_logs("ACCOUNT_LOCKOUT")),
            0,
        )

    # ==========================================
    # 30. RESET TRANSACTION ROLLBACK
    # ==========================================

    def test_reset_transaction_rollback(self):

        self.fail_multiple(3)

        original = self.get_lockout_row()

        savepoint = self.connection.begin_nested()

        try:

            self.reset_lockout()

            self.assertEqual(
                self.get_status()["failed_attempts"],
                0,
            )

        finally:

            savepoint.rollback()

        restored = self.get_lockout_row()

        self.assertEqual(
            restored["failed_attempts"],
            3,
        )

        self.assertEqual(
            restored["locked_until"],
            original["locked_until"],
        )

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "ACCOUNT_LOCKOUT_RESET"
                )
            ),
            0,
        )

    # ==========================================
    # 31. ATOMIC LOCKOUT LOGGING
    # ==========================================

    def test_atomic_lockout_logging(self):

        self.fail_multiple(2)

        original_execute = self.connection.execute

        def simulated_execute(
            statement,
            *args,
            **kwargs,
        ):

            if "INSERT INTO public.activity_logs" in str(
                statement
            ):

                raise RuntimeError(
                    "Simulated audit logging failure"
                )

            return original_execute(
                statement,
                *args,
                **kwargs,
            )

        with self.assertRaises(RuntimeError):

            with self.connection.begin_nested():

                with patch.object(
                    self.connection,
                    "execute",
                    side_effect=simulated_execute,
                ):

                    self.fail_login()

        result = self.get_status()

        self.assertEqual(result["failed_attempts"], 2)

        self.assertFalse(result["is_locked"])

        self.assertEqual(
            len(self.get_activity_logs("ACCOUNT_LOCKOUT")),
            0,
        )

    # ==========================================
    # 32. ATOMIC RESET LOGGING
    # ==========================================

    def test_atomic_reset_logging(self):

        self.fail_multiple(3)

        original_execute = self.connection.execute

        def simulated_execute(
            statement,
            *args,
            **kwargs,
        ):

            if "INSERT INTO public.activity_logs" in str(
                statement
            ):

                raise RuntimeError(
                    "Simulated reset logging failure"
                )

            return original_execute(
                statement,
                *args,
                **kwargs,
            )

        with self.assertRaises(RuntimeError):

            with self.connection.begin_nested():

                with patch.object(
                    self.connection,
                    "execute",
                    side_effect=simulated_execute,
                ):

                    self.reset_lockout()

        result = self.get_status()

        self.assertEqual(result["failed_attempts"], 3)

        self.assertEqual(result["lockout_tier"], 1)

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "ACCOUNT_LOCKOUT_RESET"
                )
            ),
            0,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)