import secrets
import unittest

from contextlib import contextmanager
from unittest.mock import patch

from sqlalchemy import text

from database import (
    engine,
    authenticate_login,
    get_account_lockout_status,
    get_ip_block_status,
    count_recent_ip_failures,
    record_failed_login_attempt,
)

from schemas import LoginSchema
from security import hash_password


# ==========================================
# COORDINATED AUTHENTICATION INTEGRATION TESTS
# ==========================================

class TestAuthenticationDB(unittest.TestCase):

    CORRECT_PASSWORD = "LifeQuestTest123!"
    WRONG_PASSWORD = "IncorrectPassword123!"

    @classmethod
    def setUpClass(cls):

        cls.addClassCleanup(engine.dispose)

        cls.password_hash = hash_password(
            cls.CORRECT_PASSWORD
        )

    # ======================================
    # TEST ENVIRONMENT
    # ======================================

    def setUp(self):

        self.connection = engine.connect()

        self.addCleanup(
            self.connection.close
        )

        self.transaction = self.connection.begin()

        self.addCleanup(
            self.rollback_transaction
        )

        self.ip_address = (
            f"2001:db8::{secrets.token_hex(2)}:"
            f"{secrets.token_hex(2)}:"
            f"{secrets.token_hex(2)}"
        )

        self.other_ip = (
            f"2001:db8:1::{secrets.token_hex(2)}:"
            f"{secrets.token_hex(2)}"
        )

        self.user_agent = (
            "LifeQuest Authentication Test"
        )

        self.user_id, self.username = (
            self.create_test_user()
        )

        # Redirect authentication transactions
        # into the isolated test connection.

        patcher = patch(
            "database.engine.begin",
            side_effect=self.test_transaction,
        )

        patcher.start()

        self.addCleanup(patcher.stop)

    def rollback_transaction(self):

        if self.transaction.is_active:

            self.transaction.rollback()

    @contextmanager
    def test_transaction(self):

        with self.connection.begin_nested():

            yield self.connection

    # ======================================
    # TEST ACCOUNT FIXTURE
    # ======================================

    def create_test_user(
        self,
        is_verified=True,
    ):

        username = "Test" + secrets.token_hex(8)

        email = username.lower() + "@example.com"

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
                        :is_verified,
                        FALSE
                    )
                    ON CONFLICT (id_number)
                    DO NOTHING
                    RETURNING id_number
                """),
                {
                    "user_id": user_id,
                    "email": email,
                    "username": username,
                    "password_hash": self.password_hash,
                    "is_verified": is_verified,
                },
            ).scalar_one_or_none()

            if result is not None:

                return result, username

        self.fail(
            "Unable to create isolated test account."
        )

    # ======================================
    # HELPER FUNCTIONS
    # ======================================

    def login(
        self,
        username=None,
        password=None,
        ip_address=None,
    ):

        credentials = LoginSchema(
            username=(
                username
                if username is not None
                else self.username
            ),
            password=(
                password
                if password is not None
                else self.WRONG_PASSWORD
            ),
        )

        return authenticate_login(
            credentials,
            ip_address or self.ip_address,
            self.user_agent,
        )

    def fail_multiple(self, count):

        result = None

        for _ in range(count):

            result = self.login()

        return result

    def account_status(self):

        return get_account_lockout_status(
            self.connection,
            self.user_id,
        )

    def ip_status(self):

        return get_ip_block_status(
            self.connection,
            self.ip_address,
        )

    def expire_lockout(self):

        self.connection.execute(
            text("""
                UPDATE public.account_lockouts
                SET locked_until =
                    clock_timestamp()
                    - INTERVAL '1 second'
                WHERE user_id = :user_id
            """),
            {
                "user_id": self.user_id,
            },
        )

    def failure_count(self):

        return count_recent_ip_failures(
            self.connection,
            self.ip_address,
        )

    def get_failed_attempts(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.login_attempts
                WHERE ip_address =
                    CAST(:ip_address AS inet)
                AND is_successful = FALSE
                ORDER BY attempt_id
            """),
            {
                "ip_address": self.ip_address,
            },
        ).mappings().all()

    def get_activity_logs(self, event_type):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.activity_logs
                WHERE ip_address =
                    CAST(:ip_address AS inet)
                AND event_type = :event_type
                ORDER BY log_id
            """),
            {
                "ip_address": self.ip_address,
                "event_type": event_type,
            },
        ).mappings().all()

    def seed_ip_failures(self, count):

        for _ in range(count):

            record_failed_login_attempt(
                connection=self.connection,
                username="Test" + secrets.token_hex(8),
                ip_address=self.ip_address,
                user_agent=self.user_agent,
            )

    # ======================================
    # CREDENTIAL VERIFICATION TESTS
    # ======================================

    # 1. Correct credentials

    def test_correct_credentials(self):

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

        self.assertEqual(
            result["user_id"],
            self.user_id,
        )

    # 2. Incorrect password

    def test_incorrect_password(self):

        result = self.login()

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

        self.assertIsNone(
            result["user_id"]
        )

    # 3. Nonexistent username

    def test_nonexistent_username(self):

        result = self.login(
            username="None" + secrets.token_hex(8)
        )

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

        self.assertIsNone(
            result["user_id"]
        )

    # 4. Case-insensitive username

    def test_case_insensitive_username(self):

        result = self.login(
            username=self.username.upper(),
            password=self.CORRECT_PASSWORD,
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

    # 5. Password remains case-sensitive

    def test_case_sensitive_password(self):

        result = self.login(
            password=self.CORRECT_PASSWORD.lower()
        )

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

    # 6. Unverified email

    def test_unverified_email(self):

        _, username = self.create_test_user(
            is_verified=False
        )

        result = self.login(
            username=username,
            password=self.CORRECT_PASSWORD,
        )

        self.assertEqual(
            result["result"],
            "email_not_verified",
        )

        self.assertIsNone(
            result["user_id"]
        )

    # ======================================
    # FAILED LOGIN TRACKING TESTS
    # ======================================

    # 7. Failed login record

    def test_failed_login_record_created(self):

        self.login()

        attempts = self.get_failed_attempts()

        self.assertEqual(len(attempts), 1)

        self.assertEqual(
            attempts[0]["user_id"],
            self.user_id,
        )

        self.assertEqual(
            attempts[0]["attempted_username"],
            self.username,
        )

        self.assertFalse(
            attempts[0]["is_successful"]
        )

    # 8. Unknown account failure record

    def test_unknown_account_failure_record(self):

        username = "None" + secrets.token_hex(8)

        self.login(username=username)

        attempts = self.get_failed_attempts()

        self.assertEqual(len(attempts), 1)

        self.assertIsNone(
            attempts[0]["user_id"]
        )

        self.assertEqual(
            attempts[0]["attempted_username"],
            username,
        )

    # 9. Failed login activity log

    def test_failed_login_activity_log(self):

        self.login()

        logs = self.get_activity_logs(
            "LOGIN_FAILED"
        )

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "failure",
        )

        self.assertEqual(
            logs[0]["user_id"],
            self.user_id,
        )

        self.assertEqual(
            logs[0]["username_typed"],
            self.username,
        )

    # 10. Account failure counter

    def test_account_failure_counter(self):

        self.fail_multiple(2)

        status = self.account_status()

        self.assertEqual(
            status["failed_attempts"],
            2,
        )

        self.assertFalse(
            status["is_locked"]
        )

    # ======================================
    # FORGOT PASSWORD THRESHOLD TESTS
    # ======================================

    # 11. Hidden after first failure

    def test_forgot_password_first_failure(self):

        result = self.login()

        self.assertFalse(
            result["show_forgot_password"]
        )

    # 12. Visible after second failure

    def test_forgot_password_second_failure(self):

        result = self.fail_multiple(2)

        self.assertTrue(
            result["show_forgot_password"]
        )

    # 13. Visible during account lockout

    def test_forgot_password_during_lockout(self):

        result = self.fail_multiple(3)

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertTrue(
            result["show_forgot_password"]
        )

    # ======================================
    # PROGRESSIVE ACCOUNT LOCKOUT TESTS
    # ======================================

    # 14. Tier 1 lockout

    def test_tier_one_lockout(self):

        result = self.fail_multiple(3)

        status = self.account_status()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertEqual(
            status["lockout_tier"],
            1,
        )

        self.assertGreater(
            result["remaining_seconds"],
            0,
        )

        self.assertLessEqual(
            result["remaining_seconds"],
            15,
        )

    # 15. Tier 2 lockout

    def test_tier_two_lockout(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.fail_multiple(3)

        status = self.account_status()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertEqual(
            status["failed_attempts"],
            6,
        )

        self.assertEqual(
            status["lockout_tier"],
            2,
        )

        self.assertGreater(
            result["remaining_seconds"],
            0,
        )

        self.assertLessEqual(
            result["remaining_seconds"],
            30,
        )

    # 16. Tier 3 lockout

    def test_tier_three_lockout(self):

        self.fail_multiple(3)

        self.expire_lockout()

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.fail_multiple(3)

        status = self.account_status()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertEqual(
            status["failed_attempts"],
            9,
        )

        self.assertEqual(
            status["lockout_tier"],
            3,
        )

        self.assertGreater(
            result["remaining_seconds"],
            0,
        )

        self.assertLessEqual(
            result["remaining_seconds"],
            60,
        )

    # 17. Active lockout is not extended

    def test_active_lockout_not_extended(self):

        self.fail_multiple(3)

        before = self.account_status()

        result = self.login()

        after = self.account_status()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertEqual(
            before["failed_attempts"],
            after["failed_attempts"],
        )

        self.assertEqual(
            before["locked_until"],
            after["locked_until"],
        )

        self.assertEqual(
            self.failure_count(),
            3,
        )

    # 18. Login permitted after lockout expiry

    def test_login_after_lockout_expiry(self):

        self.fail_multiple(3)

        self.expire_lockout()

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

    # ======================================
    # IP BLOCKING TESTS
    # ======================================

    # 19. Below IP blocking threshold

    def test_ip_below_threshold(self):

        self.seed_ip_failures(8)

        result = self.login()

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

        self.assertEqual(
            self.failure_count(),
            9,
        )

        self.assertFalse(
            self.ip_status()["is_blocked"]
        )

    # 20. IP blocking at tenth failure

    def test_ip_block_at_tenth_failure(self):

        self.seed_ip_failures(9)

        result = self.login()

        self.assertEqual(
            result["result"],
            "ip_blocked",
        )

        self.assertEqual(
            self.failure_count(),
            10,
        )

        self.assertTrue(
            self.ip_status()["is_blocked"]
        )

    # 21. Blocked IP rejects correct password

    def test_blocked_ip_rejects_correct_password(self):

        self.seed_ip_failures(9)

        self.login()

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "ip_blocked",
        )

        self.assertIsNone(
            result["user_id"]
        )

        self.assertEqual(
            self.failure_count(),
            10,
        )

    # 22. Other IP remains unaffected

    def test_other_ip_unaffected(self):

        self.seed_ip_failures(9)

        self.login()

        result = self.login(
            password=self.CORRECT_PASSWORD,
            ip_address=self.other_ip,
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

    # 23. IP blocking takes priority

    def test_ip_block_priority(self):

        self.seed_ip_failures(7)

        self.fail_multiple(2)

        result = self.login()

        self.assertEqual(
            result["result"],
            "ip_blocked",
        )

        self.assertTrue(
            self.account_status()["is_locked"]
        )

        self.assertTrue(
            self.ip_status()["is_blocked"]
        )

    # ======================================
    # TRANSACTION INTEGRITY TESTS
    # ======================================

    # 24. Rollback after account update failure

    def test_rollback_account_update_failure(self):

        with patch(
            "database.update_account_lockout",
            side_effect=RuntimeError(
                "Simulated account update failure"
            ),
        ):

            with self.assertRaises(RuntimeError):

                self.login()

        self.assertEqual(
            self.failure_count(),
            0,
        )

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "LOGIN_FAILED"
                )
            ),
            0,
        )

        self.assertEqual(
            self.account_status()["failed_attempts"],
            0,
        )

    # 25. Rollback after IP evaluation failure

    def test_rollback_ip_evaluation_failure(self):

        with patch(
            "database.evaluate_ip_block",
            side_effect=RuntimeError(
                "Simulated IP evaluation failure"
            ),
        ):

            with self.assertRaises(RuntimeError):

                self.login()

        self.assertEqual(
            self.failure_count(),
            0,
        )

        self.assertEqual(
            self.account_status()["failed_attempts"],
            0,
        )

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "LOGIN_FAILED"
                )
            ),
            0,
        )

    # 26. Rollback newly triggered lockout

    def test_rollback_new_account_lockout(self):

        self.fail_multiple(2)

        with patch(
            "database.evaluate_ip_block",
            side_effect=RuntimeError(
                "Simulated IP evaluation failure"
            ),
        ):

            with self.assertRaises(RuntimeError):

                self.login()

        status = self.account_status()

        self.assertEqual(
            status["failed_attempts"],
            2,
        )

        self.assertFalse(
            status["is_locked"]
        )

        self.assertEqual(
            self.failure_count(),
            2,
        )

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "ACCOUNT_LOCKOUT"
                )
            ),
            0,
        )

    # ======================================
    # AUTHENTICATION RESTRICTION TESTS
    # ======================================

    # 27. Correct password cannot bypass lockout

    def test_correct_password_during_lockout(self):

        self.fail_multiple(3)

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertIsNone(
            result["user_id"]
        )

    # 28. Password verification creates no session

    def test_password_verification_creates_no_session(self):

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

        count = self.connection.execute(
            text("""
                SELECT COUNT(*)
                FROM public.user_sessions
                WHERE user_id = :user_id
            """),
            {
                "user_id": self.user_id,
            },
        ).scalar_one()

        self.assertEqual(count, 0)

    # 29. Password verification does not reset counters

    def test_password_verification_preserves_counters(self):

        self.fail_multiple(2)

        result = self.login(
            password=self.CORRECT_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "credentials_verified",
        )

        self.assertEqual(
            self.account_status()["failed_attempts"],
            2,
        )

    # 30. Sensitive credentials are not exposed

    def test_sensitive_credentials_not_exposed(self):

        result = self.login()

        logs = self.get_activity_logs(
            "LOGIN_FAILED"
        )

        attempts = self.get_failed_attempts()

        combined_output = repr(
            (result, logs, attempts)
        )

        self.assertNotIn(
            self.WRONG_PASSWORD,
            combined_output,
        )

        self.assertNotIn(
            self.CORRECT_PASSWORD,
            combined_output,
        )

        self.assertNotIn(
            self.password_hash,
            combined_output,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)