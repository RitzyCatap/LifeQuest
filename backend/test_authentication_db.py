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
    complete_login,
    validate_session,
    logout_session,
    resend_login_otp,
)

from schemas import (
    LoginSchema,
    LoginOTPVerificationSchema,
    LoginOTPResendSchema,
)

from datetime import timedelta

from config import (
    OTP_SECRET_KEY,
    OTP_EXPIRY_MINUTES,
    OTP_RESEND_COOLDOWN_SECONDS,
    LOGIN_CHALLENGE_EXPIRY_MINUTES,
    SESSION_IDLE_TIMEOUT_MINUTES,
    OTP_MAX_ATTEMPTS,
    OTP_MAX_RESENDS,
)

from security import (
    hash_password,
    hash_login_challenge_token,
    verify_otp,
    hash_session_token,
    hash_csrf_token,
)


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
            side_effect=self._test_transaction,
        )

        patcher.start()

        self.addCleanup(patcher.stop)

    def rollback_transaction(self):

        if self.transaction.is_active:

            self.transaction.rollback()

    @contextmanager
    def _test_transaction(self):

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
            "login_otp_required",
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
            "login_otp_required",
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
            "login_otp_required",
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
            "login_otp_required",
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
            "login_otp_required",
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
            "login_otp_required",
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



    # ======================================
    # LOGIN CHALLENGE DATABASE TESTS
    # ======================================

    def get_login_otp_records(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.email_otps
                WHERE user_id = :user_id
                    AND purpose = 'login'
                ORDER BY otp_id DESC
            """),
            {
                "user_id": self.user_id,
            },
        ).mappings().all()

    def create_test_login_challenge(self):

        return self.login(
            password=self.CORRECT_PASSWORD
        )

    # TEST 31

    def test_login_challenge_record_created(self):

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        records = self.get_login_otp_records()

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["purpose"],
            "login",
        )

        self.assertIsNone(records[0]["used_at"])

    # TEST 32

    def test_login_challenge_token_is_hashed(self):

        result = self.create_test_login_challenge()

        record = self.get_login_otp_records()[0]

        token = result["challenge_token"]

        self.assertEqual(
            record["challenge_token_hash"],
            hash_login_challenge_token(token),
        )

        self.assertNotEqual(
            record["challenge_token_hash"],
            token,
        )

    # TEST 33

    def test_login_otp_is_hashed(self):

        result = self.create_test_login_challenge()

        otp = result["login_otp_notification"]["otp"]

        record = self.get_login_otp_records()[0]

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

    # TEST 34

    def test_login_otp_expiration(self):

        self.create_test_login_challenge()

        record = self.get_login_otp_records()[0]

        self.assertEqual(
            record["expires_at"] - record["created_at"],
            timedelta(minutes=OTP_EXPIRY_MINUTES),
        )

    # TEST 35

    def test_login_challenge_expiration(self):

        self.create_test_login_challenge()

        record = self.get_login_otp_records()[0]

        self.assertEqual(
            record["challenge_expires_at"]
            - record["created_at"],
            timedelta(
                minutes=LOGIN_CHALLENGE_EXPIRY_MINUTES
            ),
        )

    # TEST 36

    def test_login_otp_initial_counters(self):

        self.create_test_login_challenge()

        record = self.get_login_otp_records()[0]

        self.assertEqual(record["attempt_count"], 0)

        self.assertEqual(record["resend_count"], 0)

        self.assertIsNone(record["used_at"])

    # TEST 37

    def test_login_challenge_activity_logged(self):

        self.create_test_login_challenge()

        logs = self.get_activity_logs(
            "LOGIN_CHALLENGE_CREATED"
        )

        self.assertEqual(len(logs), 1)

    # TEST 38

    def test_login_otp_cooldown(self):

        self.create_test_login_challenge()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_cooldown",
        )

        self.assertGreater(
            result["remaining_seconds"],
            0,
        )

        self.assertLessEqual(
            result["remaining_seconds"],
            OTP_RESEND_COOLDOWN_SECONDS,
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            1,
        )

        self.assertNotIn(
            "login_otp_notification",
            result,
        )

    # TEST 39

    def test_previous_login_challenge_invalidated(self):

        first_result = self.create_test_login_challenge()

        # Simulate elapsed cooldown without sleeping.

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET last_sent_at =
                    clock_timestamp()
                    - make_interval(secs => :seconds)
                WHERE user_id = :user_id
                    AND purpose = 'login'
            """),
            {
                "user_id": self.user_id,
                "seconds": (
                    OTP_RESEND_COOLDOWN_SECONDS + 1
                ),
            },
        )

        second_result = self.create_test_login_challenge()

        self.assertEqual(
            second_result["result"],
            "login_otp_required",
        )

        self.assertNotEqual(
            first_result["challenge_token"],
            second_result["challenge_token"],
        )

        records = self.get_login_otp_records()

        self.assertEqual(len(records), 2)

        self.assertIsNone(records[0]["used_at"])

        self.assertIsNotNone(records[1]["used_at"])

    # TEST 40

    def test_wrong_password_creates_no_challenge(self):

        result = self.login(
            password=self.WRONG_PASSWORD
        )

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            0,
        )

    # TEST 41

    def test_login_challenge_transaction_rollback(self):

        from database import _create_login_challenge

        def create_then_fail(*args, **kwargs):

            _create_login_challenge(*args, **kwargs)

            raise RuntimeError(
                "Simulated challenge transaction failure."
            )

        with patch(
            "database._create_login_challenge",
            side_effect=create_then_fail,
        ):

            with self.assertRaises(RuntimeError):

                self.create_test_login_challenge()

        self.assertEqual(
            len(self.get_login_otp_records()),
            0,
        )

        self.assertEqual(
            len(
                self.get_activity_logs(
                    "LOGIN_CHALLENGE_CREATED"
                )
            ),
            0,
        )

    # TEST 42

    def test_login_secrets_not_stored_in_activity_logs(self):

        result = self.create_test_login_challenge()

        otp = result["login_otp_notification"]["otp"]

        token = result["challenge_token"]

        logs = self.get_activity_logs(
            "LOGIN_CHALLENGE_CREATED"
        )

        for log in logs:

            description = log["event_description"]

            self.assertNotIn(otp, description)

            self.assertNotIn(token, description)

            self.assertNotIn(
                self.CORRECT_PASSWORD,
                description,
            )

    
    # ======================================
    # OTP AND SESSION INTEGRATION TESTS
    # ======================================

    def prepare_otp_verification(self):

        challenge = self.create_test_login_challenge()

        return LoginOTPVerificationSchema(
            challenge_token=challenge["challenge_token"],
            otp=challenge["login_otp_notification"]["otp"],
        )

    def finish_test_login(self):

        verification = self.prepare_otp_verification()

        return complete_login(
            verification,
            self.ip_address,
        )

    def get_session_records(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.user_sessions
                WHERE user_id = :user_id
                ORDER BY session_id DESC
            """),
            {"user_id": self.user_id},
        ).mappings().all()

    # TEST 43

    def test_complete_login_success(self):

        result = self.finish_test_login()

        self.assertEqual(
            result["result"],
            "login_success",
        )

        self.assertEqual(
            result["user_id"],
            self.user_id,
        )

        self.assertEqual(
            len(self.get_session_records()),
            1,
        )

    # TEST 44

    def test_session_tokens_stored_as_hashes(self):

        result = self.finish_test_login()

        session = self.get_session_records()[0]

        self.assertEqual(
            session["session_token_hash"],
            hash_session_token(result["session_token"]),
        )

        self.assertEqual(
            session["csrf_token_hash"],
            hash_csrf_token(result["csrf_token"]),
        )

        self.assertNotEqual(
            result["session_token"],
            result["csrf_token"],
        )

    # TEST 45

    def test_successful_login_consumes_otp(self):

        self.finish_test_login()

        record = self.get_login_otp_records()[0]

        self.assertIsNotNone(record["used_at"])

    # TEST 46

    def test_login_otp_replay_rejected(self):

        verification = self.prepare_otp_verification()

        first = complete_login(
            verification,
            self.ip_address,
        )

        second = complete_login(
            verification,
            self.ip_address,
        )

        self.assertEqual(
            first["result"],
            "login_success",
        )

        self.assertEqual(
            second["result"],
            "invalid_challenge",
        )

        self.assertEqual(
            len(self.get_session_records()),
            1,
        )

    # TEST 47

    def test_incorrect_login_otp(self):

        verification = self.prepare_otp_verification()

        correct = verification.otp.get_secret_value()

        wrong = (
            "000000"
            if correct != "000000"
            else "111111"
        )

        invalid = LoginOTPVerificationSchema(
            challenge_token=(
                verification.challenge_token.get_secret_value()
            ),
            otp=wrong,
        )

        result = complete_login(
            invalid,
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "invalid_otp",
        )

        self.assertEqual(
            self.get_login_otp_records()[0]["attempt_count"],
            1,
        )

        self.assertEqual(
            len(self.get_session_records()),
            0,
        )

    # TEST 48

    def test_login_otp_attempt_limit(self):

        verification = self.prepare_otp_verification()

        correct = verification.otp.get_secret_value()

        wrong = (
            "000000"
            if correct != "000000"
            else "111111"
        )

        invalid = LoginOTPVerificationSchema(
            challenge_token=(
                verification.challenge_token.get_secret_value()
            ),
            otp=wrong,
        )

        for _ in range(OTP_MAX_ATTEMPTS):

            result = complete_login(
                invalid,
                self.ip_address,
            )

        self.assertEqual(
            result["result"],
            "attempts_exceeded",
        )

        result = complete_login(
            verification,
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "attempts_exceeded",
        )

        self.assertEqual(
            len(self.get_session_records()),
            0,
        )

    # TEST 49

    def test_login_otp_ip_binding(self):

        verification = self.prepare_otp_verification()

        result = complete_login(
            verification,
            "192.0.2.250",
        )

        self.assertEqual(
            result["result"],
            "invalid_challenge",
        )

        self.assertEqual(
            len(self.get_session_records()),
            0,
        )

    # TEST 50

    def test_expired_login_otp_rejected(self):

        verification = self.prepare_otp_verification()

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET created_at =
                        clock_timestamp() - INTERVAL '6 minutes',
                    expires_at =
                        clock_timestamp() - INTERVAL '1 minute',
                    challenge_expires_at =
                        clock_timestamp() + INTERVAL '4 minutes'
                WHERE user_id = :user_id
                    AND purpose = 'login'
            """),
            {"user_id": self.user_id},
        )

        result = complete_login(
            verification,
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "otp_expired",
        )

    # TEST 51

    def test_expired_login_challenge_rejected(self):

        verification = self.prepare_otp_verification()

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET created_at =
                        clock_timestamp() - INTERVAL '11 minutes',
                    expires_at =
                        clock_timestamp() - INTERVAL '6 minutes',
                    challenge_expires_at =
                        clock_timestamp() - INTERVAL '1 minute'
                WHERE user_id = :user_id
                    AND purpose = 'login'
            """),
            {"user_id": self.user_id},
        )

        result = complete_login(
            verification,
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "challenge_expired",
        )

    # TEST 52

    def test_authenticated_session_validation(self):

        login = self.finish_test_login()

        result = validate_session(
            login["session_token"],
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "session_valid",
        )

    # TEST 53

    def test_invalid_session_token_rejected(self):

        result = validate_session(
            "invalid-token",
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "invalid_session",
        )

    # TEST 54

    def test_session_ip_binding(self):

        login = self.finish_test_login()

        result = validate_session(
            login["session_token"],
            "192.0.2.250",
        )

        self.assertEqual(
            result["result"],
            "invalid_session",
        )

    # TEST 55

    def test_session_idle_timeout(self):

        login = self.finish_test_login()

        self.connection.execute(
            text("""
                UPDATE public.user_sessions
                SET created_at =
                        clock_timestamp()
                        - make_interval(mins => :minutes),
                    last_activity_at =
                        clock_timestamp()
                        - make_interval(mins => :minutes)
                WHERE user_id = :user_id
            """),
            {
                "user_id": self.user_id,
                "minutes": SESSION_IDLE_TIMEOUT_MINUTES + 1,
            },
        )

        result = validate_session(
            login["session_token"],
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "session_expired",
        )

        session = self.get_session_records()[0]

        self.assertFalse(session["is_active"])

        self.assertIsNotNone(session["revoked_at"])

    # TEST 56

    def test_valid_csrf_accepted(self):

        login = self.finish_test_login()

        result = validate_session(
            login["session_token"],
            self.ip_address,
            csrf_token=login["csrf_token"],
            require_csrf=True,
        )

        self.assertEqual(
            result["result"],
            "session_valid",
        )

    # TEST 57

    def test_invalid_csrf_rejected(self):

        login = self.finish_test_login()

        result = validate_session(
            login["session_token"],
            self.ip_address,
            csrf_token="invalid-csrf",
            require_csrf=True,
        )

        self.assertEqual(
            result["result"],
            "invalid_csrf",
        )

    # TEST 58

    def test_missing_csrf_rejected(self):

        login = self.finish_test_login()

        result = validate_session(
            login["session_token"],
            self.ip_address,
            require_csrf=True,
        )

        self.assertEqual(
            result["result"],
            "invalid_csrf",
        )

    # TEST 59

    def test_secure_logout(self):

        login = self.finish_test_login()

        result = logout_session(
            login["session_token"],
            login["csrf_token"],
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "logout_success",
        )

        session = self.get_session_records()[0]

        self.assertFalse(session["is_active"])

        self.assertIsNotNone(session["revoked_at"])

    # TEST 60

    def test_logged_out_session_rejected(self):

        login = self.finish_test_login()

        logout_session(
            login["session_token"],
            login["csrf_token"],
            self.ip_address,
        )

        result = validate_session(
            login["session_token"],
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "invalid_session",
        )

    # TEST 61

    def test_logout_requires_valid_csrf(self):

        login = self.finish_test_login()

        result = logout_session(
            login["session_token"],
            "invalid-csrf",
            self.ip_address,
        )

        self.assertEqual(
            result["result"],
            "invalid_csrf",
        )

        self.assertTrue(
            self.get_session_records()[0]["is_active"]
        )

    # TEST 62

    def test_session_creation_failure_rolls_back_otp(self):

        verification = self.prepare_otp_verification()

        with patch(
            "database._create_authenticated_session",
            side_effect=RuntimeError(
                "Simulated session creation failure."
            ),
        ):

            with self.assertRaises(RuntimeError):

                complete_login(
                    verification,
                    self.ip_address,
                )

        self.assertIsNone(
            self.get_login_otp_records()[0]["used_at"]
        )

        self.assertEqual(
            len(self.get_session_records()),
            0,
        )



    # ======================================
    # LOGIN OTP BYPASS AND RESEND PROTECTION
    # ======================================

    def _elapse_login_otp_cooldown(self):

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET last_sent_at =
                    clock_timestamp()
                    - make_interval(secs => :seconds)
                WHERE user_id = :user_id
                    AND purpose = 'login'
                    AND used_at IS NULL
            """),
            {
                "user_id": self.user_id,
                "seconds": OTP_RESEND_COOLDOWN_SECONDS + 1,
            },
        )

    def _set_login_otp_counters(
        self,
        attempts=0,
        resends=0,
    ):

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET attempt_count = :attempts,
                    resend_count = :resends
                WHERE user_id = :user_id
                    AND purpose = 'login'
                    AND used_at IS NULL
            """),
            {
                "user_id": self.user_id,
                "attempts": attempts,
                "resends": resends,
            },
        )

    def _request_login_otp_resend(
        self,
        challenge_token,
        ip_address=None,
    ):

        verification = LoginOTPResendSchema(
            challenge_token=challenge_token
        )

        return resend_login_otp(
            verification,
            ip_address or self.ip_address,
            self.user_agent,
        )

    # TEST 63

    def test_replacement_preserves_attempt_count(self):

        self.create_test_login_challenge()

        self._set_login_otp_counters(
            attempts=OTP_MAX_ATTEMPTS - 1
        )

        self._elapse_login_otp_cooldown()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        records = self.get_login_otp_records()

        self.assertEqual(
            records[0]["attempt_count"],
            OTP_MAX_ATTEMPTS - 1,
        )

        self.assertEqual(
            records[0]["resend_count"],
            1,
        )

    # TEST 64

    def test_replacement_blocked_after_max_attempts(self):

        self.create_test_login_challenge()

        self._set_login_otp_counters(
            attempts=OTP_MAX_ATTEMPTS
        )

        self._elapse_login_otp_cooldown()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_cooldown",
        )

        self.assertGreater(
            result["remaining_seconds"],
            0,
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            1,
        )

        self.assertNotIn(
            "login_otp_notification",
            result,
        )

    # TEST 65

    def test_replacement_preserves_resend_count(self):

        self.create_test_login_challenge()

        self._set_login_otp_counters(
            resends=OTP_MAX_RESENDS - 1
        )

        self._elapse_login_otp_cooldown()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        record = self.get_login_otp_records()[0]

        self.assertEqual(
            record["resend_count"],
            OTP_MAX_RESENDS,
        )

    # TEST 66

    def test_replacement_blocked_after_max_resends(self):

        self.create_test_login_challenge()

        self._set_login_otp_counters(
            resends=OTP_MAX_RESENDS
        )

        self._elapse_login_otp_cooldown()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_cooldown",
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            1,
        )

    # TEST 67

    def test_replacement_preserves_absolute_expiration(self):

        self.create_test_login_challenge()

        original = self.get_login_otp_records()[0]

        self._elapse_login_otp_cooldown()

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        replacement = self.get_login_otp_records()[0]

        self.assertEqual(
            replacement["challenge_expires_at"],
            original["challenge_expires_at"],
        )

        self.assertLessEqual(
            replacement["expires_at"],
            original["challenge_expires_at"],
        )

    # TEST 68

    def test_expired_challenge_allows_fresh_login(self):

        self.create_test_login_challenge()

        self._set_login_otp_counters(
            attempts=OTP_MAX_ATTEMPTS,
            resends=OTP_MAX_RESENDS,
        )

        self.connection.execute(
            text("""
                UPDATE public.email_otps
                SET created_at =
                        clock_timestamp()
                        - INTERVAL '20 minutes',
                    expires_at =
                        clock_timestamp()
                        - INTERVAL '15 minutes',
                    challenge_expires_at =
                        clock_timestamp()
                        - INTERVAL '10 minutes',
                    last_sent_at =
                        clock_timestamp()
                        - INTERVAL '20 minutes'
                WHERE user_id = :user_id
                    AND purpose = 'login'
                    AND used_at IS NULL
            """),
            {"user_id": self.user_id},
        )

        result = self.create_test_login_challenge()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        record = self.get_login_otp_records()[0]

        self.assertEqual(record["attempt_count"], 0)

        self.assertEqual(record["resend_count"], 0)

    # TEST 69

    def test_login_resend_preserves_security_limits(self):

        challenge = self.create_test_login_challenge()

        original = self.get_login_otp_records()[0]

        self._set_login_otp_counters(attempts=1)

        self._elapse_login_otp_cooldown()

        self._request_login_otp_resend(
            challenge["challenge_token"]
        )

        records = self.get_login_otp_records()

        active = [
            record for record in records
            if record["used_at"] is None
        ]

        self.assertEqual(len(active), 1)

        replacement = active[0]

        self.assertEqual(
            replacement["attempt_count"],
            1,
        )

        self.assertEqual(
            replacement["resend_count"],
            1,
        )

        self.assertEqual(
            replacement["challenge_expires_at"],
            original["challenge_expires_at"],
        )

        self.assertEqual(
            replacement["challenge_token_hash"],
            original["challenge_token_hash"],
        )

    # TEST 70

    def test_login_resend_cooldown_enforced(self):

        challenge = self.create_test_login_challenge()

        self._request_login_otp_resend(
            challenge["challenge_token"]
        )

        records = self.get_login_otp_records()

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["resend_count"],
            0,
        )

    # TEST 71

    def test_login_resend_maximum_enforced(self):

        challenge = self.create_test_login_challenge()

        self._set_login_otp_counters(
            resends=OTP_MAX_RESENDS
        )

        self._elapse_login_otp_cooldown()

        result = self._request_login_otp_resend(
            challenge["challenge_token"]
        )

        self.assertEqual(
            result["result"],
            "resend_limit_reached",
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            1,
        )

    # TEST 72

    def test_login_resend_blocked_after_max_attempts(self):

        challenge = self.create_test_login_challenge()

        self._set_login_otp_counters(
            attempts=OTP_MAX_ATTEMPTS
        )

        self._elapse_login_otp_cooldown()

        result = self._request_login_otp_resend(
            challenge["challenge_token"]
        )

        self.assertEqual(
            result["result"],
            "attempts_exceeded",
        )

        self.assertEqual(
            len(self.get_login_otp_records()),
            1,
        )

    # TEST 73

    def test_login_resend_rejects_different_ip(self):

        challenge = self.create_test_login_challenge()

        self._elapse_login_otp_cooldown()

        self._request_login_otp_resend(
            challenge["challenge_token"],
            ip_address=self.other_ip,
        )

        records = self.get_login_otp_records()

        self.assertEqual(len(records), 1)

        self.assertEqual(
            records[0]["resend_count"],
            0,
        )

    # TEST 74

    def test_replaced_challenge_cannot_complete_login(self):

        first = self.create_test_login_challenge()

        self._elapse_login_otp_cooldown()

        second = self.create_test_login_challenge()

        self.assertEqual(
            second["result"],
            "login_otp_required",
        )

        verification = LoginOTPVerificationSchema(
            challenge_token=first["challenge_token"],
            otp=first["login_otp_notification"]["otp"],
        )

        result = complete_login(
            verification,
            self.ip_address,
            self.user_agent,
        )

        self.assertNotEqual(
            result["result"],
            "login_success",
        )

        self.assertNotIn(
            "session_token",
            result,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)