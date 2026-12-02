import secrets
import unittest

from contextlib import contextmanager
from unittest.mock import patch

from sqlalchemy import text

from database import (
    engine,
    authenticate_login,
    record_lockout_notification_result,
)

from schemas import LoginSchema

from security import hash_password


class TestLockoutNotificationDB(unittest.TestCase):

    CORRECT_PASSWORD = "LifeQuestTest123!"
    WRONG_PASSWORD = "IncorrectPassword123!"

    # ======================================
    # CLASS SETUP AND CLEANUP
    # ======================================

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

        self.user_agent = "LifeQuest Test Browser"

        self.username = (
            "Test" + secrets.token_hex(8)
        )

        self.email = (
            f"{self.username.lower()}@example.com"
        )

        self.user_id = self.create_test_user()

        # Redirect database transactions into
        # isolated nested test transactions.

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
    # CREATE TEMPORARY TEST ACCOUNT
    # ======================================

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
                        10000,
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

        raise RuntimeError(
            "Unable to create temporary test account."
        )

    # ======================================
    # TEST HELPERS
    # ======================================

    def record_notification(self, **overrides):

        arguments = {
            "user_id": self.user_id,
            "failed_attempts": 3,
            "lockout_tier": 1,
            "ip_address": self.ip_address,
            "email_sent": True,
            "user_agent": self.user_agent,
        }

        arguments.update(overrides)

        record_lockout_notification_result(
            **arguments
        )

    def get_notification_logs(self):

        return self.connection.execute(
            text("""
                SELECT
                    user_id,
                    event_type,
                    event_description,
                    event_status,
                    host(ip_address) AS ip_address,
                    user_agent,
                    created_at
                FROM public.activity_logs
                WHERE user_id = :user_id
                AND event_type IN (
                    'LOCKOUT_EMAIL_SENT',
                    'LOCKOUT_EMAIL_FAILED'
                )
                ORDER BY log_id
            """),
            {
                "user_id": self.user_id,
            },
        ).mappings().all()

    def get_latest_notification_log(self):

        logs = self.get_notification_logs()

        self.assertTrue(logs)

        return logs[-1]

    def assert_invalid_notification(
        self,
        **overrides,
    ):

        with self.assertRaises(ValueError):

            self.record_notification(
                **overrides
            )

        self.assertEqual(
            len(self.get_notification_logs()),
            0,
        )

    def execute_failed_login(self):

        login = LoginSchema(
            username=self.username,
            password=self.WRONG_PASSWORD,
        )

        return authenticate_login(
            login,
            self.ip_address,
            self.user_agent,
        )

    # ======================================
    # SUCCESSFUL AND FAILED NOTIFICATIONS
    # ======================================

    # TEST 01

    def test_successful_notification_event_type(self):

        self.record_notification()

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["event_type"],
            "LOCKOUT_EMAIL_SENT",
        )

    # TEST 02

    def test_successful_notification_status(self):

        self.record_notification()

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["event_status"],
            "success",
        )

    # TEST 03

    def test_failed_notification_event_type(self):

        self.record_notification(
            email_sent=False
        )

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["event_type"],
            "LOCKOUT_EMAIL_FAILED",
        )

    # TEST 04

    def test_failed_notification_status(self):

        self.record_notification(
            email_sent=False
        )

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["event_status"],
            "failure",
        )

    # ======================================
    # PROGRESSIVE LOCKOUT TIERS
    # ======================================

    # TEST 05

    def test_tier_one_description(self):

        self.record_notification()

        log = self.get_latest_notification_log()

        self.assertIn(
            "Tier 1",
            log["event_description"],
        )

        self.assertIn(
            "failed attempts: 3",
            log["event_description"],
        )

    # TEST 06

    def test_tier_two_description(self):

        self.record_notification(
            failed_attempts=6,
            lockout_tier=2,
        )

        log = self.get_latest_notification_log()

        self.assertIn(
            "Tier 2",
            log["event_description"],
        )

        self.assertIn(
            "failed attempts: 6",
            log["event_description"],
        )

    # TEST 07

    def test_tier_three_description(self):

        self.record_notification(
            failed_attempts=9,
            lockout_tier=3,
        )

        log = self.get_latest_notification_log()

        self.assertIn(
            "Tier 3",
            log["event_description"],
        )

        self.assertIn(
            "failed attempts: 9",
            log["event_description"],
        )

    # ======================================
    # REQUEST METADATA
    # ======================================

    # TEST 08

    def test_correct_account_owner(self):

        self.record_notification()

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["user_id"],
            self.user_id,
        )

    # TEST 09

    def test_ipv4_address_is_preserved(self):

        self.record_notification(
            ip_address="192.0.2.30"
        )

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["ip_address"],
            "192.0.2.30",
        )

    # TEST 10

    def test_mapped_ipv6_is_normalized(self):

        self.record_notification(
            ip_address="::ffff:192.0.2.30"
        )

        log = self.get_latest_notification_log()

        self.assertEqual(
            log["ip_address"],
            "192.0.2.30",
        )

    # TEST 11

    def test_user_agent_is_sanitized(self):

        self.record_notification(
            user_agent="Browser\x00" + "A" * 600
        )

        log = self.get_latest_notification_log()

        self.assertNotIn(
            "\x00",
            log["user_agent"],
        )

        self.assertEqual(
            len(log["user_agent"]),
            512,
        )

    # TEST 12

    def test_missing_user_agent_is_supported(self):

        self.record_notification(
            user_agent=None
        )

        log = self.get_latest_notification_log()

        self.assertIsNone(
            log["user_agent"]
        )

        self.assertIsNotNone(
            log["created_at"]
        )

    # ======================================
    # INPUT VALIDATION
    # ======================================

    # TEST 13

    def test_invalid_email_result_type(self):

        self.assert_invalid_notification(
            email_sent="True"
        )

    # TEST 14

    def test_invalid_attempt_count_type(self):

        self.assert_invalid_notification(
            failed_attempts="3"
        )

    # TEST 15

    def test_attempts_below_threshold(self):

        self.assert_invalid_notification(
            failed_attempts=2
        )

    # TEST 16

    def test_attempts_not_at_lockout_boundary(self):

        self.assert_invalid_notification(
            failed_attempts=4
        )

    # TEST 17

    def test_invalid_lockout_tier_type(self):

        self.assert_invalid_notification(
            lockout_tier="1"
        )

    # TEST 18

    def test_invalid_lockout_tier(self):

        self.assert_invalid_notification(
            lockout_tier=4
        )

    # TEST 19

    def test_mismatched_lockout_tier(self):

        self.assert_invalid_notification(
            failed_attempts=6,
            lockout_tier=1,
        )

    # TEST 20

    def test_invalid_ip_address(self):

        self.assert_invalid_notification(
            ip_address="invalid-ip"
        )

    # ======================================
    # DATA PROTECTION
    # ======================================

    # TEST 21

    def test_sensitive_information_not_logged(self):

        self.record_notification()

        logs = self.get_notification_logs()

        combined_output = repr(logs)

        self.assertNotIn(
            self.email,
            combined_output,
        )

        self.assertNotIn(
            self.CORRECT_PASSWORD,
            combined_output,
        )

        self.assertNotIn(
            self.WRONG_PASSWORD,
            combined_output,
        )

        self.assertNotIn(
            self.password_hash,
            combined_output,
        )

    # TEST 22

    def test_notification_creates_one_audit_record(self):

        self.record_notification()

        logs = self.get_notification_logs()

        self.assertEqual(
            len(logs),
            1,
        )

    # ======================================
    # AUTHENTICATION NOTIFICATION TRIGGERS
    # ======================================

    # TEST 23

    def test_verified_account_generates_notification(
        self,
    ):

        self.execute_failed_login()

        self.execute_failed_login()

        result = self.execute_failed_login()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        notification = result.get(
            "lockout_notification"
        )

        self.assertIsNotNone(notification)

        self.assertEqual(
            notification["recipient_email"],
            self.email,
        )

        self.assertEqual(
            notification["failed_attempts"],
            3,
        )

        self.assertEqual(
            notification["lockout_tier"],
            1,
        )

    # TEST 24

    def test_unverified_account_suppresses_notification(
        self,
    ):

        self.connection.execute(
            text("""
                UPDATE public.users
                SET is_verified = FALSE
                WHERE id_number = :user_id
            """),
            {
                "user_id": self.user_id,
            },
        )

        self.execute_failed_login()

        self.execute_failed_login()

        result = self.execute_failed_login()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertIsNone(
            result.get("lockout_notification")
        )

    # TEST 25

    def test_active_lockout_prevents_duplicate_trigger(
        self,
    ):

        self.execute_failed_login()

        self.execute_failed_login()

        first_result = self.execute_failed_login()

        self.assertIsNotNone(
            first_result.get(
                "lockout_notification"
            )
        )

        second_result = self.execute_failed_login()

        self.assertEqual(
            second_result["result"],
            "account_locked",
        )

        self.assertIsNone(
            second_result.get(
                "lockout_notification"
            )
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)