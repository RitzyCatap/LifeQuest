import unittest
import secrets

from unittest.mock import patch

from sqlalchemy import text

from config import (
    IP_BLOCK_THRESHOLD,
    IP_BLOCK_WINDOW_MINUTES,
    IP_BLOCK_DURATION_MINUTES,
)

from database import (
    engine,
    normalize_ip_address,
    acquire_ip_transaction_lock,
    get_ip_block_status,
    count_recent_ip_failures,
    record_failed_login_attempt,
    evaluate_ip_block,
    unblock_ip_address,
)

from security import hash_password


# ==========================================
# IP BLOCKING DATABASE INTEGRATION TESTS
# ==========================================

class TestIPBlockingDB(unittest.TestCase):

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

        self.ip_address = (
            f"2001:db8::{secrets.token_hex(2)}:"
            f"{secrets.token_hex(2)}:"
            f"{secrets.token_hex(2)}"
        )

        self.other_ip = "192.0.2.254"

        self.admin_ip = "192.0.2.253"

        self.user_agent = "LifeQuest IP Blocking Test"

        self.ip_address = acquire_ip_transaction_lock(
            self.connection,
            self.ip_address,
        )

    def rollback_transaction(self):

        if self.transaction.is_active:

            self.transaction.rollback()

    # ==========================================
    # TEST ACCOUNT FIXTURE
    # ==========================================

    def create_test_user(
        self,
        is_admin=False,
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
                        :is_admin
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
                    "is_admin": is_admin,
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

        return get_ip_block_status(
            self.connection,
            self.ip_address,
        )

    def count_failures(self):

        return count_recent_ip_failures(
            self.connection,
            self.ip_address,
        )

    def evaluate(self):

        return evaluate_ip_block(
            self.connection,
            self.ip_address,
            self.user_agent,
        )

    def record_failure(self, user_id=None):

        record_failed_login_attempt(
            connection=self.connection,
            username="Test" + secrets.token_hex(8),
            ip_address=self.ip_address,
            user_id=user_id,
            user_agent=self.user_agent,
        )

    def record_multiple_failures(self, count):

        for _ in range(count):

            self.record_failure()

    def activate_block(self):

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD
        )

        return self.evaluate()

    def insert_attempt(
        self,
        age_seconds=0,
        successful=False,
        ip_address=None,
        user_id=None,
    ):

        target_ip = normalize_ip_address(
            ip_address or self.ip_address
        )

        acquire_ip_transaction_lock(
            self.connection,
            target_ip,
        )

        self.connection.execute(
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
                    :username,
                    CAST(:ip_address AS inet),
                    :successful,
                    :failure_reason,
                    clock_timestamp() -
                    (
                        :age_seconds *
                        INTERVAL '1 second'
                    )
                )
            """),
            {
                "user_id": user_id,
                "username": (
                    "Test" + secrets.token_hex(8)
                ),
                "ip_address": target_ip,
                "successful": successful,
                "failure_reason": (
                    None if successful
                    else "invalid_credentials"
                ),
                "age_seconds": age_seconds,
            },
        )

    def get_block_row(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.ip_blocks
                WHERE ip_address =
                    CAST(:ip_address AS inet)
            """),
            {
                "ip_address": self.ip_address,
            },
        ).mappings().one_or_none()

    def get_block_logs(self):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.activity_logs
                WHERE ip_address =
                    CAST(:ip_address AS inet)
                AND event_type = 'IP_BLOCKED'
                ORDER BY log_id
            """),
            {
                "ip_address": self.ip_address,
            },
        ).mappings().all()

    def get_unblock_logs(self, admin_user_id):

        return self.connection.execute(
            text("""
                SELECT *
                FROM public.activity_logs
                WHERE user_id = :admin_user_id
                AND event_type = 'IP_UNBLOCKED'
                ORDER BY log_id
            """),
            {
                "admin_user_id": admin_user_id,
            },
        ).mappings().all()

    def unblock(
        self,
        admin_user_id,
        reason="Authorized test unblocking",
    ):

        return unblock_ip_address(
            connection=self.connection,
            ip_address=self.ip_address,
            admin_user_id=admin_user_id,
            reason=reason,
            admin_ip_address=self.admin_ip,
            user_agent=self.user_agent,
        )

    def expire_block(self):

        self.connection.execute(
            text("""
                UPDATE public.ip_blocks
                SET
                    blocked_at =
                        clock_timestamp() -
                        INTERVAL '20 minutes',
                    blocked_until =
                        clock_timestamp() -
                        INTERVAL '1 second'
                WHERE ip_address =
                    CAST(:ip_address AS inet)
            """),
            {
                "ip_address": self.ip_address,
            },
        )

    def count_historical_attempts(self):

        return self.connection.execute(
            text("""
                SELECT COUNT(*)
                FROM public.login_attempts
                WHERE ip_address =
                    CAST(:ip_address AS inet)
                AND is_successful = FALSE
            """),
            {
                "ip_address": self.ip_address,
            },
        ).scalar_one()

    # ==========================================
    # IP NORMALIZATION TESTS
    # ==========================================

    def test_01_ipv4_normalization(self):

        self.assertEqual(
            normalize_ip_address("192.0.2.30"),
            "192.0.2.30",
        )

    def test_02_ipv6_normalization(self):

        self.assertEqual(
            normalize_ip_address("2001:0db8:0000::1"),
            "2001:db8::1",
        )

    def test_03_mapped_ipv6_normalization(self):

        self.assertEqual(
            normalize_ip_address("::ffff:192.0.2.30"),
            "192.0.2.30",
        )

    def test_04_invalid_ip_rejected(self):

        with self.assertRaises(ValueError):

            normalize_ip_address("invalid-ip")

    def test_05_scoped_ipv6_rejected(self):

        with self.assertRaises(ValueError):

            normalize_ip_address("fe80::1%eth0")

    # ==========================================
    # IP BLOCK STATUS TESTS
    # ==========================================

    def test_06_new_ip_status(self):

        result = self.get_status()

        self.assertFalse(result["is_blocked"])

        self.assertFalse(result["is_indefinite"])

        self.assertEqual(result["failed_attempts"], 0)

        self.assertEqual(result["remaining_seconds"], 0)

        self.assertIsNone(result["blocked_until"])

    def test_07_status_does_not_create_record(self):

        self.get_status()

        self.assertIsNone(self.get_block_row())

    def test_08_active_temporary_block(self):

        self.activate_block()

        result = self.get_status()

        self.assertTrue(result["is_blocked"])

        self.assertFalse(result["is_indefinite"])

        self.assertGreater(
            result["remaining_seconds"], 0
        )

    def test_09_expired_temporary_block(self):

        self.activate_block()

        self.expire_block()

        result = self.get_status()

        self.assertFalse(result["is_blocked"])

        self.assertEqual(result["remaining_seconds"], 0)

    def test_10_indefinite_block(self):

        self.activate_block()

        self.connection.execute(
            text("""
                UPDATE public.ip_blocks
                SET blocked_until = NULL
                WHERE ip_address =
                    CAST(:ip_address AS inet)
            """),
            {
                "ip_address": self.ip_address,
            },
        )

        result = self.get_status()

        self.assertTrue(result["is_blocked"])

        self.assertTrue(result["is_indefinite"])

        self.assertIsNone(result["remaining_seconds"])

    # ==========================================
    # ROLLING FAILURE COUNTING TESTS
    # ==========================================

    def test_11_zero_failures(self):

        self.assertEqual(self.count_failures(), 0)

    def test_12_recent_failures_counted(self):

        self.record_multiple_failures(5)

        self.assertEqual(self.count_failures(), 5)

    def test_13_old_failures_excluded(self):

        self.insert_attempt(
            age_seconds=(
                IP_BLOCK_WINDOW_MINUTES * 60 + 5
            )
        )

        self.assertEqual(self.count_failures(), 0)

    def test_14_recent_boundary_failure_counted(self):

        self.insert_attempt(
            age_seconds=(
                IP_BLOCK_WINDOW_MINUTES * 60 - 5
            )
        )

        self.assertEqual(self.count_failures(), 1)

    def test_15_successful_attempt_excluded(self):

        self.insert_attempt(successful=True)

        self.assertEqual(self.count_failures(), 0)

    def test_16_future_attempt_excluded(self):

        self.insert_attempt(age_seconds=-60)

        self.assertEqual(self.count_failures(), 0)

    def test_17_other_ip_excluded(self):

        self.insert_attempt(
            ip_address=self.other_ip
        )

        self.assertEqual(self.count_failures(), 0)

    def test_18_nonexistent_username_counted(self):

        self.record_failure(user_id=None)

        self.assertEqual(self.count_failures(), 1)

    def test_19_multiple_accounts_counted(self):

        first_user = self.create_test_user()

        second_user = self.create_test_user()

        self.record_failure(user_id=first_user)

        self.record_failure(user_id=second_user)

        self.record_failure(user_id=None)

        self.assertEqual(self.count_failures(), 3)

    def test_20_mixed_attempts(self):

        self.record_multiple_failures(3)

        self.insert_attempt(successful=True)

        self.insert_attempt(
            age_seconds=(
                IP_BLOCK_WINDOW_MINUTES * 60 + 60
            )
        )

        self.insert_attempt(age_seconds=-60)

        self.insert_attempt(
            ip_address=self.other_ip
        )

        self.assertEqual(self.count_failures(), 3)

    # ==========================================
    # AUTOMATIC BLOCK ACTIVATION TESTS
    # ==========================================

    def test_21_below_threshold(self):

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD - 1
        )

        result = self.evaluate()

        self.assertFalse(result["is_blocked"])

        self.assertFalse(result["block_triggered"])

        self.assertIsNone(self.get_block_row())

    def test_22_threshold_activation(self):

        result = self.activate_block()

        self.assertTrue(result["is_blocked"])

        self.assertTrue(result["block_triggered"])

        self.assertEqual(
            result["recent_failed_attempts"],
            IP_BLOCK_THRESHOLD,
        )

    def test_23_correct_block_duration(self):

        result = self.activate_block()

        duration = (
            result["blocked_until"]
            - result["blocked_at"]
        ).total_seconds()

        self.assertEqual(
            duration,
            IP_BLOCK_DURATION_MINUTES * 60,
        )

    def test_24_active_block_not_extended(self):

        original = self.activate_block()

        updated = self.evaluate()

        self.assertEqual(
            original["blocked_until"],
            updated["blocked_until"],
        )

        self.assertFalse(updated["block_triggered"])

    def test_25_block_activity_log(self):

        self.activate_block()

        logs = self.get_block_logs()

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "blocked",
        )

        self.assertIsNone(logs[0]["user_id"])

    def test_26_no_duplicate_block_log(self):

        self.activate_block()

        self.evaluate()

        self.evaluate()

        self.assertEqual(
            len(self.get_block_logs()), 1
        )

    def test_27_no_premature_block_log(self):

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD - 1
        )

        self.evaluate()

        self.assertEqual(
            len(self.get_block_logs()), 0
        )

    # ==========================================
    # AUTHORIZED UNBLOCKING TESTS
    # ==========================================

    def test_28_verified_admin_can_unblock(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.assertTrue(self.unblock(admin))

        self.assertFalse(
            self.get_status()["is_blocked"]
        )

    def test_29_regular_user_cannot_unblock(self):

        user = self.create_test_user()

        self.activate_block()

        with self.assertRaises(PermissionError):

            self.unblock(user)

        self.assertTrue(
            self.get_status()["is_blocked"]
        )

    def test_30_unverified_admin_cannot_unblock(self):

        admin = self.create_test_user(
            is_admin=True,
            is_verified=False,
        )

        self.activate_block()

        with self.assertRaises(PermissionError):

            self.unblock(admin)

        self.assertTrue(
            self.get_status()["is_blocked"]
        )

    def test_31_missing_admin_cannot_unblock(self):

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

        self.activate_block()

        with self.assertRaises(PermissionError):

            self.unblock(missing_id)

    def test_32_empty_unblock_reason_rejected(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        with self.assertRaises(ValueError):

            self.unblock(admin, reason="   ")

        self.assertTrue(
            self.get_status()["is_blocked"]
        )

    def test_33_long_unblock_reason_rejected(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        with self.assertRaises(ValueError):

            self.unblock(admin, reason="A" * 256)

    def test_34_unblock_timestamp_recorded(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        row = self.get_block_row()

        self.assertFalse(row["is_active"])

        self.assertIsNotNone(row["unblocked_at"])

        self.assertGreaterEqual(
            row["unblocked_at"],
            row["blocked_at"],
        )

    def test_35_unblock_activity_log(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(
            admin,
            reason="Verified legitimate user",
        )

        logs = self.get_unblock_logs(admin)

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_status"],
            "success",
        )

        self.assertIn(
            self.ip_address,
            logs[0]["event_description"],
        )

        self.assertIn(
            "Verified legitimate user",
            logs[0]["event_description"],
        )

    def test_36_repeated_unblock(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.assertTrue(self.unblock(admin))

        self.assertFalse(self.unblock(admin))

        self.assertEqual(
            len(self.get_unblock_logs(admin)), 1
        )

    def test_37_unblock_nonblocked_ip(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.assertFalse(self.unblock(admin))

        self.assertIsNone(self.get_block_row())

    # ==========================================
    # HISTORY AND REBLOCKING TESTS
    # ==========================================

    def test_38_history_preserved(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        self.assertEqual(
            self.count_historical_attempts(),
            IP_BLOCK_THRESHOLD,
        )

        self.assertEqual(
            len(self.get_block_logs()), 1
        )

    def test_39_previous_failures_excluded(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        self.assertEqual(self.count_failures(), 0)

        result = self.evaluate()

        self.assertFalse(result["is_blocked"])

    def test_40_new_failures_after_unblock(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        self.record_multiple_failures(3)

        self.assertEqual(self.count_failures(), 3)

    def test_41_reblocking_after_new_threshold(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD
        )

        result = self.evaluate()

        self.assertTrue(result["is_blocked"])

        self.assertTrue(result["block_triggered"])

        self.assertEqual(
            len(self.get_block_logs()), 2
        )

    def test_42_unblock_timestamp_preserved(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        self.unblock(admin)

        original_timestamp = (
            self.get_block_row()["unblocked_at"]
        )

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD
        )

        self.evaluate()

        self.assertEqual(
            self.get_block_row()["unblocked_at"],
            original_timestamp,
        )

        self.assertEqual(
            self.count_failures(),
            IP_BLOCK_THRESHOLD,
        )

    # ==========================================
    # TRANSACTION INTEGRITY TESTS
    # ==========================================

    def test_43_block_transaction_rollback(self):

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD
        )

        savepoint = self.connection.begin_nested()

        try:

            self.evaluate()

            self.assertTrue(
                self.get_status()["is_blocked"]
            )

        finally:

            savepoint.rollback()

        self.assertIsNone(self.get_block_row())

        self.assertEqual(
            len(self.get_block_logs()), 0
        )

    def test_44_unblock_transaction_rollback(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

        savepoint = self.connection.begin_nested()

        try:

            self.unblock(admin)

            self.assertFalse(
                self.get_status()["is_blocked"]
            )

        finally:

            savepoint.rollback()

        self.assertTrue(
            self.get_status()["is_blocked"]
        )

        self.assertEqual(
            len(self.get_unblock_logs(admin)), 0
        )

    def test_45_atomic_block_logging(self):

        self.record_multiple_failures(
            IP_BLOCK_THRESHOLD
        )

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

                    self.evaluate()

        self.assertIsNone(self.get_block_row())

        self.assertEqual(
            len(self.get_block_logs()), 0
        )

    def test_46_atomic_unblock_logging(self):

        admin = self.create_test_user(
            is_admin=True
        )

        self.activate_block()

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

                    self.unblock(admin)

        self.assertTrue(
            self.get_status()["is_blocked"]
        )

        self.assertEqual(
            len(self.get_unblock_logs(admin)), 0
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)