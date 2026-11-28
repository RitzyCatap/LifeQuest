import unittest
import secrets

from unittest.mock import patch

from sqlalchemy import text

from database import (
    engine,
    record_failed_login_attempt,
)


# ==========================================
# FAILED LOGIN DATABASE INTEGRATION TESTS
# ==========================================

class TestFailedLoginDB(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.addClassCleanup(engine.dispose)

    def setUp(self):

        self.connection = engine.connect()

        self.addCleanup(self.connection.close)

        self.transaction = self.connection.begin()

        self.addCleanup(self.rollback_transaction)

        self.username = (
            "Test" + secrets.token_hex(8)
        )

        self.ip_address = "192.0.2.10"

        self.user_agent = "LifeQuest Automated Test"

    def rollback_transaction(self):

        if self.transaction.is_active:

            self.transaction.rollback()

    # ==========================================
    # HELPER FUNCTIONS
    # ==========================================

    def record_failure(self, **overrides):

        parameters = {
            "connection": self.connection,
            "username": self.username,
            "ip_address": self.ip_address,
            "user_id": None,
            "user_agent": self.user_agent,
        }

        parameters.update(overrides)

        record_failed_login_attempt(**parameters)

    def get_attempts(self, username=None):

        return self.connection.execute(
            text("""
                SELECT
                    user_id,
                    attempted_username,
                    HOST(ip_address) AS ip_address,
                    is_successful,
                    failure_reason,
                    attempted_at
                FROM public.login_attempts
                WHERE attempted_username = :username
                ORDER BY attempt_id
            """),
            {
                "username": (
                    self.username
                    if username is None
                    else username
                ),
            },
        ).mappings().all()

    def get_logs(self, username=None):

        return self.connection.execute(
            text("""
                SELECT
                    user_id,
                    username_typed,
                    event_type,
                    event_description,
                    event_status,
                    HOST(ip_address) AS ip_address,
                    user_agent,
                    created_at
                FROM public.activity_logs
                WHERE username_typed = :username
                ORDER BY log_id
            """),
            {
                "username": (
                    self.username
                    if username is None
                    else username
                ),
            },
        ).mappings().all()

    # ==========================================
    # 1. FAILED LOGIN RECORD
    # ==========================================

    def test_failed_login_record_created(self):

        self.record_failure()

        attempts = self.get_attempts()

        self.assertEqual(len(attempts), 1)

        self.assertFalse(
            attempts[0]["is_successful"]
        )

        self.assertEqual(
            attempts[0]["failure_reason"],
            "invalid_credentials",
        )

    # ==========================================
    # 2. ACTIVITY LOG RECORD
    # ==========================================

    def test_activity_log_created(self):

        self.record_failure()

        logs = self.get_logs()

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            logs[0]["event_type"],
            "LOGIN_FAILED",
        )

        self.assertEqual(
            logs[0]["event_status"],
            "failure",
        )

    # ==========================================
    # 3. NONEXISTENT ACCOUNT
    # ==========================================

    def test_nonexistent_account(self):

        self.record_failure(user_id=None)

        self.assertIsNone(
            self.get_attempts()[0]["user_id"]
        )

        self.assertIsNone(
            self.get_logs()[0]["user_id"]
        )

    # ==========================================
    # 4. USERNAME PRESERVATION
    # ==========================================

    def test_username_preserved(self):

        self.username = (
            "MixedCase" + secrets.token_hex(4)
        )

        self.record_failure()

        self.assertEqual(
            self.get_attempts()[0]["attempted_username"],
            self.username,
        )

        self.assertEqual(
            self.get_logs()[0]["username_typed"],
            self.username,
        )

    # ==========================================
    # 5. IPV4 ADDRESS
    # ==========================================

    def test_ipv4_address(self):

        self.record_failure(
            ip_address="192.0.2.25"
        )

        self.assertEqual(
            self.get_attempts()[0]["ip_address"],
            "192.0.2.25",
        )

        self.assertEqual(
            self.get_logs()[0]["ip_address"],
            "192.0.2.25",
        )

    # ==========================================
    # 6. IPV6 ADDRESS
    # ==========================================

    def test_ipv6_address(self):

        self.record_failure(
            ip_address="2001:db8::1"
        )

        self.assertEqual(
            self.get_attempts()[0]["ip_address"],
            "2001:db8::1",
        )

        self.assertEqual(
            self.get_logs()[0]["ip_address"],
            "2001:db8::1",
        )

    # ==========================================
    # 7. IPV4-MAPPED IPV6 NORMALIZATION
    # ==========================================

    def test_ipv4_mapped_ipv6(self):

        self.record_failure(
            ip_address="::ffff:192.0.2.25"
        )

        self.assertEqual(
            self.get_attempts()[0]["ip_address"],
            "192.0.2.25",
        )

        self.assertEqual(
            self.get_logs()[0]["ip_address"],
            "192.0.2.25",
        )

    # ==========================================
    # 8. INVALID IP ADDRESS
    # ==========================================

    def test_invalid_ip_address(self):

        with self.assertRaises(ValueError):

            self.record_failure(
                ip_address="invalid-ip"
            )

        self.assertEqual(
            len(self.get_attempts()), 0
        )

        self.assertEqual(
            len(self.get_logs()), 0
        )

    # ==========================================
    # 9. USER AGENT RECORDING
    # ==========================================

    def test_user_agent_recorded(self):

        self.record_failure()

        self.assertEqual(
            self.get_logs()[0]["user_agent"],
            self.user_agent,
        )

    # ==========================================
    # 10. OPTIONAL USER AGENT
    # ==========================================

    def test_optional_user_agent(self):

        self.record_failure(user_agent=None)

        self.assertIsNone(
            self.get_logs()[0]["user_agent"]
        )

    # ==========================================
    # 11. USER AGENT LENGTH LIMIT
    # ==========================================

    def test_user_agent_length_limit(self):

        self.record_failure(
            user_agent="A" * 1000
        )

        self.assertEqual(
            len(self.get_logs()[0]["user_agent"]),
            512,
        )

    # ==========================================
    # 12. USERNAME LENGTH LIMIT
    # ==========================================

    def test_username_length_limit(self):

        long_username = (
            self.username + ("A" * 300)
        )

        self.record_failure(
            username=long_username
        )

        expected_username = long_username[:255]

        attempts = self.get_attempts(
            expected_username
        )

        logs = self.get_logs(
            expected_username
        )

        self.assertEqual(len(attempts), 1)

        self.assertEqual(len(logs), 1)

        self.assertEqual(
            len(attempts[0]["attempted_username"]),
            255,
        )

        self.assertEqual(
            len(logs[0]["username_typed"]),
            255,
        )

    # ==========================================
    # 13. USERNAME NULL BYTE REMOVAL
    # ==========================================

    def test_username_null_byte_removed(self):

        self.record_failure(
            username=self.username + "\x00"
        )

        self.assertEqual(
            self.get_attempts()[0]["attempted_username"],
            self.username,
        )

        self.assertEqual(
            self.get_logs()[0]["username_typed"],
            self.username,
        )

    # ==========================================
    # 14. USER AGENT NULL BYTE REMOVAL
    # ==========================================

    def test_user_agent_null_byte_removed(self):

        self.record_failure(
            user_agent="Browser\x00Test"
        )

        self.assertEqual(
            self.get_logs()[0]["user_agent"],
            "BrowserTest",
        )

    # ==========================================
    # 15. MULTIPLE FAILED ATTEMPTS
    # ==========================================

    def test_multiple_failed_attempts(self):

        for _ in range(3):

            self.record_failure()

        self.assertEqual(
            len(self.get_attempts()), 3
        )

        self.assertEqual(
            len(self.get_logs()), 3
        )

    # ==========================================
    # 16. SERVER-GENERATED TIMESTAMPS
    # ==========================================

    def test_server_generated_timestamps(self):

        self.record_failure()

        attempt = self.get_attempts()[0]

        log = self.get_logs()[0]

        self.assertIsNotNone(
            attempt["attempted_at"]
        )

        self.assertIsNotNone(
            log["created_at"]
        )

        self.assertIsNotNone(
            attempt["attempted_at"].tzinfo
        )

        self.assertIsNotNone(
            log["created_at"].tzinfo
        )

    # ==========================================
    # 17. GENERIC FAILURE DESCRIPTION
    # ==========================================

    def test_generic_failure_description(self):

        self.record_failure()

        self.assertEqual(
            self.get_logs()[0]["event_description"],
            "Login failed due to invalid credentials.",
        )

    # ==========================================
    # 18. PARAMETERIZED LOGGING
    # ==========================================

    def test_parameterized_logging(self):

        self.username += "' OR '1'='1"

        self.record_failure()

        self.assertEqual(
            self.get_attempts()[0]["attempted_username"],
            self.username,
        )

        self.assertEqual(
            self.get_logs()[0]["username_typed"],
            self.username,
        )

    # ==========================================
    # 19. TRANSACTION ROLLBACK
    # ==========================================

    def test_transaction_rollback(self):

        savepoint = self.connection.begin_nested()

        try:

            self.record_failure()

            self.assertEqual(
                len(self.get_attempts()), 1
            )

            self.assertEqual(
                len(self.get_logs()), 1
            )

        finally:

            savepoint.rollback()

        self.assertEqual(
            len(self.get_attempts()), 0
        )

        self.assertEqual(
            len(self.get_logs()), 0
        )

    # ==========================================
    # 20. ATOMIC FAILURE HANDLING
    # ==========================================

    def test_atomic_failure_handling(self):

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
                    "Simulated activity log failure"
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

                    self.record_failure()

        self.assertEqual(
            len(self.get_attempts()), 0
        )

        self.assertEqual(
            len(self.get_logs()), 0
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)