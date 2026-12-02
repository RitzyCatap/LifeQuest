import unittest

from unittest.mock import patch, Mock

from sqlalchemy.exc import SQLAlchemyError

from schemas import LoginSchema

from authentication_service import process_login


class TestAuthenticationService(unittest.TestCase):

    # ======================================
    # TEST SETUP
    # ======================================

    def setUp(self):

        self.login = LoginSchema(
            username="TestUser123",
            password="LifeQuestTest123!",
        )

        self.ip_address = "192.0.2.30"

        self.user_agent = "LifeQuest Test Browser"

        self.user_id = "9999-0001"

        self.recipient_email = "test@example.com"

        self.notification = {
            "user_id": self.user_id,
            "recipient_email": self.recipient_email,
            "failed_attempts": 3,
            "lockout_tier": 1,
            "ip_address": self.ip_address,
        }

        self.authentication_result = {
            "result": "account_locked",
            "user_id": None,
            "show_forgot_password": True,
            "remaining_seconds": 15,
            "lockout_notification": (
                self.notification.copy()
            ),
        }

        # Mock database authentication.

        authentication_patcher = patch(
            "authentication_service.authenticate_login"
        )

        self.mock_authenticate = (
            authentication_patcher.start()
        )

        self.addCleanup(
            authentication_patcher.stop
        )

        # Mock SMTP notification delivery.

        email_patcher = patch(
            "authentication_service."
            "send_account_lockout_notification"
        )

        self.mock_email = email_patcher.start()

        self.addCleanup(email_patcher.stop)

        # Mock notification activity logging.

        logging_patcher = patch(
            "authentication_service."
            "record_lockout_notification_result"
        )

        self.mock_record = logging_patcher.start()

        self.addCleanup(logging_patcher.stop)

        self.mock_authenticate.return_value = (
            self.authentication_result.copy()
        )

        self.mock_email.return_value = True

                # Mock login OTP email delivery.

        login_otp_patcher = patch(
            "authentication_service.send_login_otp"
        )

        self.mock_login_otp = (
            login_otp_patcher.start()
        )

        self.addCleanup(login_otp_patcher.stop)

        self.mock_login_otp.return_value = True

    # ======================================
    # TEST HELPERS
    # ======================================

    def execute_login(self):

        return process_login(
            self.login,
            self.ip_address,
            self.user_agent,
        )

    def set_result_without_notification(
        self,
        result,
        **overrides,
    ):

        response = {
            "result": result,
            "user_id": None,
            "show_forgot_password": False,
            "remaining_seconds": 0,
        }

        response.update(overrides)

        self.mock_authenticate.return_value = (
            response
        )

    def assert_no_notification(self):

        self.mock_email.assert_not_called()

        self.mock_record.assert_not_called()

        self.mock_login_otp.assert_not_called()

    # ======================================
    # NORMAL AUTHENTICATION BEHAVIOR
    # ======================================

    # TEST 01

    def test_authentication_called_correctly(self):

        self.execute_login()

        self.mock_authenticate.assert_called_once_with(
            self.login,
            self.ip_address,
            self.user_agent,
        )

    # TEST 02

    def test_invalid_credentials_without_notification(
        self,
    ):

        self.set_result_without_notification(
            "invalid_credentials",
            lockout_notification=None,
        )

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "invalid_credentials",
        )

        self.assert_no_notification()

    # TEST 03


    def test_verified_credentials_requires_login_otp(
        self,
    ):

        self.set_result_without_notification(
            "login_otp_required",
            user_id=self.user_id,
            challenge_token="A" * 43,
            otp_expires_in_seconds=300,
            challenge_expires_in_seconds=600,
            login_otp_notification={
                "recipient_email": self.recipient_email,
                "otp": "123456",
            },
        )

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

        self.assertEqual(
            result["user_id"],
            self.user_id,
        )

        self.assertTrue(result["email_sent"])

        self.mock_login_otp.assert_called_once_with(
            recipient_email=self.recipient_email,
            otp="123456",
        )

        self.mock_email.assert_not_called()

        self.mock_record.assert_not_called()

    # TEST 04

    def test_unverified_email_without_notification(
        self,
    ):

        self.set_result_without_notification(
            "email_not_verified"
        )

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "email_not_verified",
        )

        self.assert_no_notification()

    # TEST 05

    def test_active_lockout_without_notification(
        self,
    ):

        self.set_result_without_notification(
            "account_locked",
            show_forgot_password=True,
            remaining_seconds=10,
        )

        result = self.execute_login()

        self.assertEqual(
            result["remaining_seconds"],
            10,
        )

        self.assert_no_notification()

    # TEST 06

    def test_existing_ip_block_without_notification(
        self,
    ):

        self.set_result_without_notification(
            "ip_blocked",
            remaining_seconds=600,
        )

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "ip_blocked",
        )

        self.assert_no_notification()

    # ======================================
    # LOCKOUT NOTIFICATION DELIVERY
    # ======================================

    # TEST 07

    def test_new_lockout_sends_notification(self):

        self.execute_login()

        self.mock_email.assert_called_once()

    # TEST 08

    def test_notification_arguments_are_correct(self):

        self.execute_login()

        self.mock_email.assert_called_once_with(
            recipient_email=self.recipient_email,
            failed_attempts=3,
            lockout_tier=1,
            ip_address=self.ip_address,
        )

    # TEST 09

    def test_tier_two_notification(self):

        notification = self.notification.copy()

        notification.update({
            "failed_attempts": 6,
            "lockout_tier": 2,
        })

        self.mock_authenticate.return_value[
            "lockout_notification"
        ] = notification

        self.execute_login()

        self.mock_email.assert_called_once_with(
            recipient_email=self.recipient_email,
            failed_attempts=6,
            lockout_tier=2,
            ip_address=self.ip_address,
        )

    # TEST 10

    def test_tier_three_notification(self):

        notification = self.notification.copy()

        notification.update({
            "failed_attempts": 9,
            "lockout_tier": 3,
        })

        self.mock_authenticate.return_value[
            "lockout_notification"
        ] = notification

        self.execute_login()

        self.mock_email.assert_called_once_with(
            recipient_email=self.recipient_email,
            failed_attempts=9,
            lockout_tier=3,
            ip_address=self.ip_address,
        )

    # TEST 11

    def test_simultaneous_ip_block_sends_notification(
        self,
    ):

        self.mock_authenticate.return_value.update({
            "result": "ip_blocked",
            "show_forgot_password": False,
            "remaining_seconds": 600,
        })

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "ip_blocked",
        )

        self.mock_email.assert_called_once()

        self.mock_record.assert_called_once()

    # TEST 12

    def test_active_lockout_does_not_resend_email(
        self,
    ):

        self.mock_authenticate.side_effect = [
            self.authentication_result.copy(),
            {
                "result": "account_locked",
                "user_id": None,
                "show_forgot_password": True,
                "remaining_seconds": 10,
            },
        ]

        self.execute_login()

        self.execute_login()

        self.assertEqual(
            self.mock_email.call_count,
            1,
        )

        self.assertEqual(
            self.mock_record.call_count,
            1,
        )

    # ======================================
    # NOTIFICATION ACTIVITY LOGGING
    # ======================================

    # TEST 13

    def test_successful_email_outcome_is_recorded(
        self,
    ):

        self.mock_email.return_value = True

        self.execute_login()

        self.mock_record.assert_called_once_with(
            user_id=self.user_id,
            failed_attempts=3,
            lockout_tier=1,
            ip_address=self.ip_address,
            email_sent=True,
            user_agent=self.user_agent,
        )

    # TEST 14

    def test_failed_email_outcome_is_recorded(self):

        self.mock_email.return_value = False

        self.execute_login()

        self.mock_record.assert_called_once_with(
            user_id=self.user_id,
            failed_attempts=3,
            lockout_tier=1,
            ip_address=self.ip_address,
            email_sent=False,
            user_agent=self.user_agent,
        )

    # TEST 15

    def test_activity_log_uses_account_owner(self):

        self.execute_login()

        arguments = (
            self.mock_record.call_args.kwargs
        )

        self.assertEqual(
            arguments["user_id"],
            self.user_id,
        )

    # TEST 16

    def test_activity_log_preserves_user_agent(self):

        self.execute_login()

        arguments = (
            self.mock_record.call_args.kwargs
        )

        self.assertEqual(
            arguments["user_agent"],
            self.user_agent,
        )

    # TEST 17

    def test_missing_user_agent_is_supported(self):

        process_login(
            self.login,
            self.ip_address,
        )

        arguments = (
            self.mock_record.call_args.kwargs
        )

        self.assertIsNone(
            arguments["user_agent"]
        )

    # ======================================
    # FAILURE HANDLING
    # ======================================

    # TEST 18

    def test_email_failure_preserves_lockout_result(
        self,
    ):

        self.mock_email.return_value = False

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertEqual(
            result["remaining_seconds"],
            15,
        )

    # TEST 19

    def test_authentication_database_failure_stops_email(
        self,
    ):

        self.mock_authenticate.side_effect = (
            SQLAlchemyError(
                "Simulated transaction failure."
            )
        )

        with self.assertRaises(SQLAlchemyError):

            self.execute_login()

        self.assert_no_notification()

    # TEST 20

    def test_audit_database_failure_preserves_result(
        self,
    ):

        self.mock_record.side_effect = (
            SQLAlchemyError(
                "Simulated audit failure."
            )
        )

        with self.assertLogs(
            "authentication_service",
            level="ERROR",
        ) as captured:

            result = self.execute_login()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

        self.assertIn(
            "Unable to record account lockout "
            "notification outcome.",
            captured.output[0],
        )

        self.assertNotIn(
            "Simulated audit failure.",
            captured.output[0],
        )

    # TEST 21

    def test_audit_validation_failure_preserves_result(
        self,
    ):

        self.mock_record.side_effect = (
            ValueError(
                "Simulated validation failure."
            )
        )

        with self.assertLogs(
            "authentication_service",
            level="ERROR",
        ):

            result = self.execute_login()

        self.assertEqual(
            result["result"],
            "account_locked",
        )

    # ======================================
    # EXECUTION ORDER AND DATA PROTECTION
    # ======================================

    # TEST 22

    def test_authentication_email_logging_order(
        self,
    ):

        coordinator = Mock()

        coordinator.attach_mock(
            self.mock_authenticate,
            "authenticate",
        )

        coordinator.attach_mock(
            self.mock_email,
            "send_email",
        )

        coordinator.attach_mock(
            self.mock_record,
            "record_outcome",
        )

        self.execute_login()

        execution_order = [
            item[0]
            for item in coordinator.mock_calls
        ]

        self.assertEqual(
            execution_order,
            [
                "authenticate",
                "send_email",
                "record_outcome",
            ],
        )

    # TEST 23

    def test_notification_payload_removed_from_result(
        self,
    ):

        result = self.execute_login()

        self.assertNotIn(
            "lockout_notification",
            result,
        )

    # TEST 24

    def test_recipient_email_not_exposed(self):

        result = self.execute_login()

        self.assertNotIn(
            self.recipient_email,
            str(result),
        )

        self.assertNotIn(
            "recipient_email",
            result,
        )

    # TEST 25

    def test_audit_arguments_exclude_sensitive_data(
        self,
    ):

        self.execute_login()

        arguments = (
            self.mock_record.call_args.kwargs
        )

        self.assertEqual(
            set(arguments.keys()),
            {
                "user_id",
                "failed_attempts",
                "lockout_tier",
                "ip_address",
                "email_sent",
                "user_agent",
            },
        )

        self.assertNotIn(
            self.recipient_email,
            str(arguments),
        )

        self.assertNotIn(
            self.login.password.get_secret_value(),
            str(arguments),
        )



    # ======================================
    # LOGIN OTP EMAIL DELIVERY TESTS
    # ======================================

    def prepare_login_otp_result(self):

        self.set_result_without_notification(
            "login_otp_required",
            user_id=self.user_id,
            challenge_token="A" * 43,
            otp_expires_in_seconds=300,
            challenge_expires_in_seconds=600,
            login_otp_notification={
                "recipient_email": self.recipient_email,
                "otp": "123456",
            },
        )

    # TEST 26

    def test_login_otp_email_sent_successfully(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertTrue(result["email_sent"])

        self.mock_login_otp.assert_called_once_with(
            recipient_email=self.recipient_email,
            otp="123456",
        )

    # TEST 27

    def test_login_otp_email_failure(self):

        self.prepare_login_otp_result()

        self.mock_login_otp.return_value = False

        result = self.execute_login()

        self.assertFalse(result["email_sent"])

        self.assertEqual(
            result["result"],
            "login_otp_required",
        )

    # TEST 28

    def test_login_otp_payload_removed(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertNotIn(
            "login_otp_notification",
            result,
        )

    # TEST 29

    def test_plaintext_login_otp_not_exposed(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertNotIn(
            "123456",
            repr(result),
        )

    # TEST 30

    def test_login_otp_recipient_not_exposed(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertNotIn(
            self.recipient_email,
            repr(result),
        )

    # TEST 31

    def test_login_challenge_token_preserved(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertEqual(
            result["challenge_token"],
            "A" * 43,
        )

    # TEST 32

    def test_login_otp_expiration_preserved(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertEqual(
            result["otp_expires_in_seconds"],
            300,
        )

        self.assertEqual(
            result["challenge_expires_in_seconds"],
            600,
        )

    # TEST 33

    def test_login_otp_cooldown_prevents_email(self):

        self.set_result_without_notification(
            "login_otp_cooldown",
            remaining_seconds=45,
        )

        result = self.execute_login()

        self.assertEqual(
            result["result"],
            "login_otp_cooldown",
        )

        self.assertEqual(
            result["remaining_seconds"],
            45,
        )

        self.assert_no_notification()

    # TEST 34

    def test_login_otp_delivery_execution_order(self):

        self.prepare_login_otp_result()

        coordinator = Mock()

        coordinator.attach_mock(
            self.mock_authenticate,
            "authenticate",
        )

        coordinator.attach_mock(
            self.mock_login_otp,
            "send_login_otp",
        )

        self.execute_login()

        execution_order = [
            item[0]
            for item in coordinator.mock_calls
        ]

        self.assertEqual(
            execution_order,
            [
                "authenticate",
                "send_login_otp",
            ],
        )

    # TEST 35

    def test_login_otp_does_not_create_session(self):

        self.prepare_login_otp_result()

        result = self.execute_login()

        self.assertNotIn("session_token", result)

        self.assertNotIn("csrf_token", result)

        self.assertNotIn("access_token", result)

    # TEST 36

    def test_login_otp_failure_does_not_expose_code(self):

        self.prepare_login_otp_result()

        self.mock_login_otp.return_value = False

        result = self.execute_login()

        self.assertNotIn(
            "login_otp_notification",
            result,
        )

        self.assertNotIn("123456", repr(result))

        self.assertNotIn(
            self.recipient_email,
            repr(result),
        )


# ==========================================
# EXECUTE AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)