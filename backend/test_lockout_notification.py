import unittest
import ssl
import smtplib

from unittest.mock import patch, call
from email.utils import formataddr

from email_service import (
    send_account_lockout_notification,
)

from config import (
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    SMTP_SENDER_NAME,
    SMTP_TIMEOUT_SECONDS,
)


# ==========================================
# ACCOUNT LOCKOUT NOTIFICATION TESTS
# ==========================================

class TestLockoutNotification(unittest.TestCase):

    def setUp(self):

        self.recipient = "test@example.com"
        self.failed_attempts = 3
        self.lockout_tier = 1
        self.ip_address = "192.0.2.30"

        self.smtp_patcher = patch(
            "email_service.smtplib.SMTP"
        )

        self.smtp_mock = (
            self.smtp_patcher.start()
        )

        self.addCleanup(
            self.smtp_patcher.stop
        )

        self.server = (
            self.smtp_mock.return_value
            .__enter__.return_value
        )

        self.server.send_message.return_value = {}

    # ======================================
    # HELPER FUNCTIONS
    # ======================================

    def send_notification(self, **overrides):

        arguments = {
            "recipient_email": self.recipient,
            "failed_attempts": self.failed_attempts,
            "lockout_tier": self.lockout_tier,
            "ip_address": self.ip_address,
        }

        arguments.update(overrides)

        return send_account_lockout_notification(
            **arguments
        )

    def get_message(self):

        return (
            self.server.send_message
            .call_args.args[0]
        )

    def get_body(self):

        return self.get_message().get_content()

    def assert_rejected(self, **overrides):

        result = self.send_notification(
            **overrides
        )

        self.assertFalse(result)

        self.smtp_mock.assert_not_called()

        self.server.send_message.assert_not_called()

    # ======================================
    # SUCCESSFUL EMAIL DELIVERY TESTS
    # ======================================

    # 1. Successful notification

    def test_successful_notification(self):

        self.assertTrue(
            self.send_notification()
        )

        self.server.send_message.assert_called_once()

    # 2. Correct SMTP configuration

    def test_smtp_configuration(self):

        self.send_notification()

        self.smtp_mock.assert_called_once_with(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        )

    # 3. Correct email subject

    def test_email_subject(self):

        self.send_notification()

        self.assertEqual(
            self.get_message()["Subject"],
            "LifeQuest - Security Alert: "
            "Temporary Account Lockout",
        )

    # 4. Correct email sender

    def test_email_sender(self):

        self.send_notification()

        self.assertEqual(
            str(self.get_message()["From"]),
            formataddr(
                (
                    SMTP_SENDER_NAME,
                    SMTP_USERNAME,
                )
            ),
        )

    # 5. Correct email recipient

    def test_email_recipient(self):

        self.send_notification()

        self.assertEqual(
            self.get_message()["To"],
            self.recipient,
        )

    # ======================================
    # LOCKOUT INFORMATION TESTS
    # ======================================

    # 6. Tier 1 notification

    def test_tier_one_notification(self):

        self.assertTrue(
            self.send_notification(
                failed_attempts=3,
                lockout_tier=1,
            )
        )

        body = self.get_body()

        self.assertIn(
            "Failed login attempts: 3",
            body,
        )

        self.assertIn(
            "Lockout level: Tier 1",
            body,
        )

        self.assertIn(
            "Lockout duration: 15 seconds",
            body,
        )

    # 7. Tier 2 notification

    def test_tier_two_notification(self):

        self.assertTrue(
            self.send_notification(
                failed_attempts=6,
                lockout_tier=2,
            )
        )

        body = self.get_body()

        self.assertIn(
            "Failed login attempts: 6",
            body,
        )

        self.assertIn(
            "Lockout level: Tier 2",
            body,
        )

        self.assertIn(
            "Lockout duration: 30 seconds",
            body,
        )

    # 8. Tier 3 notification

    def test_tier_three_notification(self):

        self.assertTrue(
            self.send_notification(
                failed_attempts=9,
                lockout_tier=3,
            )
        )

        body = self.get_body()

        self.assertIn(
            "Failed login attempts: 9",
            body,
        )

        self.assertIn(
            "Lockout level: Tier 3",
            body,
        )

        self.assertIn(
            "Lockout duration: 60 seconds",
            body,
        )

    # 9. Subsequent Tier 3 notification

    def test_repeated_tier_three_notification(self):

        self.assertTrue(
            self.send_notification(
                failed_attempts=12,
                lockout_tier=3,
            )
        )

        body = self.get_body()

        self.assertIn(
            "Failed login attempts: 12",
            body,
        )

        self.assertIn(
            "Lockout duration: 60 seconds",
            body,
        )

    # 10. Security warning

    def test_security_warning(self):

        self.send_notification()

        body = self.get_body()

        self.assertIn(
            "Forgot Password",
            body,
        )

        self.assertIn(
            "Never share your password",
            body,
        )

    # ======================================
    # RECIPIENT VALIDATION TESTS
    # ======================================

    # 11. Empty email

    def test_empty_email(self):

        self.assert_rejected(
            recipient_email=""
        )

    # 12. Whitespace-only email

    def test_whitespace_email(self):

        self.assert_rejected(
            recipient_email="   "
        )

    # 13. Invalid email type

    def test_invalid_email_type(self):

        self.assert_rejected(
            recipient_email=None
        )

    # 14. Invalid email format

    def test_invalid_email_format(self):

        self.assert_rejected(
            recipient_email="invalid-email"
        )

    # 15. Email exceeds maximum length

    def test_email_maximum_length(self):

        self.assert_rejected(
            recipient_email=(
                "a" * 100 + "@example.com"
            )
        )

    # 16. Multiple email recipients

    def test_multiple_recipients_rejected(self):

        self.assert_rejected(
            recipient_email=(
                "test@example.com,"
                "other@example.com"
            )
        )

    # 17. Email header injection

    def test_email_header_injection(self):

        self.assert_rejected(
            recipient_email=(
                "test@example.com\r\n"
                "Bcc: other@example.com"
            )
        )

    # ======================================
    # LOCKOUT VALIDATION TESTS
    # ======================================

    # 18. Below lockout threshold

    def test_below_lockout_threshold(self):

        self.assert_rejected(
            failed_attempts=2
        )

    # 19. Invalid lockout boundary

    def test_invalid_lockout_boundary(self):

        self.assert_rejected(
            failed_attempts=4
        )

    # 20. Invalid failed attempts type

    def test_invalid_failed_attempts_type(self):

        self.assert_rejected(
            failed_attempts="3"
        )

    # 21. Boolean failed attempts

    def test_boolean_failed_attempts(self):

        self.assert_rejected(
            failed_attempts=True
        )

    # 22. Invalid lockout tier

    def test_invalid_lockout_tier(self):

        self.assert_rejected(
            lockout_tier=4
        )

    # 23. Invalid tier type

    def test_invalid_tier_type(self):

        self.assert_rejected(
            lockout_tier="1"
        )

    # 24. Mismatched lockout tier

    def test_mismatched_lockout_tier(self):

        self.assert_rejected(
            failed_attempts=6,
            lockout_tier=1,
        )

    # ======================================
    # IP ADDRESS VALIDATION TESTS
    # ======================================

    # 25. IPv4 address

    def test_ipv4_address(self):

        self.assertTrue(
            self.send_notification(
                ip_address="192.0.2.30"
            )
        )

        self.assertIn(
            "Source IP address: 192.0.2.30",
            self.get_body(),
        )

    # 26. IPv6 address

    def test_ipv6_address(self):

        self.assertTrue(
            self.send_notification(
                ip_address="2001:db8::1"
            )
        )

        self.assertIn(
            "Source IP address: 2001:db8::1",
            self.get_body(),
        )

    # 27. IPv4-mapped IPv6 normalization

    def test_mapped_ipv6_address(self):

        self.assertTrue(
            self.send_notification(
                ip_address="::ffff:192.0.2.30"
            )
        )

        self.assertIn(
            "Source IP address: 192.0.2.30",
            self.get_body(),
        )

    # 28. Invalid IP address

    def test_invalid_ip_address(self):

        self.assert_rejected(
            ip_address="999.999.999.999"
        )

    # 29. Scoped IPv6 address

    def test_scoped_ipv6_address(self):

        self.assert_rejected(
            ip_address="fe80::1%eth0"
        )

    # 30. Invalid IP address type

    def test_invalid_ip_address_type(self):

        self.assert_rejected(
            ip_address=None
        )

    # ======================================
    # SECURE SMTP CONNECTION TESTS
    # ======================================

    # 31. STARTTLS encryption

    def test_starttls_encryption(self):

        self.send_notification()

        self.server.starttls.assert_called_once()

        context = (
            self.server.starttls
            .call_args.kwargs["context"]
        )

        self.assertIsInstance(
            context,
            ssl.SSLContext,
        )

        self.assertTrue(
            context.check_hostname
        )

        self.assertEqual(
            context.verify_mode,
            ssl.CERT_REQUIRED,
        )

    # 32. SMTP authentication

    def test_smtp_authentication(self):

        self.send_notification()

        self.assertTrue(
            self.server.login.call_count == 1
            and self.server.login.call_args.args
            == (
                SMTP_USERNAME,
                SMTP_PASSWORD,
            ),
            "SMTP authentication arguments "
            "are incorrect.",
        )

    # 33. Encryption before authentication

    def test_secure_smtp_command_order(self):

        self.send_notification()

        method_names = [
            item[0]
            for item in self.server.method_calls
        ]

        self.assertEqual(
            method_names,
            [
                "ehlo",
                "starttls",
                "ehlo",
                "login",
                "send_message",
            ],
        )

    # ======================================
    # EMAIL DELIVERY FAILURE TESTS
    # ======================================

    # 34. SMTP connection failure

    def test_smtp_connection_failure(self):

        self.smtp_mock.side_effect = (
            smtplib.SMTPConnectError(
                421,
                "Connection unavailable",
            )
        )

        self.assertFalse(
            self.send_notification()
        )

    # 35. SMTP authentication failure

    def test_smtp_authentication_failure(self):

        self.server.login.side_effect = (
            smtplib.SMTPAuthenticationError(
                535,
                "Authentication failed",
            )
        )

        self.assertFalse(
            self.send_notification()
        )

        self.server.send_message.assert_not_called()

    # 36. STARTTLS failure

    def test_starttls_failure(self):

        self.server.starttls.side_effect = (
            smtplib.SMTPNotSupportedError(
                "STARTTLS unavailable"
            )
        )

        self.assertFalse(
            self.send_notification()
        )

        self.server.login.assert_not_called()

        self.server.send_message.assert_not_called()

    # 37. SMTP timeout

    def test_smtp_timeout(self):

        self.smtp_mock.side_effect = (
            TimeoutError(
                "SMTP connection timed out"
            )
        )

        self.assertFalse(
            self.send_notification()
        )

    # 38. Email recipient refused

    def test_recipient_refused(self):

        self.server.send_message.return_value = {
            self.recipient: (
                550,
                b"Recipient unavailable",
            )
        }

        self.assertFalse(
            self.send_notification()
        )

    # 39. Email delivery exception

    def test_email_delivery_exception(self):

        self.server.send_message.side_effect = (
            smtplib.SMTPException(
                "Email delivery failed"
            )
        )

        self.assertFalse(
            self.send_notification()
        )

    # 40. SSL certificate verification failure

    def test_ssl_certificate_failure(self):

        self.server.starttls.side_effect = (
            ssl.SSLCertVerificationError(
                "Certificate verification failed"
            )
        )

        self.assertFalse(
            self.send_notification()
        )

        self.server.login.assert_not_called()

        self.server.send_message.assert_not_called()


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)