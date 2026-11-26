import unittest
import ssl
import smtplib

from unittest.mock import patch, call
from email.utils import formataddr

from email_service import send_registration_otp

from config import (
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USERNAME,
    SMTP_PASSWORD,
    SMTP_SENDER_NAME,
    SMTP_TIMEOUT_SECONDS,
    OTP_EXPIRY_MINUTES,
)


class TestEmailService(unittest.TestCase):

    def setUp(self):
        self.recipient = "test@example.com"
        self.otp = "482913"

        self.smtp_patcher = patch(
            "email_service.smtplib.SMTP"
        )

        self.smtp_mock = self.smtp_patcher.start()

        self.addCleanup(self.smtp_patcher.stop)

        self.server = (
            self.smtp_mock.return_value
            .__enter__.return_value
        )

        self.server.send_message.return_value = {}

    def test_successful_email_delivery(self):
        result = send_registration_otp(
            self.recipient,
            self.otp,
        )

        self.assertTrue(result)

        self.server.send_message.assert_called_once()

    def test_smtp_configuration(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        self.smtp_mock.assert_called_once_with(
            SMTP_HOST,
            SMTP_PORT,
            timeout=SMTP_TIMEOUT_SECONDS,
        )

    def test_email_subject(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertEqual(
            message["Subject"],
            "LifeQuest - Email Verification",
        )

    def test_email_sender(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertEqual(
            str(message["From"]),
            formataddr(
                (SMTP_SENDER_NAME, SMTP_USERNAME)
            ),
        )

    def test_email_recipient(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertEqual(
            message["To"],
            self.recipient,
        )

    def test_email_contains_otp(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertIn(
            self.otp,
            message.get_content(),
        )

    def test_email_contains_expiration(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertEqual(OTP_EXPIRY_MINUTES, 5)

        self.assertIn(
            f"This code will expire in "
            f"{OTP_EXPIRY_MINUTES} minutes.",
            message.get_content(),
        )

    def test_email_contains_security_warning(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertIn(
            "Do not share this code with anyone.",
            message.get_content(),
        )

    def test_smtp_authentication(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        self.assertTrue(
            self.server.login.call_count == 1
            and self.server.login.call_args.args
            == (SMTP_USERNAME, SMTP_PASSWORD),
            "SMTP authentication arguments are incorrect.",
        )

    def test_starttls_encryption(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

        self.server.starttls.assert_called_once()

        context = (
            self.server.starttls.call_args.kwargs["context"]
        )

        self.assertIsInstance(
            context,
            ssl.SSLContext,
        )

        self.assertTrue(context.check_hostname)

        self.assertEqual(
            context.verify_mode,
            ssl.CERT_REQUIRED,
        )

    def test_starttls_before_authentication(self):
        send_registration_otp(
            self.recipient,
            self.otp,
        )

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

    def test_empty_recipient(self):
        self.assertFalse(
            send_registration_otp("", self.otp)
        )

        self.smtp_mock.assert_not_called()

    def test_whitespace_recipient(self):
        self.assertFalse(
            send_registration_otp("   ", self.otp)
        )

        self.smtp_mock.assert_not_called()

    def test_recipient_normalization(self):
        result = send_registration_otp(
            "  test@example.com  ",
            self.otp,
        )

        self.assertTrue(result)

        message = (
            self.server.send_message.call_args.args[0]
        )

        self.assertEqual(
            message["To"],
            self.recipient,
        )

    def test_invalid_otp_length(self):
        for otp in ["", "12345", "1234567"]:
            with self.subTest(otp=otp):
                self.assertFalse(
                    send_registration_otp(
                        self.recipient,
                        otp,
                    )
                )

        self.smtp_mock.assert_not_called()

    def test_non_numeric_otp(self):
        for otp in ["abcdef", "123abc", "12 456"]:
            with self.subTest(otp=otp):
                self.assertFalse(
                    send_registration_otp(
                        self.recipient,
                        otp,
                    )
                )

        self.smtp_mock.assert_not_called()

    def test_invalid_otp_type(self):
        for otp in [None, 123456, True]:
            with self.subTest(otp=otp):
                self.assertFalse(
                    send_registration_otp(
                        self.recipient,
                        otp,
                    )
                )

        self.smtp_mock.assert_not_called()

    def test_otp_with_leading_zero(self):
        self.assertTrue(
            send_registration_otp(
                self.recipient,
                "012345",
            )
        )

    def test_email_header_injection(self):
        result = send_registration_otp(
            "test@example.com\nBcc: other@example.com",
            self.otp,
        )

        self.assertFalse(result)

        self.smtp_mock.assert_not_called()

    def test_smtp_authentication_failure(self):
        self.server.login.side_effect = (
            smtplib.SMTPAuthenticationError(
                535,
                b"Authentication failed",
            )
        )

        self.assertFalse(
            send_registration_otp(
                self.recipient,
                self.otp,
            )
        )

        self.server.send_message.assert_not_called()

    def test_smtp_connection_failure(self):
        self.smtp_mock.side_effect = (
            smtplib.SMTPConnectError(
                421,
                b"Connection failed",
            )
        )

        self.assertFalse(
            send_registration_otp(
                self.recipient,
                self.otp,
            )
        )

    def test_network_timeout(self):
        self.smtp_mock.side_effect = TimeoutError(
            "Connection timed out"
        )

        self.assertFalse(
            send_registration_otp(
                self.recipient,
                self.otp,
            )
        )

    def test_starttls_failure(self):
        self.server.starttls.side_effect = (
            smtplib.SMTPException(
                "STARTTLS failed"
            )
        )

        self.assertFalse(
            send_registration_otp(
                self.recipient,
                self.otp,
            )
        )

        self.server.login.assert_not_called()

        self.server.send_message.assert_not_called()

    def test_email_delivery_failure(self):
        self.server.send_message.side_effect = (
            smtplib.SMTPException(
                "Email delivery failed"
            )
        )

        self.assertFalse(
            send_registration_otp(
                self.recipient,
                self.otp,
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)