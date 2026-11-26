import unittest

from pydantic import ValidationError

from schemas import OTPResendSchema


# ==========================================
# OTP RESEND SCHEMA TESTING
# ==========================================

class TestOTPResendSchema(unittest.TestCase):

    # 1. Valid email address
    def test_valid_email(self):

        result = OTPResendSchema(
            email="juan@example.com"
        )

        self.assertEqual(
            result.email,
            "juan@example.com",
        )

    # 2. Uppercase email normalization
    def test_email_normalization(self):

        result = OTPResendSchema(
            email="JUAN@EXAMPLE.COM"
        )

        self.assertEqual(
            result.email,
            "juan@example.com",
        )

    # 3. Missing email
    def test_missing_email(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema()

    # 4. Empty email
    def test_empty_email(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(email="")

    # 5. Invalid email format
    def test_invalid_email_format(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email="invalid-email"
            )

    # 6. Email with internal spaces
    def test_email_with_internal_spaces(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email="juan santos@example.com"
            )

    # 7. Email with surrounding spaces
    def test_email_with_surrounding_spaces(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email=" juan@example.com "
            )

    # 8. Email exceeding 100 characters
    def test_email_exceeds_maximum_length(self):

        email = (
            "a" * 64
            + "@"
            + "b" * 32
            + ".com"
        )

        self.assertEqual(len(email), 101)

        with self.assertRaises(ValidationError):
            OTPResendSchema(email=email)

    # 9. Email containing exactly 100 characters
    def test_email_maximum_length(self):

        email = (
            "a" * 64
            + "@"
            + "b" * 31
            + ".com"
        )

        self.assertEqual(len(email), 100)

        result = OTPResendSchema(email=email)

        self.assertEqual(result.email, email)

    # 10. Non-string email
    def test_non_string_email(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(email=123456)

    # 11. Null email
    def test_null_email(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(email=None)

    # 12. Unexpected OTP field
    def test_unexpected_otp_field(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email="juan@example.com",
                otp="123456",
            )

    # 13. Unauthorized resend count
    def test_unexpected_resend_count(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email="juan@example.com",
                resend_count=0,
            )

    # 14. Unauthorized verification status
    def test_unexpected_verification_status(self):

        with self.assertRaises(ValidationError):
            OTPResendSchema(
                email="juan@example.com",
                is_verified=True,
            )

    # 15. Hide raw input in formatted errors
    def test_hide_input_in_validation_errors(self):

        invalid_email = "private-invalid-email"

        with self.assertRaises(
            ValidationError
        ) as context:

            OTPResendSchema(
                email=invalid_email
            )

        self.assertNotIn(
            invalid_email,
            str(context.exception),
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)