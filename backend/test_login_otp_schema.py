
import unittest

from pydantic import ValidationError

from schemas import LoginOTPVerificationSchema


class TestLoginOTPVerificationSchema(unittest.TestCase):

    def setUp(self):

        self.valid_data = {
            "challenge_token": "A" * 43,
            "otp": "012345",
        }

    def assert_invalid(self, field, value):

        data = self.valid_data.copy()

        data[field] = value

        with self.assertRaises(ValidationError):

            LoginOTPVerificationSchema(**data)

    def test_valid_input(self):

        result = LoginOTPVerificationSchema(
            **self.valid_data
        )

        self.assertEqual(
            result.otp.get_secret_value(),
            "012345",
        )

    def test_valid_url_safe_token(self):

        data = self.valid_data.copy()

        data["challenge_token"] = "Ab09_-" + "A" * 37

        LoginOTPVerificationSchema(**data)

    def test_empty_token(self):

        self.assert_invalid("challenge_token", "")

    def test_whitespace_token(self):

        self.assert_invalid("challenge_token", " " * 43)

    def test_short_token(self):

        self.assert_invalid("challenge_token", "A" * 42)

    def test_long_token(self):

        self.assert_invalid("challenge_token", "A" * 44)

    def test_invalid_token_characters(self):

        self.assert_invalid(
            "challenge_token",
            "A" * 42 + "!",
        )

    def test_unicode_token(self):

        self.assert_invalid(
            "challenge_token",
            "A" * 42 + "é",
        )

    def test_missing_token(self):

        with self.assertRaises(ValidationError):

            LoginOTPVerificationSchema(otp="123456")

    def test_null_token(self):

        self.assert_invalid("challenge_token", None)

    def test_empty_otp(self):

        self.assert_invalid("otp", "")

    def test_whitespace_otp(self):

        self.assert_invalid("otp", "      ")

    def test_short_otp(self):

        self.assert_invalid("otp", "12345")

    def test_long_otp(self):

        self.assert_invalid("otp", "1234567")

    def test_alphabetic_otp(self):

        self.assert_invalid("otp", "ABCDEF")

    def test_mixed_otp(self):

        self.assert_invalid("otp", "123ABC")

    def test_unicode_otp(self):

        self.assert_invalid("otp", "１２３４５６")

    def test_otp_with_spaces(self):

        self.assert_invalid("otp", "123 456")

    def test_otp_with_special_characters(self):

        self.assert_invalid("otp", "12345!")

    def test_numeric_otp_rejected(self):

        self.assert_invalid("otp", 123456)

    def test_null_otp(self):

        self.assert_invalid("otp", None)

    def test_missing_otp(self):

        with self.assertRaises(ValidationError):

            LoginOTPVerificationSchema(
                challenge_token="A" * 43
            )

    def test_extra_fields_rejected(self):

        with self.assertRaises(ValidationError):

            LoginOTPVerificationSchema(
                **self.valid_data,
                user_id="9999-0001",
            )

    def test_secrets_masked(self):

        result = LoginOTPVerificationSchema(
            **self.valid_data
        )

        self.assertNotIn(
            self.valid_data["challenge_token"],
            repr(result),
        )

        self.assertNotIn(
            self.valid_data["otp"],
            repr(result),
        )

    def test_invalid_input_hidden_in_error_text(self):

        invalid_otp = "SensitiveInvalidOTP"

        with self.assertRaises(ValidationError) as error:

            LoginOTPVerificationSchema(
                challenge_token="A" * 43,
                otp=invalid_otp,
            )

        self.assertNotIn(
            invalid_otp,
            str(error.exception),
        )


if __name__ == "__main__":

    unittest.main(verbosity=2)

