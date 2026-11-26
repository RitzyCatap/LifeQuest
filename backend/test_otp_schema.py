import unittest

from pydantic import ValidationError

from schemas import OTPVerificationSchema


class TestOTPVerificationSchema(unittest.TestCase):

    def setUp(self):
        self.valid_data = {
            "email": "Juan@example.com",
            "otp": "123456",
        }

    def test_valid_otp(self):
        data = OTPVerificationSchema(**self.valid_data)

        self.assertEqual(
            data.otp.get_secret_value(),
            "123456",
        )

    def test_email_normalization(self):
        data = OTPVerificationSchema(**self.valid_data)

        self.assertEqual(
            data.email,
            "juan@example.com",
        )

    def test_otp_with_leading_zero(self):
        self.valid_data["otp"] = "012345"

        data = OTPVerificationSchema(**self.valid_data)

        self.assertEqual(
            data.otp.get_secret_value(),
            "012345",
        )

    def test_otp_masking(self):
        data = OTPVerificationSchema(**self.valid_data)

        self.assertNotIn("123456", repr(data))
        self.assertNotIn("123456", str(data))
        self.assertNotIn(
            "123456",
            data.model_dump_json(),
        )

    def test_invalid_otp_values(self):
        invalid_values = [
            "",
            "12345",
            "1234567",
            "123ABC",
            "123 456",
            " 123456",
            "123456 ",
            "１２３４５６",
            "١٢٣٤٥٦",
            123456,
            None,
        ]

        for otp in invalid_values:
            with self.subTest(otp=otp):
                self.valid_data["otp"] = otp

                with self.assertRaises(ValidationError):
                    OTPVerificationSchema(
                        **self.valid_data
                    )

    def test_invalid_email(self):
        self.valid_data["email"] = "invalid-email"

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_email_with_spaces(self):
        self.valid_data["email"] = "Juan @example.com"

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_email_exceeds_maximum_length(self):
        self.valid_data["email"] = (
            "a" * 64 + "@" + "b" * 30 + ".example.com"
        )

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_missing_email(self):
        self.valid_data.pop("email")

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_missing_otp(self):
        self.valid_data.pop("otp")

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_unexpected_field(self):
        self.valid_data["is_verified"] = True

        with self.assertRaises(ValidationError):
            OTPVerificationSchema(**self.valid_data)

    def test_validation_error_masks_otp(self):
        self.valid_data["otp"] = "987654321"

        with self.assertRaises(ValidationError) as context:
            OTPVerificationSchema(**self.valid_data)

        self.assertNotIn(
            "987654321",
            str(context.exception),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)