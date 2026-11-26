import unittest

from unittest.mock import patch

import httpx

from sqlalchemy.exc import SQLAlchemyError

from main import app


class TestOTPVerificationAPI(
    unittest.IsolatedAsyncioTestCase
):

    async def asyncSetUp(self):
        self.data = {
            "email": "juan@example.com",
            "otp": "123456",
        }

        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        )

        patcher = patch(
            "main.verify_registration_otp",
            return_value="verified",
        )

        self.verify_mock = patcher.start()
        self.addCleanup(patcher.stop)

    async def asyncTearDown(self):
        await self.client.aclose()

    async def verify(self):
        return await self.client.post(
            "/verify-email",
            json=self.data,
        )

    # 1. Successful email verification
    async def test_successful_verification(self):
        response = await self.verify()

        self.assertEqual(response.status_code, 200)

        self.assertTrue(
            response.json()["email_verified"]
        )

        self.assertEqual(
            response.json()["message"],
            "Email verified successfully.",
        )

        self.verify_mock.assert_called_once()

        args = self.verify_mock.call_args.args

        self.assertEqual(args[0], self.data["email"])
        self.assertEqual(args[1], self.data["otp"])

        self.assertNotIn(
            self.data["otp"],
            response.text,
        )

    # 2. Incorrect OTP
    async def test_incorrect_otp(self):
        self.verify_mock.return_value = "invalid_otp"

        response = await self.verify()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.json()["detail"],
            "Invalid or unavailable verification code.",
        )

    # 3. Expired OTP
    async def test_expired_otp(self):
        self.verify_mock.return_value = "otp_expired"

        response = await self.verify()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.json()["detail"],
            "Invalid or unavailable verification code.",
        )

    # 4. Consumed OTP
    async def test_consumed_otp(self):
        self.verify_mock.return_value = "otp_used"

        response = await self.verify()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.json()["detail"],
            "Invalid or unavailable verification code.",
        )

    # 5. Already verified account
    async def test_already_verified_account(self):
        self.verify_mock.return_value = "already_verified"

        response = await self.verify()

        self.assertEqual(response.status_code, 400)

        self.assertEqual(
            response.json()["detail"],
            "Invalid or unavailable verification code.",
        )

    # 6. Maximum OTP attempts reached
    async def test_maximum_attempts(self):
        self.verify_mock.return_value = "attempts_exceeded"

        response = await self.verify()

        self.assertEqual(response.status_code, 429)

        self.assertEqual(
            response.json()["detail"],
            "Maximum OTP attempts reached. "
            "Please request a new OTP.",
        )

    # 7. Invalid email address
    async def test_invalid_email(self):
        self.data["email"] = "invalid-email"

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 8. Invalid OTP length
    async def test_invalid_otp_length(self):
        self.data["otp"] = "12345"

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 9. Non-numeric OTP
    async def test_non_numeric_otp(self):
        self.data["otp"] = "ABCDEF"

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 10. Missing email
    async def test_missing_email(self):
        self.data.pop("email")

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 11. Missing OTP
    async def test_missing_otp(self):
        self.data.pop("otp")

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 12. Database failure
    async def test_database_failure(self):
        self.verify_mock.side_effect = SQLAlchemyError(
            "Internal database failure"
        )

        response = await self.verify()

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.json()["detail"],
            "Email verification could not be completed.",
        )

        self.assertNotIn(
            "Internal database failure",
            response.text,
        )

        self.assertNotIn(
            self.data["otp"],
            response.text,
        )

    # 13. Unexpected verification result
    async def test_unexpected_verification_result(self):
        self.verify_mock.return_value = "unexpected_result"

        response = await self.verify()

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.json()["detail"],
            "Email verification could not be completed.",
        )

        self.assertNotIn(
            "unexpected_result",
            response.text,
        )

    # 14. OTP must not appear in validation errors
    async def test_validation_error_masks_otp(self):
        self.data["otp"] = "987654321"

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.assertNotIn(
            self.data["otp"],
            response.text,
        )

        self.verify_mock.assert_not_called()

    # 15. Email normalization
    async def test_email_normalization(self):
        self.data["email"] = "JUAN@EXAMPLE.COM"

        response = await self.verify()

        self.assertEqual(response.status_code, 200)

        args = self.verify_mock.call_args.args

        self.assertEqual(
            args[0],
            "juan@example.com",
        )

    # Verify that email addresses with spaces are rejected
    async def test_email_with_spaces(self):
        self.data["email"] = "  JUAN@EXAMPLE.COM  "

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()

    # 16. OTP with leading zero
    async def test_otp_with_leading_zero(self):
        self.data["otp"] = "012345"

        response = await self.verify()

        self.assertEqual(response.status_code, 200)

        args = self.verify_mock.call_args.args

        self.assertEqual(args[1], "012345")

        self.assertNotIn("012345", response.text)

    # 17. Unexpected request field
    async def test_unexpected_field(self):
        self.data["is_verified"] = True

        response = await self.verify()

        self.assertEqual(response.status_code, 422)

        self.verify_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)