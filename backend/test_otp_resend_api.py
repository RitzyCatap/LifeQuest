import unittest

from unittest.mock import patch

from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import SQLAlchemyError

from main import app


# ==========================================
# OTP RESEND API TESTS
# ==========================================

class TestOTPResendAPI(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):

        self.client = AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        )

        self.addAsyncCleanup(self.client.aclose)

        self.email = "juan@example.com"
        self.otp = "123456"

        self.valid_data = {
            "email": self.email,
        }

        self.generic_response = {
            "message": (
                "If your account is eligible, a new "
                "verification code will be sent to your email."
            )
        }

        # Mock database operations.
        database_patcher = patch(
            "main.resend_registration_otp",
            return_value=("sent", self.otp),
        )

        self.mock_database = database_patcher.start()
        self.addCleanup(database_patcher.stop)

        # Prevent actual SMTP email delivery.
        email_patcher = patch(
            "main.send_registration_otp",
            return_value=True,
        )

        self.mock_email = email_patcher.start()
        self.addCleanup(email_patcher.stop)

    # ==========================================
    # TEST HELPERS
    # ==========================================

    async def resend(self, data=None):

        return await self.client.post(
            "/resend-otp",
            json=self.valid_data if data is None else data,
        )

    def assert_generic_response(self, response):

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json(),
            self.generic_response,
        )

        self.assertNotIn(self.otp, response.text)

    async def assert_blocked_result(self, result):

        self.mock_database.return_value = (
            result,
            None,
        )

        response = await self.resend()

        self.assert_generic_response(response)

        self.mock_database.assert_called_once()
        self.mock_email.assert_not_called()

    async def assert_invalid_request(self, data):

        response = await self.resend(data)

        self.assertEqual(response.status_code, 422)

        self.assertEqual(
            response.json()["message"],
            "Validation failed.",
        )

        self.mock_database.assert_not_called()
        self.mock_email.assert_not_called()

    # ==========================================
    # 1. SUCCESSFUL OTP RESEND
    # ==========================================

    async def test_successful_resend(self):

        response = await self.resend()

        self.assert_generic_response(response)

        self.mock_database.assert_called_once()

        self.mock_email.assert_called_once_with(
            self.email,
            self.otp,
        )

    # ==========================================
    # 2. EMAIL DELIVERY FAILURE
    # ==========================================

    async def test_email_delivery_failure(self):

        self.mock_email.return_value = False

        response = await self.resend()

        self.assert_generic_response(response)

        self.mock_email.assert_called_once()

        self.assertNotIn(
            "email_sent",
            response.json(),
        )

    # ==========================================
    # 3. UNREGISTERED EMAIL
    # ==========================================

    async def test_invalid_account(self):

        await self.assert_blocked_result(
            "invalid_account"
        )

    # ==========================================
    # 4. ALREADY VERIFIED ACCOUNT
    # ==========================================

    async def test_already_verified(self):

        await self.assert_blocked_result(
            "already_verified"
        )

    # ==========================================
    # 5. UNAVAILABLE OTP
    # ==========================================

    async def test_otp_unavailable(self):

        await self.assert_blocked_result(
            "otp_unavailable"
        )

    # ==========================================
    # 6. COOLDOWN ENFORCEMENT
    # ==========================================

    async def test_cooldown(self):

        await self.assert_blocked_result(
            "cooldown"
        )

    # ==========================================
    # 7. MAXIMUM RESEND LIMIT
    # ==========================================

    async def test_resend_limit_reached(self):

        await self.assert_blocked_result(
            "resend_limit_reached"
        )

    # ==========================================
    # 8. OTP GENERATION FAILURE
    # ==========================================

    async def test_generation_failed(self):

        await self.assert_blocked_result(
            "generation_failed"
        )

    # ==========================================
    # 9. MISSING EMAIL
    # ==========================================

    async def test_missing_email(self):

        await self.assert_invalid_request({})

    # ==========================================
    # 10. EMPTY EMAIL
    # ==========================================

    async def test_empty_email(self):

        await self.assert_invalid_request({
            "email": "",
        })

    # ==========================================
    # 11. INVALID EMAIL FORMAT
    # ==========================================

    async def test_invalid_email(self):

        await self.assert_invalid_request({
            "email": "invalid-email",
        })

    # ==========================================
    # 12. EMAIL CONTAINING SPACES
    # ==========================================

    async def test_email_with_spaces(self):

        await self.assert_invalid_request({
            "email": "  juan@example.com  ",
        })

    # ==========================================
    # 13. EMAIL NORMALIZATION
    # ==========================================

    async def test_email_normalization(self):

        response = await self.resend({
            "email": "JUAN@EXAMPLE.COM",
        })

        self.assert_generic_response(response)

        database_args = self.mock_database.call_args.args

        self.assertEqual(
            database_args[0],
            self.email,
        )

        self.mock_email.assert_called_once_with(
            self.email,
            self.otp,
        )

    # ==========================================
    # 14. UNEXPECTED OTP FIELD
    # ==========================================

    async def test_unexpected_otp_field(self):

        await self.assert_invalid_request({
            "email": self.email,
            "otp": self.otp,
        })

    # ==========================================
    # 15. UNEXPECTED RESEND COUNTER
    # ==========================================

    async def test_unexpected_resend_count(self):

        await self.assert_invalid_request({
            "email": self.email,
            "resend_count": 0,
        })

    # ==========================================
    # 16. UNEXPECTED VERIFICATION STATUS
    # ==========================================

    async def test_unexpected_verification_status(self):

        await self.assert_invalid_request({
            "email": self.email,
            "is_verified": True,
        })

    # ==========================================
    # 17. DATABASE EXCEPTION
    # ==========================================

    async def test_database_exception(self):

        self.mock_database.side_effect = SQLAlchemyError(
            "Sensitive internal database error"
        )

        response = await self.resend()

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.json(),
            {
                "detail": (
                    "OTP resend could not be completed."
                )
            },
        )

        self.assertNotIn(
            "Sensitive internal database error",
            response.text,
        )

        self.mock_email.assert_not_called()

    # ==========================================
    # 18. UNEXPECTED DATABASE RESULT
    # ==========================================

    async def test_unexpected_database_result(self):

        self.mock_database.return_value = (
            "unexpected_result",
            None,
        )

        response = await self.resend()

        self.assertEqual(response.status_code, 500)

        self.assertEqual(
            response.json()["detail"],
            "OTP resend could not be completed.",
        )

        self.mock_email.assert_not_called()

    # ==========================================
    # 19. MISSING GENERATED OTP
    # ==========================================

    async def test_missing_generated_otp(self):

        self.mock_database.return_value = (
            "sent",
            None,
        )

        response = await self.resend()

        self.assertEqual(response.status_code, 500)

        self.mock_email.assert_not_called()

    # ==========================================
    # 20. LEADING ZERO OTP PRESERVATION
    # ==========================================

    async def test_leading_zero_otp(self):

        self.mock_database.return_value = (
            "sent",
            "012345",
        )

        response = await self.resend()

        self.assert_generic_response(response)

        self.mock_email.assert_called_once_with(
            self.email,
            "012345",
        )

        self.assertNotIn(
            "012345",
            response.text,
        )

    # ==========================================
    # 21. REQUEST METADATA
    # ==========================================

    async def test_request_metadata(self):

        response = await self.client.post(
            "/resend-otp",
            json=self.valid_data,
            headers={
                "User-Agent": "LifeQuest API Test",
            },
        )

        self.assert_generic_response(response)

        self.mock_database.assert_called_once_with(
            self.email,
            "127.0.0.1",
            "LifeQuest API Test",
        )

    # ==========================================
    # 22. ACCOUNT ENUMERATION RESPONSE
    # ==========================================

    async def test_identical_responses(self):

        results = [
            ("sent", self.otp),
            ("invalid_account", None),
            ("already_verified", None),
            ("otp_unavailable", None),
            ("cooldown", None),
            ("resend_limit_reached", None),
            ("generation_failed", None),
        ]

        responses = []

        for result in results:

            self.mock_database.return_value = result

            response = await self.resend()

            self.assert_generic_response(response)

            responses.append(response.content)

        self.assertTrue(
            all(
                content == responses[0]
                for content in responses
            )
        )

        self.mock_email.assert_called_once_with(
            self.email,
            self.otp,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)