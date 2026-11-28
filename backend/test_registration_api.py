
import unittest
import json

from copy import deepcopy
from unittest.mock import AsyncMock, patch

import httpx

from fastapi.encoders import jsonable_encoder
from sqlalchemy.exc import SQLAlchemyError, IntegrityError

from main import app
from test_schemas import VALID_DATA


class TestRegistrationAPI(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        self.data = jsonable_encoder(deepcopy(VALID_DATA))

        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        )

        self.captcha_mock = self.start_patch(
            patch(
                "main.verify_captcha",
                new_callable=AsyncMock,
                return_value=True,
            )
        )

        self.duplicates_mock = self.start_patch(
            patch(
                "main.check_registration_duplicates",
                return_value={
                    "id_exists": False,
                    "email_exists": False,
                    "username_exists": False,
                },
            )
        )

        self.insert_mock = self.start_patch(
            patch(
                "main.insert_registered_user",
                return_value="123456",
            )
        )

        self.email_mock = self.start_patch(
            patch(
                "main.send_registration_otp",
                return_value=True,
            )
        )

    def start_patch(self, patcher):
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    async def asyncTearDown(self):
        await self.client.aclose()

    async def register(self):
        return await self.client.post(
            "/register",
            json=self.data,
        )

    async def test_valid_registration(self):
        response = await self.register()

        self.assertEqual(response.status_code, 201)

        self.assertTrue(
            response.json()["email_verification_required"]
        )

        self.assertTrue(
            response.json()["email_sent"]
        )

        self.assertEqual(
            response.json()["message"],
            "Registration successful. "
            "Verification code sent to your email.",
        )

        self.captcha_mock.assert_awaited_once()
        self.duplicates_mock.assert_called_once()
        self.insert_mock.assert_called_once()

        self.email_mock.assert_called_once_with(
            self.data["email"].strip().lower(),
            "123456",
        )

        self.assertNotIn("123456", response.text)

    async def test_captcha_token_passed_as_plain_string(self):

        expected_token = self.data["captcha_token"]

        async def validate_token(captcha_token):

            self.assertIsInstance(
                captcha_token,
                str,
            )

            self.assertEqual(
                captcha_token,
                expected_token,
            )

            return bool(captcha_token.strip())

        self.captcha_mock.side_effect = validate_token

        response = await self.register()

        self.assertEqual(
            response.status_code,
            201,
        )

        self.captcha_mock.assert_awaited_once_with(
            expected_token
        )

        self.insert_mock.assert_called_once()

        self.assertNotIn(
            expected_token,
            response.text,
        )

    async def test_email_delivery_failure(self):
        self.email_mock.return_value = False

        response = await self.register()

        self.assertEqual(response.status_code, 201)

        self.assertTrue(
            response.json()["email_verification_required"]
        )

        self.assertFalse(
            response.json()["email_sent"]
        )

        self.assertEqual(
            response.json()["message"],
            "Registration successful, but the verification "
            "email could not be sent. Please request a new OTP.",
        )

        self.captcha_mock.assert_awaited_once()
        self.duplicates_mock.assert_called_once()
        self.insert_mock.assert_called_once()

        self.email_mock.assert_called_once_with(
            self.data["email"].strip().lower(),
            "123456",
        )

        self.assertNotIn("123456", response.text)

    async def test_failed_captcha(self):
        self.captcha_mock.return_value = False

        response = await self.register()

        self.assertEqual(response.status_code, 400)

        self.duplicates_mock.assert_not_called()
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_duplicate_id_number(self):
        self.duplicates_mock.return_value["id_exists"] = True

        response = await self.register()

        self.assertEqual(response.status_code, 409)
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_duplicate_email(self):
        self.duplicates_mock.return_value["email_exists"] = True

        response = await self.register()

        self.assertEqual(response.status_code, 409)
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_duplicate_username(self):
        self.duplicates_mock.return_value["username_exists"] = True

        response = await self.register()

        self.assertEqual(response.status_code, 409)
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_missing_captcha_token(self):
        self.data.pop("captcha_token")

        response = await self.register()

        self.assertEqual(response.status_code, 422)

        self.captcha_mock.assert_not_called()
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_invalid_registration_data(self):
        self.data["username"] = "a"

        response = await self.register()

        self.assertEqual(response.status_code, 422)

        self.captcha_mock.assert_not_called()
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_privacy_consent_required(self):
        self.data["privacy_consent"] = False

        response = await self.register()

        self.assertEqual(response.status_code, 422)

        self.captcha_mock.assert_not_called()
        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_concurrent_duplicate_registration(self):

        class UniqueViolation(Exception):
            sqlstate = "23505"

        self.insert_mock.side_effect = IntegrityError(
            statement=None,
            params=None,
            orig=UniqueViolation("Duplicate record"),
        )

        response = await self.register()

        self.assertEqual(response.status_code, 409)
        self.email_mock.assert_not_called()

    async def test_database_check_failure(self):
        self.duplicates_mock.side_effect = SQLAlchemyError(
            "Internal database failure"
        )

        response = await self.register()

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            "Internal database failure",
            response.text,
        )

        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()

    async def test_database_insertion_failure(self):
        self.insert_mock.side_effect = SQLAlchemyError(
            "Internal database failure"
        )

        response = await self.register()

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            "Internal database failure",
            response.text,
        )
        self.email_mock.assert_not_called()

    async def test_sensitive_information_not_exposed(self):
        response = await self.register()

        self.assertEqual(response.status_code, 201)

        response_text = response.text

        self.assertNotIn(
            self.data["password"],
            response_text,
        )

        self.assertNotIn("123456", response_text)
        self.assertNotIn("password_hash", response_text)
        self.assertNotIn("otp_hash", response_text)
        self.assertNotIn("answer_hash", response_text)
        self.assertNotIn("monthly_income_encrypted", response_text)

        for item in self.data["security_answers"]:
            self.assertNotIn(
                item["answer"],
                response_text,
            )

    async def test_validation_error_no_sensitive_data(self):
        sensitive_password = "PrivateTestPassword123!"

        self.data["password"] = sensitive_password
        self.data["confirm_password"] = "DifferentPassword123!"

        response = await self.register()

        self.assertEqual(response.status_code, 422)

        self.assertNotIn(
            sensitive_password,
            response.text,
        )

        self.assertNotIn(
            self.data["confirm_password"],
            response.text,
        )

        self.insert_mock.assert_not_called()
        self.email_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
