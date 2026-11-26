import unittest
from unittest.mock import AsyncMock, patch

import httpx

from captcha import verify_captcha, RECAPTCHA_VERIFY_URL
from config import RECAPTCHA_SECRET_KEY


class TestCaptcha(unittest.IsolatedAsyncioTestCase):

    async def test_empty_token(self):
        with patch("captcha.httpx.AsyncClient") as client:
            self.assertFalse(await verify_captcha(""))
            client.assert_not_called()

    async def test_whitespace_token(self):
        with patch("captcha.httpx.AsyncClient") as client:
            self.assertFalse(await verify_captcha("   "))
            client.assert_not_called()

    async def test_valid_token(self):
        response = httpx.Response(
            200,
            json={"success": True, "hostname": "localhost"},
            request=httpx.Request(
                "POST", RECAPTCHA_VERIFY_URL
            ),
        )

        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(return_value=response)

            self.assertTrue(
                await verify_captcha("valid-test-token")
            )

            mock_client.post.assert_awaited_once_with(
                RECAPTCHA_VERIFY_URL,
                data={
                    "secret": RECAPTCHA_SECRET_KEY,
                    "response": "valid-test-token",
                },
            )

    async def test_invalid_token(self):
        await self.check_response(
            {"success": False,
            "error-codes": ["invalid-input-response"]}
        )

    async def test_expired_or_duplicate_token(self):
        await self.check_response(
            {"success": False,
            "error-codes": ["timeout-or-duplicate"]}
        )

    async def test_missing_success_field(self):
        await self.check_response({})

    async def test_invalid_success_type(self):
        await self.check_response({"success": "true"})

    async def test_unexpected_response_format(self):
        await self.check_response([])

    async def test_malformed_json(self):
        response = httpx.Response(
            200,
            content=b"invalid-json",
            request=httpx.Request(
                "POST", RECAPTCHA_VERIFY_URL
            ),
        )

        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(return_value=response)

            self.assertFalse(
                await verify_captcha("test-token")
            )

    async def test_http_error(self):
        response = httpx.Response(
            503,
            request=httpx.Request(
                "POST", RECAPTCHA_VERIFY_URL
            ),
        )

        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(return_value=response)

            self.assertFalse(
                await verify_captcha("test-token")
            )

    async def test_network_timeout(self):
        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(
                side_effect=httpx.ReadTimeout(
                    "Request timed out"
                )
            )

            self.assertFalse(
                await verify_captcha("test-token")
            )

    async def test_connection_error(self):
        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(
                side_effect=httpx.ConnectError(
                    "Connection failed"
                )
            )

            self.assertFalse(
                await verify_captcha("test-token")
            )

    async def check_response(self, data):
        response = httpx.Response(
            200,
            json=data,
            request=httpx.Request(
                "POST", RECAPTCHA_VERIFY_URL
            ),
        )

        with patch("captcha.httpx.AsyncClient") as client:
            mock_client = client.return_value.__aenter__.return_value
            mock_client.post = AsyncMock(return_value=response)

            self.assertFalse(
                await verify_captcha("test-token")
            )



    async def check_hostname_response(
        self,
        data,
        expected,
        using_test_keys=False,
        environment="production",
    ):
        response = httpx.Response(
            200,
            json=data,
            request=httpx.Request(
                "POST", RECAPTCHA_VERIFY_URL
            ),
        )

        with (
            patch("captcha.httpx.AsyncClient") as client,
            patch(
                "captcha.RECAPTCHA_USING_TEST_KEYS",
                using_test_keys,
            ),
            patch("captcha.APP_ENV", environment),
            patch(
                "captcha.RECAPTCHA_ALLOWED_HOSTNAMES",
                {"localhost"},
            ),
        ):
            mock_client = (
                client.return_value.__aenter__.return_value
            )

            mock_client.post = AsyncMock(
                return_value=response
            )

            result = await verify_captcha("test-token")

            self.assertEqual(result, expected)

    async def test_authorized_hostname(self):
        await self.check_hostname_response(
            {"success": True, "hostname": "localhost"},
            True,
        )

    async def test_unauthorized_hostname(self):
        await self.check_hostname_response(
            {"success": True, "hostname": "example.com"},
            False,
        )

    async def test_missing_hostname(self):
        await self.check_hostname_response(
            {"success": True},
            False,
        )

    async def test_invalid_hostname_type(self):
        await self.check_hostname_response(
            {"success": True, "hostname": 123},
            False,
        )

    async def test_hostname_normalization(self):
        await self.check_hostname_response(
            {"success": True, "hostname": "LOCALHOST"},
            True,
        )

    async def test_testing_keys_in_development(self):
        await self.check_hostname_response(
            {"success": True},
            True,
            using_test_keys=True,
            environment="development",
        )

    async def test_testing_keys_in_production(self):
        await self.check_hostname_response(
            {"success": True},
            False,
            using_test_keys=True,
            environment="production",
        )



if __name__ == "__main__":
    unittest.main(verbosity=2)