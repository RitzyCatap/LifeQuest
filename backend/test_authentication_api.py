
import unittest

from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from main import app
from config import APP_ENV


class TestAuthenticationAPI(unittest.TestCase):

    def setUp(self):

        self.client = TestClient(
            app,
            base_url="https://testserver",
            client=("127.0.0.1", 50000),
        )

        self.addCleanup(self.client.close)

        self.credentials = {
            "username": "LifeQuestTest01",
            "password": "LifeQuestTest123!",
        }

        self.challenge_token = "A" * 43
        self.session_token = "B" * 43
        self.csrf_token = "C" * 43

        self.verification = {
            "challenge_token": self.challenge_token,
            "otp": "012345",
        }

    # ======================================
    # TEST HELPERS
    # ======================================

    def set_session_cookie(self):

        self.client.cookies.set(
            "lifequest_session",
            self.session_token,
        )

    def csrf_headers(self):

        return {
            "X-CSRF-Token": self.csrf_token,
        }

    def assert_no_sensitive_data(self, response):

        data = response.json()

        for field in (
            "password",
            "password_hash",
            "otp",
            "otp_hash",
            "session_token",
            "recipient_email",
            "login_otp_notification",
            "lockout_notification",
        ):

            self.assertNotIn(field, data)

    # ======================================
    # LOGIN ENDPOINT TESTS
    # ======================================

    @patch("authentication_router.process_login")
    def test_login_requires_otp(self, mock_login):

        mock_login.return_value = {
            "result": "login_otp_required",
            "challenge_token": self.challenge_token,
            "email_sent": True,
            "otp_expires_in_seconds": 300,
            "challenge_expires_in_seconds": 600,
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["otp_required"])
        self.assertTrue(response.json()["email_sent"])

        self.assertEqual(
            response.json()["challenge_token"],
            self.challenge_token,
        )

        self.assertNotIn(
            "lifequest_session",
            response.cookies,
        )

        self.assert_no_sensitive_data(response)

    @patch("authentication_router.process_login")
    def test_invalid_credentials(self, mock_login):

        mock_login.return_value = {
            "result": "invalid_credentials",
            "show_forgot_password": False,
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 401)

        self.assertEqual(
            response.json()["result"],
            "invalid_credentials",
        )

    @patch("authentication_router.process_login")
    def test_forgot_password_visibility(self, mock_login):

        mock_login.return_value = {
            "result": "invalid_credentials",
            "show_forgot_password": True,
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertTrue(
            response.json()["show_forgot_password"]
        )

    @patch("authentication_router.process_login")
    def test_account_lockout_tiers(self, mock_login):

        for duration in (15, 30, 60):

            with self.subTest(duration=duration):

                mock_login.return_value = {
                    "result": "account_locked",
                    "remaining_seconds": duration,
                    "show_forgot_password": True,
                }

                response = self.client.post(
                    "/login",
                    json=self.credentials,
                )

                self.assertEqual(
                    response.status_code, 429
                )

                self.assertEqual(
                    response.json()["remaining_seconds"],
                    duration,
                )

                self.assertEqual(
                    response.headers["Retry-After"],
                    str(duration),
                )

    @patch("authentication_router.process_login")
    def test_blocked_ip(self, mock_login):

        mock_login.return_value = {
            "result": "ip_blocked",
            "remaining_seconds": 600,
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 429)

        self.assertEqual(
            response.json()["result"],
            "ip_blocked",
        )

    @patch("authentication_router.process_login")
    def test_unverified_email(self, mock_login):

        mock_login.return_value = {
            "result": "email_not_verified",
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 403)

    @patch("authentication_router.process_login")
    def test_login_otp_cooldown(self, mock_login):

        mock_login.return_value = {
            "result": "login_otp_cooldown",
            "remaining_seconds": 45,
        }

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 429)

        self.assertEqual(
            response.headers["Retry-After"],
            "45",
        )

    @patch("authentication_router.process_login")
    def test_invalid_login_schema(self, mock_login):

        response = self.client.post(
            "/login",
            json={
                "username": "abc",
                "password": "123",
            },
        )

        self.assertEqual(response.status_code, 422)

        mock_login.assert_not_called()

    @patch("authentication_router.process_login")
    def test_login_database_error(self, mock_login):

        mock_login.side_effect = SQLAlchemyError(
            "Sensitive database error"
        )

        response = self.client.post(
            "/login",
            json=self.credentials,
        )

        self.assertEqual(response.status_code, 500)

        self.assertNotIn(
            "Sensitive database error",
            response.text,
        )

    # ======================================
    # OTP VERIFICATION TESTS
    # ======================================

    @patch("authentication_router.complete_login")
    def test_successful_otp_verification(self, mock_login):

        mock_login.return_value = {
            "result": "login_success",
            "user_id": "9999-0001",
            "is_admin": False,
            "session_token": self.session_token,
            "csrf_token": self.csrf_token,
            "idle_timeout_seconds": 900,
        }

        response = self.client.post(
            "/login/verify-otp",
            json=self.verification,
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["authenticated"])

        self.assertEqual(
            response.json()["csrf_token"],
            self.csrf_token,
        )

        self.assertEqual(
            response.json()["idle_timeout_seconds"],
            900,
        )

        cookie = response.headers["set-cookie"].lower()

        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("path=/", cookie)

        if APP_ENV == "production":
            self.assertIn("; secure", cookie)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

        self.assert_no_sensitive_data(response)

    @patch("authentication_router.complete_login")
    def test_invalid_and_expired_otp(self, mock_login):

        outcomes = (
            "invalid_challenge",
            "invalid_otp",
            "otp_expired",
            "challenge_expired",
        )

        for outcome in outcomes:

            with self.subTest(outcome=outcome):

                mock_login.return_value = {
                    "result": outcome,
                }

                response = self.client.post(
                    "/login/verify-otp",
                    json=self.verification,
                )

                self.assertEqual(
                    response.status_code, 400
                )

                self.assertEqual(
                    response.json()["result"],
                    outcome,
                )

                self.assertNotIn(
                    "set-cookie",
                    response.headers,
                )

    @patch("authentication_router.complete_login")
    def test_otp_attempt_limit(self, mock_login):

        mock_login.return_value = {
            "result": "attempts_exceeded",
        }

        response = self.client.post(
            "/login/verify-otp",
            json=self.verification,
        )

        self.assertEqual(response.status_code, 429)

    @patch("authentication_router.complete_login")
    def test_invalid_otp_schema(self, mock_login):

        response = self.client.post(
            "/login/verify-otp",
            json={
                "challenge_token": self.challenge_token,
                "otp": "abc123",
            },
        )

        self.assertEqual(response.status_code, 422)

        mock_login.assert_not_called()

    # ======================================
    # OTP RESEND TESTS
    # ======================================

    @patch("authentication_router.send_login_otp")
    @patch("authentication_router.resend_login_otp")
    def test_successful_otp_resend(
        self,
        mock_resend,
        mock_email,
    ):

        mock_resend.return_value = {
            "result": "otp_resent",
            "otp_expires_in_seconds": 300,
            "remaining_resends": 2,
            "login_otp_notification": {
                "recipient_email": "test@example.com",
                "otp": "123456",
            },
        }

        mock_email.return_value = True

        response = self.client.post(
            "/login/resend-otp",
            json={
                "challenge_token": self.challenge_token,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["email_sent"])

        self.assertEqual(
            response.json()["remaining_resends"],
            2,
        )

        mock_email.assert_called_once_with(
            "test@example.com",
            "123456",
        )

        self.assert_no_sensitive_data(response)

    @patch("authentication_router.send_login_otp")
    @patch("authentication_router.resend_login_otp")
    def test_resend_restrictions(
        self,
        mock_resend,
        mock_email,
    ):

        outcomes = {
            "invalid_challenge": 400,
            "challenge_expired": 400,
            "resend_cooldown": 429,
            "resend_limit_reached": 429,
            "attempts_exceeded": 429,
            "account_locked": 429,
            "ip_blocked": 429,
        }

        for outcome, status_code in outcomes.items():

            with self.subTest(outcome=outcome):

                mock_resend.return_value = {
                    "result": outcome,
                    "remaining_seconds": 30,
                }

                response = self.client.post(
                    "/login/resend-otp",
                    json={
                        "challenge_token": (
                            self.challenge_token
                        ),
                    },
                )

                self.assertEqual(
                    response.status_code,
                    status_code,
                )

                self.assertEqual(
                    response.json()["result"],
                    outcome,
                )

        mock_email.assert_not_called()

    @patch("authentication_router.send_login_otp")
    @patch("authentication_router.resend_login_otp")
    def test_resend_email_failure(
        self,
        mock_resend,
        mock_email,
    ):

        mock_resend.return_value = {
            "result": "otp_resent",
            "otp_expires_in_seconds": 300,
            "remaining_resends": 2,
            "login_otp_notification": {
                "recipient_email": "test@example.com",
                "otp": "123456",
            },
        }

        mock_email.return_value = False

        response = self.client.post(
            "/login/resend-otp",
            json={
                "challenge_token": self.challenge_token,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["email_sent"])

        self.assert_no_sensitive_data(response)

    # ======================================
    # SESSION AND CSRF TESTS
    # ======================================

    def test_unauthenticated_session(self):

        response = self.client.get("/session")

        self.assertEqual(response.status_code, 401)

    @patch("authentication_router.validate_session")
    def test_authenticated_session(self, mock_session):

        self.set_session_cookie()

        mock_session.return_value = {
            "result": "session_valid",
            "user_id": "9999-0001",
            "is_admin": False,
        }

        response = self.client.get("/session")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["authenticated"])

        self.assertFalse(
            mock_session.call_args.kwargs[
                "refresh_activity"
            ]
        )

    @patch("authentication_router.validate_session")
    def test_expired_session(self, mock_session):

        self.set_session_cookie()

        mock_session.return_value = {
            "result": "session_expired",
        }

        response = self.client.get("/session")

        self.assertEqual(response.status_code, 401)

        self.assertIn(
            "max-age=0",
            response.headers["set-cookie"].lower(),
        )

    @patch("authentication_router.validate_session")
    def test_valid_session_activity(self, mock_session):

        self.set_session_cookie()

        mock_session.return_value = {
            "result": "session_valid",
        }

        response = self.client.post(
            "/session/activity",
            headers=self.csrf_headers(),
        )

        self.assertEqual(response.status_code, 200)

        kwargs = mock_session.call_args.kwargs

        self.assertTrue(kwargs["require_csrf"])
        self.assertTrue(kwargs["refresh_activity"])

        self.assertEqual(
            kwargs["csrf_token"],
            self.csrf_token,
        )

    @patch("authentication_router.validate_session")
    def test_invalid_csrf(self, mock_session):

        self.set_session_cookie()

        mock_session.return_value = {
            "result": "invalid_csrf",
        }

        response = self.client.post(
            "/session/activity",
            headers={
                "X-CSRF-Token": "invalid",
            },
        )

        self.assertEqual(response.status_code, 403)

    @patch("authentication_router.validate_session")
    def test_missing_csrf(self, mock_session):

        self.set_session_cookie()

        mock_session.return_value = {
            "result": "invalid_csrf",
        }

        response = self.client.post(
            "/session/activity",
        )

        self.assertEqual(response.status_code, 403)

        self.assertIsNone(
            mock_session.call_args.kwargs["csrf_token"]
        )

    # ======================================
    # LOGOUT TESTS
    # ======================================

    @patch("authentication_router.logout_session")
    def test_secure_logout(self, mock_logout):

        self.set_session_cookie()

        mock_logout.return_value = {
            "result": "logout_success",
        }

        response = self.client.post(
            "/logout",
            headers=self.csrf_headers(),
        )

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["result"],
            "logout_success",
        )

        self.assertIn(
            "max-age=0",
            response.headers["set-cookie"].lower(),
        )

        self.assertEqual(
            mock_logout.call_args.args[0],
            self.session_token,
        )

        self.assertEqual(
            mock_logout.call_args.args[1],
            self.csrf_token,
        )

    @patch("authentication_router.logout_session")
    def test_logout_invalid_csrf(self, mock_logout):

        self.set_session_cookie()

        mock_logout.return_value = {
            "result": "invalid_csrf",
        }

        response = self.client.post(
            "/logout",
            headers={
                "X-CSRF-Token": "invalid",
            },
        )

        self.assertEqual(response.status_code, 403)

    def test_unauthenticated_logout(self):

        response = self.client.post("/logout")

        self.assertEqual(response.status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
